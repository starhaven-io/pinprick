use anyhow::Result;
use std::collections::HashMap;
use std::path::Path;
use std::process::ExitCode;

use crate::auth;
use crate::github::{GitHubClient, GitHubError};
use crate::output::{PinReport, PinResult, PinSkip, sanitize_for_terminal};
use crate::workflow::{self, RefType};

pub async fn run(repo_root: &Path, json: bool, apply: bool) -> Result<ExitCode> {
    let token = auth::require_token().await?;
    let client = GitHubClient::new(token);
    run_with_client(repo_root, json, apply, &client).await
}

/// What a version-like ref turned out to name.
#[derive(Clone)]
enum Resolution {
    Tag { sha: String, tag: String },
    Branch,
}

/// Some actions publish `v1` as a branch, which only the API can tell apart
/// from a tag. Such a ref needs the same manual pin as `main`.
async fn resolve(client: &GitHubClient, action: &workflow::ActionRef) -> Result<Resolution> {
    let (owner, repo, reference) = (&action.owner, &action.repo, &action.ref_string);
    match client.resolve_tag(owner, repo, reference).await {
        Ok(sha) => {
            let tag = client.find_exact_tag(owner, repo, &sha, reference).await;
            Ok(Resolution::Tag { sha, tag })
        }
        Err(error)
            if matches!(error.downcast_ref(), Some(GitHubError::TagNotFound { .. }))
                && client.branch_exists(owner, repo, reference).await? =>
        {
            Ok(Resolution::Branch)
        }
        Err(error) => Err(error),
    }
}

/// The command loop behind [`run`], with the GitHub client injected so tests
/// can point the resolve-and-rewrite path at a mock server.
async fn run_with_client(
    repo_root: &Path,
    json: bool,
    apply: bool,
    client: &GitHubClient,
) -> Result<ExitCode> {
    let files = workflow::find_workflows(repo_root)?;
    let mut report = PinReport {
        pinned: Vec::new(),
        skipped: Vec::new(),
        applied: false,
    };

    let mut resolve_cache: HashMap<String, Resolution> = HashMap::new();

    // Actions that remain unpinned after the run: branch refs (which need a
    // manual pin) and refs whose resolution failed. A dry run must exit 1 for
    // these too — they are exactly what a CI gate exists to catch. Sliding-tag
    // skips are excluded: those are warnings attached to a successful pin.
    let mut unpinnable = 0usize;
    let mut coverage_incomplete = false;
    let mut resolution_failed = false;
    let mut pending_edits: Vec<(workflow::WorkflowFile, Vec<workflow::ActionEdit>)> = Vec::new();

    for file in &files {
        let display_name = workflow::display_path(file.path(), repo_root);
        if !json {
            eprintln!("Scanning {}...", sanitize_for_terminal(&display_name));
        }

        let content = workflow::read_workflow(file)?;
        let actions = workflow::scan_content(&content);
        let mut edits = Vec::new();

        for unsupported in workflow::scan_unsupported_uses(&content) {
            coverage_incomplete = true;
            unpinnable += 1;
            report.skipped.push(PinSkip {
                file: display_name.clone(),
                action: unsupported.value,
                reason: "unsupported uses representation; rewrite refused".to_string(),
                line: unsupported.line_number,
            });
        }

        // Container refs are report-only: resolving a tag to a registry digest
        // needs a registry client, so an unpinned image is surfaced as a skip
        // (and fails a dry-run gate) rather than rewritten. Digest-pinned
        // images are the container analog of a SHA pin and pass silently.
        for docker in workflow::scan_docker_refs(&content) {
            let reason = match docker.pin {
                workflow::DockerPin::Digest => continue,
                workflow::DockerPin::Tag => "mutable image tag — pin a digest (@sha256:…) manually",
                workflow::DockerPin::Latest => {
                    "floating image ref — pin a digest (@sha256:…) manually"
                }
            };
            unpinnable += 1;
            report.skipped.push(PinSkip {
                file: workflow::display_path(file.path(), repo_root),
                action: docker.uses_ref(),
                reason: reason.to_string(),
                line: docker.line_number,
            });
        }

        for action in &actions {
            match action.ref_type {
                RefType::Sha => {}
                RefType::Branch => {
                    unpinnable += 1;
                    report.skipped.push(branch_skip(file, repo_root, action));
                }
                RefType::SlidingTag | RefType::Tag => {
                    let cache_key =
                        format!("{}/{}@{}", action.owner, action.repo, action.ref_string);

                    if !json {
                        eprint!(
                            "  Resolving {}@{}...",
                            sanitize_for_terminal(&action.full_name()),
                            sanitize_for_terminal(&action.ref_string)
                        );
                    }

                    let resolved = if let Some(hit) = resolve_cache.get(&cache_key) {
                        if !json {
                            eprintln!(" cached");
                        }
                        Ok(hit.clone())
                    } else {
                        let resolution = resolve(client, action).await;
                        if !json {
                            eprintln!(
                                "{}",
                                if resolution.is_ok() {
                                    " done"
                                } else {
                                    " failed"
                                }
                            );
                        }
                        if let Ok(resolution) = &resolution {
                            resolve_cache.insert(cache_key, resolution.clone());
                        }
                        resolution
                    };

                    match resolved {
                        Ok(Resolution::Tag { sha, tag }) => {
                            if action.ref_type == RefType::SlidingTag {
                                report.skipped.push(PinSkip {
                                    file: workflow::display_path(file.path(), repo_root),
                                    action: format!("{}@{}", action.full_name(), action.ref_string),
                                    reason: format!("sliding tag, resolved to {tag}"),
                                    line: action.line_number,
                                });
                            }
                            edits.push(workflow::action_edit(action, &sha, &tag));
                            report.pinned.push(PinResult {
                                file: workflow::display_path(file.path(), repo_root),
                                action: action.full_name(),
                                old_ref: action.ref_string.clone(),
                                sha,
                                tag,
                                line: action.line_number,
                            });
                        }
                        Ok(Resolution::Branch) => {
                            unpinnable += 1;
                            report.skipped.push(branch_skip(file, repo_root, action));
                        }
                        Err(e) => {
                            resolution_failed = true;
                            unpinnable += 1;
                            report.skipped.push(PinSkip {
                                file: workflow::display_path(file.path(), repo_root),
                                action: format!("{}@{}", action.full_name(), action.ref_string),
                                reason: format!("{e}"),
                                line: action.line_number,
                            });
                        }
                    }
                }
            }
        }

        if !edits.is_empty() {
            pending_edits.push((file.clone(), edits));
        }
    }

    if apply && !coverage_incomplete && !resolution_failed {
        for (file, edits) in &pending_edits {
            workflow::rewrite_actions(file, &workflow::render_action_edits(edits)?)?;
        }
        report.applied = true;
    }

    if json {
        report.print_json();
    } else {
        report.print_human();
    }

    if coverage_incomplete || (apply && resolution_failed) {
        Ok(ExitCode::from(2))
    } else if !apply && (!report.pinned.is_empty() || unpinnable > 0) {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn branch_skip(
    file: &workflow::WorkflowFile,
    repo_root: &Path,
    action: &workflow::ActionRef,
) -> PinSkip {
    PinSkip {
        file: workflow::display_path(file.path(), repo_root),
        action: format!("{}@{}", action.full_name(), action.ref_string),
        reason: "branch ref — pin to a SHA manually".to_string(),
        line: action.line_number,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    /// `ExitCode` exposes no accessor; its Debug form is the only stable way
    /// to compare against an expected status in-process.
    fn assert_code(code: ExitCode, expected: u8) {
        assert_eq!(
            format!("{code:?}"),
            format!("{:?}", ExitCode::from(expected))
        );
    }

    fn repo_with_workflow(content: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::TempDir::new().unwrap();
        let workflows = dir.path().join(".github").join("workflows");
        std::fs::create_dir_all(&workflows).unwrap();
        let file = workflows.join("ci.yml");
        std::fs::write(&file, content).unwrap();
        (dir, file)
    }

    fn client_for(server: &MockServer) -> GitHubClient {
        GitHubClient::with_base("test-token".into(), server.uri())
    }

    #[tokio::test]
    async fn sliding_tag_resolves_rewrites_and_keeps_most_specific_tag() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/actions/checkout/git/ref/tags/v4"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "object": { "sha": SHA, "type": "commit" }
            })))
            .mount(&server)
            .await;
        // v4 and v4.2.1 both point at the release commit; the rewritten
        // comment must carry the most specific tag.
        Mock::given(method("GET"))
            .and(path("/repos/actions/checkout/git/matching-refs/tags/v4"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                { "ref": "refs/tags/v4", "object": { "sha": SHA, "type": "commit" } },
                { "ref": "refs/tags/v4.2.1", "object": { "sha": SHA, "type": "commit" } }
            ])))
            .mount(&server)
            .await;

        let (dir, file) =
            repo_with_workflow("jobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n");

        let code = run_with_client(dir.path(), true, true, &client_for(&server))
            .await
            .unwrap();

        assert_code(code, 0);
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("jobs:\n  test:\n    steps:\n      - uses: actions/checkout@{SHA} # v4.2.1\n")
        );
    }

    #[tokio::test]
    async fn dry_run_reports_but_does_not_rewrite_and_exits_one() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/actions/checkout/git/ref/tags/v4"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "object": { "sha": SHA, "type": "commit" }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/actions/checkout/git/matching-refs/tags/v4"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&server)
            .await;

        let original = "jobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/checkout@v4\n";
        let (dir, file) = repo_with_workflow(original);

        let code = run_with_client(dir.path(), false, false, &client_for(&server))
            .await
            .unwrap();

        assert_code(code, 1);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    }

    #[tokio::test]
    async fn annotated_tag_double_dereferences_to_commit_sha() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/git/ref/tags/v1.2.3"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "object": { "sha": "tagobjsha", "type": "tag" }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/git/tags/tagobjsha"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "object": { "sha": SHA, "type": "commit" }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/git/matching-refs/tags/v1.2.3"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&server)
            .await;

        let (dir, file) =
            repo_with_workflow("jobs:\n  test:\n    steps:\n      - uses: o/r@v1.2.3\n");

        let code = run_with_client(dir.path(), true, true, &client_for(&server))
            .await
            .unwrap();

        // The workflow must be pinned to the tag's target commit, never the
        // annotated tag object's own SHA.
        assert_code(code, 0);
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("jobs:\n  test:\n    steps:\n      - uses: o/r@{SHA} # v1.2.3\n")
        );
    }

    #[tokio::test]
    async fn resolution_failure_is_skipped_and_fails_dry_run() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/git/ref/tags/v9"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let original = "jobs:\n  test:\n    steps:\n      - uses: o/r@v9\n";
        let (dir, file) = repo_with_workflow(original);

        let code = run_with_client(dir.path(), false, false, &client_for(&server))
            .await
            .unwrap();

        assert_code(code, 1);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    }

    #[tokio::test]
    async fn rewrite_preserves_crlf_through_the_command() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/git/ref/tags/v2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "object": { "sha": SHA, "type": "commit" }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/git/matching-refs/tags/v2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&server)
            .await;

        let (dir, file) =
            repo_with_workflow("jobs:\r\n  test:\r\n    steps:\r\n      - uses: o/r@v2\r\n");

        let code = run_with_client(dir.path(), true, true, &client_for(&server))
            .await
            .unwrap();

        assert_code(code, 0);
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("jobs:\r\n  test:\r\n    steps:\r\n      - uses: o/r@{SHA} # v2\r\n")
        );
    }

    #[tokio::test]
    async fn unsupported_uses_blocks_all_writes() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/git/ref/tags/v2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "object": { "sha": SHA, "type": "commit" }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/git/matching-refs/tags/v2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&server)
            .await;

        let original = "jobs:\n  test:\n    steps:\n      - uses: o/r@v2\n      - with: { uses: owner/not-an-action@v1 }\n";
        let (dir, file) = repo_with_workflow(original);
        let code = run_with_client(dir.path(), true, true, &client_for(&server))
            .await
            .unwrap();

        assert_code(code, 2);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    }

    #[tokio::test]
    async fn version_named_branches_are_skipped_like_other_branches() {
        for (branch_status, expected) in [(200, 0), (404, 2), (500, 2)] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/repos/o/r/git/ref/tags/v2"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "object": { "sha": SHA, "type": "commit" }
                })))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/repos/o/r/git/matching-refs/tags/v2"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/repos/o/branch/git/ref/tags/v1"))
                .respond_with(ResponseTemplate::new(404))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/repos/o/branch/git/ref/heads/v1"))
                .respond_with(ResponseTemplate::new(branch_status).set_body_json(json!({
                    "object": { "sha": SHA, "type": "commit" }
                })))
                .mount(&server)
                .await;

            let original = "jobs:\n  test:\n    steps:\n      - uses: o/branch@v1\n      - uses: o/branch@v1\n      - uses: o/r@v2\n";
            let (dir, file) = repo_with_workflow(original);
            let code = run_with_client(dir.path(), true, true, &client_for(&server))
                .await
                .unwrap();

            assert_code(code, expected);
            let written = if expected == 0 {
                original.replace("o/r@v2", &format!("o/r@{SHA} # v2"))
            } else {
                original.to_string()
            };
            assert_eq!(std::fs::read_to_string(&file).unwrap(), written);

            let code = run_with_client(dir.path(), true, false, &client_for(&server))
                .await
                .unwrap();
            assert_code(code, 1);
        }
    }

    #[tokio::test]
    async fn inputs_named_uses_are_left_alone() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/git/ref/tags/v2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "object": { "sha": SHA, "type": "commit" }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/git/matching-refs/tags/v2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&server)
            .await;

        let original = "env:\n  uses: o/r@v2\njobs:\n  test:\n    steps:\n      - uses: o/r@v2\n        with:\n          uses: o/r@v2\n";
        let (dir, file) = repo_with_workflow(original);
        let code = run_with_client(dir.path(), true, true, &client_for(&server))
            .await
            .unwrap();

        assert_code(code, 0);
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            original.replace("- uses: o/r@v2", &format!("- uses: o/r@{SHA} # v2"))
        );
    }

    #[tokio::test]
    async fn lookup_failure_blocks_every_pending_write() {
        for failing_status in [401, 404, 500] {
            for failure_first in [false, true] {
                let server = MockServer::start().await;
                Mock::given(method("GET"))
                    .and(path("/repos/o/available/git/ref/tags/v2"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                        "object": { "sha": SHA, "type": "commit" }
                    })))
                    .mount(&server)
                    .await;
                Mock::given(method("GET"))
                    .and(path("/repos/o/available/git/matching-refs/tags/v2"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
                    .mount(&server)
                    .await;
                Mock::given(method("GET"))
                    .and(path("/repos/o/unavailable/git/ref/tags/v2"))
                    .respond_with(ResponseTemplate::new(failing_status))
                    .mount(&server)
                    .await;
                let good = "jobs:\n  test:\n    steps:\n      - uses: o/available@v2\n";
                let bad = "jobs:\n  test:\n    steps:\n      - uses: o/unavailable@v2\n";
                let (first, second) = if failure_first {
                    (bad, good)
                } else {
                    (good, bad)
                };
                let (dir, file) = repo_with_workflow(first);
                let other = file.with_file_name("other.yml");
                std::fs::write(&other, second).unwrap();
                let code = run_with_client(dir.path(), true, true, &client_for(&server))
                    .await
                    .unwrap();
                assert_code(code, 2);
                assert_eq!(std::fs::read_to_string(file).unwrap(), first);
                assert_eq!(std::fs::read_to_string(other).unwrap(), second);
            }
        }
    }

    #[tokio::test]
    async fn manual_refs_do_not_block_successful_tag_write() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/git/ref/tags/v2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "object": { "sha": SHA, "type": "commit" }
            })))
            .mount(&server)
            .await;
        // Comment refinement is best effort after the immutable SHA is resolved.
        Mock::given(method("GET"))
            .and(path("/repos/o/r/git/matching-refs/tags/v2"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let original = "jobs:\n  test:\n    steps:\n      - uses: o/r@v2\n      - uses: o/manual@main\n      - uses: docker://example/image:stable\n";
        let (dir, file) = repo_with_workflow(original);
        let code = run_with_client(dir.path(), true, true, &client_for(&server))
            .await
            .unwrap();
        assert_code(code, 0);
        assert_eq!(
            std::fs::read_to_string(file).unwrap(),
            original.replace("o/r@v2", &format!("o/r@{SHA} # v2"))
        );
    }
}
