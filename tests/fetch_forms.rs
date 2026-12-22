//! Each fixture is one script or source and the findings it must have, as
//! severity and category. A script is a workflow step; anything else is the
//! entry point of a local action.

mod common;

use std::collections::HashMap;
use std::fs;

use serde_json::Value;

fn workflow(step: &str) -> String {
    format!("on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n{step}")
}

fn action_yml(file: &str) -> String {
    let runs = match file.rsplit_once('.') {
        Some((_, "py")) => format!(
            "  using: composite\n  steps:\n    - shell: bash\n      run: python3 \"$GITHUB_ACTION_PATH/{file}\"\n"
        ),
        Some(_) => format!("  using: node24\n  main: {file}\n"),
        None => format!("  using: docker\n  image: {file}\n"),
    };
    format!("name: a\nruns:\n{runs}")
}

#[test]
fn fetch_forms_have_their_findings() {
    let fixtures: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/fetch_forms.json")).unwrap();
    let repo = common::repo_with_workflows(&[]);
    for (index, fixture) in fixtures.iter().enumerate() {
        let file = fixture["file"].as_str().unwrap();
        let source = fixture["source"].as_str().unwrap();
        let step = if let Some(extension) = file.strip_prefix("run.") {
            let shell = match extension {
                "ps1" => "pwsh",
                "py" => "python",
                _ => "bash",
            };
            let script: String = source
                .lines()
                .map(|line| format!("          {line}\n"))
                .collect();
            format!("      - shell: {shell}\n        run: |\n{script}")
        } else {
            let action = repo.path().join(format!("a{index}"));
            let entry = action.join(file);
            fs::create_dir_all(entry.parent().unwrap()).unwrap();
            fs::write(entry, source).unwrap();
            fs::write(action.join("action.yml"), action_yml(file)).unwrap();
            format!("      - uses: ./a{index}\n")
        };
        fs::write(
            repo.path().join(format!(".github/workflows/w{index}.yml")),
            workflow(&step),
        )
        .unwrap();
    }

    let output = common::pinprick_cmd()
        .args(["--json", "audit", "--no-repo-config"])
        .arg(repo.path())
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["coverage_complete"], true,
        "a fixture was not read in full"
    );
    let mut reported: HashMap<String, Vec<String>> = HashMap::new();
    for finding in report["findings"].as_array().unwrap() {
        let field = |name: &str| finding[name].as_str().unwrap_or_default().to_string();
        let source = [field("action"), field("source_file")]
            .iter()
            .find_map(|text| {
                text.strip_prefix("./a")
                    .or_else(|| text.rsplit('/').next()?.strip_prefix('w'))
                    .map(|rest| rest.trim_end_matches(".yml").to_string())
            })
            .unwrap_or_else(|| panic!("no fixture for {finding}"));
        reported.entry(source).or_default().push(format!(
            "{} {}",
            field("severity"),
            field("category")
        ));
    }

    let violations: Vec<String> = fixtures
        .iter()
        .enumerate()
        .filter_map(|(index, fixture)| {
            let mut found = reported.remove(&index.to_string()).unwrap_or_default();
            found.sort();
            let expected = fixture["reports"].as_array().unwrap();
            (found != *expected).then(|| {
                format!(
                    "{}: expected {expected:?}, found {found:?}",
                    fixture["name"]
                        .as_str()
                        .unwrap_or(&fixture["source"].to_string())
                )
            })
        })
        .collect();
    assert!(
        violations.is_empty() && reported.is_empty(),
        "{} of {} fixtures:\n{}\n{reported:?}",
        violations.len(),
        fixtures.len(),
        violations.join("\n")
    );
}
