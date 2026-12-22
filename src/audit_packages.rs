//! Package-manager commands that install without naming a version.
//!
//! Each check reads the words of one pipeline stage and returns `None` when
//! the stage does not hold the command, or whether anything it installs is
//! left without a version.

use crate::audit_patterns::pip_git_url_has_ref;
use regex::Regex;
use std::sync::LazyLock;

/// The words after each `program subcommand` in a stage. The command may
/// follow a wrapper or be printed by another one, so it is found anywhere.
fn invocations<'a>(words: &'a [String], programs: &[&str], command: &[&str]) -> Vec<&'a [String]> {
    (0..words.len())
        .filter(|index| {
            let program = words[*index].rsplit(['/', '\\']).next().unwrap_or_default();
            let program = program
                .strip_suffix(".exe")
                .or_else(|| program.strip_suffix(".cmd"))
                .unwrap_or(program);
            programs.contains(&program)
        })
        .filter_map(|index| {
            let arguments = &words[index + 1..];
            arguments
                .get(..command.len())
                .filter(|found| found.iter().zip(command).all(|(word, name)| word == name))
                .map(|_| &arguments[command.len()..])
        })
        .collect()
}

/// A command's operands and option values.
#[derive(Default)]
struct Arguments<'a> {
    operands: Vec<&'a str>,
    options: Vec<(&'a str, Option<&'a str>)>,
}

impl<'a> Arguments<'a> {
    fn parse(words: &'a [String], value_options: &[&str]) -> Self {
        let mut arguments = Self::default();
        let mut words = words.iter().map(String::as_str).peekable();
        while let Some(word) = words.next() {
            if word.starts_with('#') {
                break;
            }
            if matches!(word, ">" | ">>" | "<") {
                // `package>=1.0` without quotes still states a version.
                if words.next().is_some_and(|target| target.starts_with('=')) {
                    arguments.operands.pop();
                }
            } else if word == "-" || !word.starts_with('-') {
                arguments.operands.push(word);
            } else if let Some((name, value)) = word.split_once('=') {
                arguments.options.push((name, Some(value)));
            } else if value_options.contains(&word) {
                arguments.options.push((word, words.next()));
            } else {
                arguments.options.push((word, None));
            }
        }
        arguments
    }

    fn has(&self, names: &[&str]) -> bool {
        self.options.iter().any(|(name, _)| names.contains(name))
    }

    fn values(&self, names: &[&str]) -> Vec<&'a str> {
        self.options
            .iter()
            .filter(|(name, _)| names.contains(name))
            .filter_map(|(_, value)| *value)
            .collect()
    }
}

/// `None` without an invocation, or whether any of them is unpinned.
fn any_unpinned(invocations: Vec<&[String]>, unpinned: impl Fn(&[String]) -> bool) -> Option<bool> {
    (!invocations.is_empty()).then(|| invocations.into_iter().any(unpinned))
}

/// A Python requirement that names a package and nothing else.
fn is_bare_requirement(word: &str) -> bool {
    static BARE_REQUIREMENT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[A-Za-z][A-Za-z0-9._-]*(?:\[[A-Za-z0-9._,\s-]*\])?$").unwrap()
    });
    BARE_REQUIREMENT.is_match(word)
        && ![".whl", ".zip", ".gz", ".tgz", ".txt", ".tar"]
            .iter()
            .any(|extension| word.ends_with(extension))
}

/// Whether the version after `package@` names a release rather than a
/// moving tag such as `latest`. Text the shell fills in is left alone.
fn is_pinned_tag(version: &str) -> bool {
    let version = version.strip_prefix('v').unwrap_or(version);
    !version.starts_with(|character: char| character.is_ascii_alphabetic() || character == '*')
        && !version.is_empty()
}

const PIP_VALUE_OPTIONS: &[&str] = &[
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "-e",
    "--editable",
    "-t",
    "--target",
    "--prefix",
    "--root",
    "--src",
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "--platform",
    "--python-version",
    "--implementation",
    "--abi",
    "--upgrade-strategy",
    "--progress-bar",
    "--cache-dir",
    "--log",
    "--proxy",
    "--retries",
    "--timeout",
    "--exists-action",
    "--trusted-host",
    "--cert",
    "--client-cert",
    "--no-binary",
    "--only-binary",
    "--report",
    "-C",
    "--config-settings",
    "--global-option",
    "--python",
    "--keyring-provider",
    "--use-feature",
    "--use-deprecated",
    "--root-user-action",
    "--group",
];

pub(crate) fn pip_install_unpinned(words: &[String]) -> Option<bool> {
    any_unpinned(
        invocations(words, &["pip", "pip3"], &["install"]),
        |words| {
            let arguments = Arguments::parse(words, PIP_VALUE_OPTIONS);
            // A constraints file may hold the versions.
            !arguments.has(&["-c", "--constraint"])
                && arguments
                    .operands
                    .iter()
                    .any(|word| is_bare_requirement(word))
        },
    )
}

pub(crate) fn pip_git_unpinned(words: &[String]) -> Option<bool> {
    let urls: Vec<&String> = invocations(words, &["pip", "pip3"], &["install"])
        .into_iter()
        .flatten()
        .filter(|word| word.contains("git+http"))
        .collect();
    (!urls.is_empty()).then(|| urls.iter().any(|url| !pip_git_url_has_ref(url)))
}

pub(crate) fn npm_install_unpinned(words: &[String]) -> Option<bool> {
    let mut found = invocations(words, &["npm"], &["install"]);
    found.extend(invocations(words, &["npm"], &["i"]));
    any_unpinned(found, |words| {
        Arguments::parse(
            words,
            &[
                "--prefix",
                "-C",
                "--registry",
                "--cache",
                "--tag",
                "--omit",
                "--include",
                "-w",
                "--workspace",
                "--loglevel",
                "--userconfig",
                "--globalconfig",
                "--install-strategy",
                "--before",
                "--script-shell",
                "--otp",
                "--audit-level",
                "--fetch-retries",
                "--fetch-timeout",
                "--cpu",
                "--os",
                "--libc",
                "--location",
                "--scope",
            ],
        )
        .operands
        .iter()
        .any(|word| is_unpinned_npm_package(word))
    })
}

fn is_unpinned_npm_package(word: &str) -> bool {
    static NPM_PACKAGE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:@[A-Za-z][\w.-]*/)?[A-Za-z][\w.-]*(?:@(?P<version>[^:/]*))?$").unwrap()
    });
    // `alias@npm:package@version` installs the package after the alias.
    let package = word
        .split_once("@npm:")
        .map_or(word, |(_, package)| package);
    NPM_PACKAGE
        .captures(package)
        .is_some_and(|package| match package.name("version") {
            Some(version) => !is_pinned_tag(version.as_str()),
            None => !word.ends_with(".tgz"),
        })
}

pub(crate) fn npx_unpinned(words: &[String]) -> Option<bool> {
    any_unpinned(invocations(words, &["npx"], &[]), |words| {
        const VALUE_OPTIONS: &[&str] = &[
            "-p",
            "--package",
            "-c",
            "--call",
            "-w",
            "--workspace",
            "--prefix",
            "--registry",
            "--cache",
            "--userconfig",
            "--shell",
        ];
        // The tool's own arguments follow its name.
        let mut end = 0;
        while words.get(end).is_some_and(|word| word.starts_with('-')) {
            end += 1 + usize::from(VALUE_OPTIONS.contains(&words[end].as_str()));
        }
        let arguments = Arguments::parse(&words[..words.len().min(end + 1)], VALUE_OPTIONS);
        if arguments.has(&["--no-install", "--no", "--offline"]) {
            return false;
        }
        let packages = arguments.values(&["-p", "--package"]);
        let installs = if packages.is_empty() {
            &arguments.operands
        } else {
            &packages
        };
        // A tool run at once needs a version that is written out.
        installs
            .iter()
            .any(|word| is_unpinned_npm_package(word) || has_unwritten_version(word))
    })
}

fn has_unwritten_version(word: &str) -> bool {
    word.starts_with(|character: char| character == '@' || character.is_ascii_alphabetic())
        && word[1..].rsplit_once('@').is_some_and(|(_, version)| {
            let version = version.strip_prefix('v').unwrap_or(version);
            !version.starts_with(|character: char| character.is_ascii_digit())
        })
}

pub(crate) fn cargo_install_unpinned(words: &[String]) -> Option<bool> {
    any_unpinned(invocations(words, &["cargo"], &["install"]), |words| {
        let arguments = Arguments::parse(
            words,
            &[
                "--version",
                "--vers",
                "--git",
                "--branch",
                "--tag",
                "--rev",
                "--path",
                "--root",
                "--registry",
                "--index",
                "-F",
                "--features",
                "--bin",
                "--example",
                "--target",
                "--target-dir",
                "--profile",
                "-j",
                "--jobs",
                "--config",
                "-Z",
                "--color",
                "--message-format",
            ],
        );
        !arguments.has(&["--version", "--vers", "--path", "--git"])
            && arguments.operands.iter().any(|word| {
                word.starts_with(|character: char| character.is_ascii_alphabetic())
                    && word.chars().all(|character| {
                        character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
                    })
            })
    })
}

pub(crate) fn gem_install_unpinned(words: &[String]) -> Option<bool> {
    any_unpinned(invocations(words, &["gem"], &["install"]), |words| {
        let arguments = Arguments::parse(
            words,
            &[
                "-v",
                "--version",
                "-i",
                "--install-dir",
                "-n",
                "--bindir",
                "--platform",
                "-P",
                "--trust-policy",
                "-s",
                "--source",
                "--build-root",
                "-g",
                "--file",
                "-p",
                "--http-proxy",
                "--document",
            ],
        );
        let states = |option: &str, accepted: &[char]| {
            arguments.values(&[option]).iter().any(|version| {
                version.trim_start().starts_with(|character: char| {
                    character.is_ascii_digit() || accepted.contains(&character)
                })
            })
        };
        let pinned = states("-v", &['='])
            || states("--version", &['=', '$', '~'])
            || arguments.options.iter().any(|(option, _)| {
                option.strip_prefix("-v").is_some_and(|version| {
                    version.starts_with(|character: char| character.is_ascii_digit())
                })
            });
        !pinned
            && arguments.operands.iter().any(|word| {
                word.starts_with(|character: char| character.is_ascii_alphabetic())
                    && word.chars().all(|character| {
                        character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
                    })
            })
    })
}

const UV_VALUE_OPTIONS: &[&str] = &[
    "--from",
    "--with",
    "--with-editable",
    "--with-requirements",
    "-w",
    "-p",
    "--python",
    "--index",
    "--default-index",
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "--cache-dir",
    "--config-file",
    "--directory",
    "--project",
    "--env-file",
    "-P",
    "--upgrade-package",
    "--refresh-package",
    "--exclude-newer",
    "-C",
    "--config-setting",
    "--color",
];

/// pipx has its own: `-f` is `--force` there, not uv's `--find-links`.
const PIPX_VALUE_OPTIONS: &[&str] = &[
    "--python",
    "--fetch-python",
    "-i",
    "--index-url",
    "--pip-args",
    "--preinstall",
    "--suffix",
    "--include-resources-from",
    "--app",
    "--lock",
    "--upgrade-strategy",
    "--cooldown",
    "--backend",
    "--output",
];

/// Whether a tool named to pipx or uv has no version.
fn is_unpinned_tool(word: &str) -> bool {
    if word.contains("git+http") {
        return !pip_git_url_has_ref(word);
    }
    match word.split_once('@') {
        Some((name, version)) => {
            is_bare_requirement(name) && !version.contains(':') && !is_pinned_tag(version)
        }
        None => is_bare_requirement(word),
    }
}

pub(crate) fn pipx_install_unpinned(words: &[String]) -> Option<bool> {
    any_unpinned(invocations(words, &["pipx"], &["install"]), |words| {
        Arguments::parse(words, PIPX_VALUE_OPTIONS)
            .operands
            .iter()
            .any(|word| !word.contains("git+http") && is_unpinned_tool(word))
    })
}

pub(crate) fn uv_tool_install_unpinned(words: &[String]) -> Option<bool> {
    any_unpinned(invocations(words, &["uv"], &["tool", "install"]), |words| {
        let arguments = Arguments::parse(words, UV_VALUE_OPTIONS);
        let sources = arguments.values(&["--from"]);
        let installs = if sources.is_empty() {
            &arguments.operands
        } else {
            &sources
        };
        installs
            .iter()
            .any(|word| !word.contains("git+http") && is_unpinned_tool(word))
    })
}

pub(crate) fn uvx_unpinned(words: &[String]) -> Option<bool> {
    any_unpinned(invocations(words, &["uvx"], &[]), |words| {
        let mut end = 0;
        while words.get(end).is_some_and(|word| word.starts_with('-')) {
            end += 1 + usize::from(UV_VALUE_OPTIONS.contains(&words[end].as_str()));
        }
        let arguments = Arguments::parse(&words[..words.len().min(end + 1)], UV_VALUE_OPTIONS);
        let sources = arguments.values(&["--from"]);
        let installs = if sources.is_empty() {
            &arguments.operands
        } else {
            &sources
        };
        installs.iter().any(|word| {
            is_unpinned_tool(word) || !word.contains("git+http") && has_unwritten_version(word)
        })
    })
}

pub(crate) fn powershell_install_unpinned(words: &[String]) -> Option<bool> {
    let command = words.iter().position(|word| {
        word.eq_ignore_ascii_case("Install-Module") || word.eq_ignore_ascii_case("Install-Script")
    })?;
    let arguments = &words[command + 1..];
    Some(!arguments.iter().enumerate().any(|(index, word)| {
        let (name, attached) = word.split_once(':').unwrap_or((word, ""));
        name.eq_ignore_ascii_case("-RequiredVersion")
            && (!attached.is_empty() || arguments.get(index + 1).is_some())
    }))
}

/// Whether a `gh release download` names no release tag.
pub(crate) fn gh_release_unpinned(words: &[String]) -> Option<bool> {
    any_unpinned(
        invocations(words, &["gh"], &["release", "download"]),
        |words| {
            let arguments = Arguments::parse(
                words,
                &[
                    "-R",
                    "--repo",
                    "-p",
                    "--pattern",
                    "-D",
                    "--dir",
                    "-O",
                    "--output",
                    "-A",
                    "--archive",
                    // Not a `gh` option, but read as the tag it names.
                    "--tag",
                ],
            );
            let tags = arguments.values(&["--tag"]);
            !tags
                .first()
                .or_else(|| arguments.operands.first())
                .is_some_and(|tag| crate::audit_patterns::looks_like_version_token(tag))
        },
    )
}
