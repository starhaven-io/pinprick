//! What the JavaScript and Python workers report about the calls in a source
//! that fetch at runtime.

use crate::audit_shell::{executed_word_index, nested_stage_words};

/// Stands for text that is not known, spelled like an expansion so that the
/// shell and URL rules read it as one.
pub(crate) const DYNAMIC: &str = "${dynamic}";

/// Values followed for one expression, and the length of each.
const MAX_TEXTS: usize = 8;
const MAX_TEXT_BYTES: usize = 4096;

/// Expressions followed for one source, which bounds what names that lead to
/// each other cost.
pub(crate) const MAX_STEPS: usize = 1 << 22;

/// What a worker made of a source.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) enum Reading {
    Read(SourceFetches),
    /// It does not parse.
    Invalid,
    /// The worker gave no answer.
    Failed,
}

impl Reading {
    pub(crate) fn fetches(&self) -> Option<&SourceFetches> {
        match self {
            Self::Read(fetches) => Some(fetches),
            Self::Invalid | Self::Failed => None,
        }
    }
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct SourceFetches {
    pub(crate) calls: Vec<FetchCall>,
    /// Byte ranges whose quotes and slashes open nothing: comments and
    /// regular expression literals.
    pub(crate) opaque: Vec<(usize, usize)>,
    /// Whether `MAX_STEPS` was enough to follow every name.
    pub(crate) complete: bool,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct FetchCall {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) callee_end: usize,
    pub(crate) kind: FetchKind,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) enum FetchKind {
    /// Runs `curl` or `wget`.
    Command,
    Request {
        client: String,
        /// What its URL may be, with `DYNAMIC` for unknown parts.
        urls: Vec<String>,
        /// Whether the function is known to make requests, rather than only
        /// named like one that does.
        known: bool,
    },
}

/// Keeps a bounded number of distinct texts of bounded length, and at least
/// one: an expression nothing is known about has an unknown text.
pub(crate) fn bounded(texts: Vec<String>) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for mut text in texts {
        if text.len() > MAX_TEXT_BYTES {
            let mut end = MAX_TEXT_BYTES;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
            text.push_str(DYNAMIC);
        }
        if !kept.contains(&text) {
            kept.push(text);
        }
        if kept.len() == MAX_TEXTS {
            break;
        }
    }
    if kept.is_empty() {
        kept.push(DYNAMIC.to_string());
    }
    kept
}

/// Every text of `left` followed by every text of `right`.
pub(crate) fn combine(left: &[String], right: &[String]) -> Vec<String> {
    bounded(
        left.iter()
            .flat_map(|left| right.iter().map(move |right| format!("{left}{right}")))
            .take(MAX_TEXTS)
            .collect(),
    )
}

/// Whether a script runs `curl` or `wget`.
pub(crate) fn script_downloads(script: &str) -> bool {
    script_downloads_within(script, 0)
}

/// Whether a command, given as its words, runs `curl` or `wget`.
pub(crate) fn words_download(words: &[String]) -> bool {
    words_download_within(words, 0)
}

const MAX_SCRIPT_DEPTH: usize = 8;

fn script_downloads_within(script: &str, depth: usize) -> bool {
    (script.contains("curl") || script.contains("wget"))
        && nested_stage_words(script, false)
            .iter()
            .any(|words| words_download_within(words, depth))
}

fn words_download_within(words: &[String], depth: usize) -> bool {
    let Some(index) = executed_word_index(words) else {
        return false;
    };
    let arguments = &words[index + 1..];
    let is_download = |word: &str| {
        let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
        matches!(name.strip_suffix(".exe").unwrap_or(name), "curl" | "wget")
    };
    if is_download(&words[index]) {
        // Asking for its version or help fetches nothing.
        return arguments.is_empty()
            || !arguments
                .iter()
                .all(|word| matches!(word.as_str(), "--version" | "-V" | "--help" | "-h"));
    }
    if words[index] == "xargs" && arguments.iter().any(|word| is_download(word)) {
        return true;
    }
    depth < MAX_SCRIPT_DEPTH
        && arguments.windows(2).any(|pair| {
            let option = pair[0].as_str();
            let runs_script = option.eq_ignore_ascii_case("/c")
                || option.eq_ignore_ascii_case("-command")
                || option.len() <= 6
                    && option.starts_with('-')
                    && !option.starts_with("--")
                    && option.ends_with('c');
            runs_script && script_downloads_within(&pair[1], depth + 1)
        })
}
