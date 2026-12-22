//! Shell tokenizer and target-extraction layer for the audit scanners.
//!
//! Splits shell text into logical lines, pipelines, and commands, then
//! answers the questions the pattern layer asks of that structure: where a
//! fetch writes its output, whether a checksum command verifies that target,
//! whether a `git clone` is bound to a SHA checkout, and whether a fetch is
//! piped into `jq`.

use crate::audit_patterns::{URL_RE, git_clone_has_pinned_ref, has_checksum_verify};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

static INLINE_DIGEST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:[0-9a-f]{64}|[0-9a-f]{128})$").unwrap());
static POWERSHELL_FILE_HASH_LITERAL_COMPARE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?ix)\(\s*Get-FileHash(?:\s+-(?:Literal)?Path)?\s+"#,
        r#"(?P<target>"[^\"]+"|'[^']+'|[^\s)]+)"#,
        r#"(?:\s+-Algorithm\s+[A-Za-z0-9-]+)?\s*\)\.Hash\s*"#,
        r#"-(?:c)?(?:eq|ne)\s+["']?(?:[0-9a-f]{64}|[0-9a-f]{128})["']?"#,
    ))
    .unwrap()
});

pub(crate) const UNKNOWN_FETCH_OUTPUT: &str = "<unknown runtime fetch output>";

/// Whether a shell source line is a pure comment and thus never executed.
/// Trailing comments on a command line are not covered — stripping an
/// unquoted `#` would require full shell tokenization and risks hiding a
/// real payload embedded in a quoted string.
pub(crate) fn is_shell_comment_line(line: &str) -> bool {
    line.trim_start().starts_with('#')
}

/// Join shell lines ending in `\` into a single logical line, anchored at the
/// 0-based index of the first physical line.
pub(crate) fn join_continuations(content: &str) -> Vec<(usize, String)> {
    join_source_continuations(content, false)
}

pub(crate) fn join_docker_continuations(content: &str) -> Vec<(usize, String)> {
    join_source_continuations(content, true)
}

fn join_source_continuations(content: &str, dockerfile: bool) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut pending: Option<(usize, String)> = None;
    let mut grouped_lines = 0;
    for (i, raw) in content.lines().enumerate() {
        // Docker removes full comment lines before resolving continuations.
        if dockerfile && is_shell_comment_line(raw) {
            continue;
        }
        let trimmed_end = raw.trim_end();
        // A comment never continues onto the next line — a trailing backslash
        // is just comment text, so the next line is a new command. Joining it
        // into the comment would hide it from the scan.
        let backslash_continuation = trimmed_end.ends_with('\\');
        let operator_continuation = ends_with_pipeline_operator(trimmed_end);
        let backtick_continuation = !dockerfile && ends_with_powershell_continuation(trimmed_end);
        let mut is_continuation =
            (backslash_continuation || operator_continuation || backtick_continuation)
                && !(pending.is_none() && is_shell_comment_line(raw));
        let body = if backslash_continuation || backtick_continuation {
            &trimmed_end[..trimmed_end.len() - 1]
        } else {
            raw
        };
        match pending.as_mut() {
            Some((_, buf)) => {
                buf.push(' ');
                buf.push_str(body.trim());
            }
            // PowerShell 7 also continues a command at a line's leading pipe.
            None if !dockerfile
                && raw.trim_start().starts_with('|')
                && !raw.trim_start().starts_with("||")
                && out
                    .last()
                    .is_some_and(|(_, line)| POWERSHELL_FETCH_RE.is_match(line)) =>
            {
                pending = out
                    .pop()
                    .map(|(start, line)| (start, format!("{line} {}", body.trim())));
            }
            None => {
                grouped_lines = 0;
                pending = Some((i, body.to_string()));
            }
        }
        if !is_continuation
            && !dockerfile
            && grouped_lines < MAX_GROUPED_LINES
            && pending
                .as_ref()
                .is_some_and(|(_, line)| powershell_fetch_leaves_group_open(line))
        {
            grouped_lines += 1;
            is_continuation = true;
        }
        if !is_continuation && let Some((start, buf)) = pending.take() {
            out.push((start, buf));
        }
    }
    if let Some(p) = pending {
        out.push(p);
    }
    out
}

/// A PowerShell fetch or the cmdlets that run what one returns.
static POWERSHELL_FETCH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:Invoke-WebRequest|iwr|Invoke-RestMethod|irm|Start-BitsTransfer|DownloadFile|DownloadString|Install-Module|Install-Script|Invoke-Expression|iex)\b|\[scriptblock\]::Create",
    )
    .unwrap()
});

/// Lines an open PowerShell group may take in, so that one stray parenthesis
/// cannot join the rest of a script.
const MAX_GROUPED_LINES: usize = 20;

/// A Dockerfile `RUN` instruction's here-documents, each with the 0-based line
/// its text starts at, by the line the instruction starts at.
pub(crate) fn docker_run_documents(content: &str) -> Vec<(usize, Vec<(usize, String)>)> {
    let physical: Vec<&str> = content.lines().collect();
    let mut runs = Vec::new();
    let mut resume = 0;
    for (start, line) in join_docker_continuations(content) {
        // A here-document's own lines are no instructions.
        if start < resume
            || !line
                .split_whitespace()
                .next()
                .is_some_and(|instruction| instruction.eq_ignore_ascii_case("RUN"))
        {
            continue;
        }
        let code: Vec<char> = line.chars().collect();
        let mut nesting = ShellNesting::default();
        let mut delimiters = Vec::new();
        let mut index = 0;
        while index < code.len() {
            if nesting.in_code() && code[index] == '<' && code.get(index + 1) == Some(&'<') {
                if code.get(index + 2) == Some(&'<') {
                    index += 3;
                    continue;
                }
                if let Some((delimiter, strips_tabs, end)) = document_delimiter(&code, index + 2) {
                    delimiters.push((delimiter, strips_tabs));
                    index = end;
                    continue;
                }
            }
            index = nesting.advance(&code, index, false);
        }
        // The text follows the instruction's last physical line.
        let mut next = start;
        while physical.get(next).is_some_and(|line| {
            let line = line.trim_end();
            line.ends_with('\\') || ends_with_pipeline_operator(line) || is_shell_comment_line(line)
        }) {
            next += 1;
        }
        next += 1;
        let mut documents = Vec::new();
        for (delimiter, strips_tabs) in delimiters {
            let strip = |line: &str| -> String {
                if strips_tabs {
                    line.trim_start_matches('\t').to_string()
                } else {
                    line.to_string()
                }
            };
            let Some(length) = physical
                .get(next..)
                .and_then(|lines| lines.iter().position(|line| strip(line) == delimiter))
            else {
                // Without an end, what follows is read as instructions.
                break;
            };
            let text: Vec<String> = physical[next..next + length]
                .iter()
                .map(|line| strip(line))
                .collect();
            documents.push((next, text.join("\n")));
            next += length + 1;
        }
        if !documents.is_empty() {
            resume = next;
            runs.push((start, documents));
        }
    }
    runs
}

/// PowerShell continues a line at a final backtick. A POSIX line that ends
/// the same way opens a substitution, whose first command follows.
fn ends_with_powershell_continuation(line: &str) -> bool {
    line.strip_suffix('`').is_some_and(|line| {
        line.ends_with(char::is_whitespace) && line.matches('`').count().is_multiple_of(2)
    })
}

/// Whether a PowerShell fetch on `line` still waits for a closing parenthesis.
fn powershell_fetch_leaves_group_open(line: &str) -> bool {
    if !line.contains('(') || is_shell_comment_line(line) || !POWERSHELL_FETCH_RE.is_match(line) {
        return false;
    }
    let mut quote = None;
    let mut open = 0usize;
    for character in line.chars() {
        match quote {
            Some(closing) if character == closing => quote = None,
            Some(_) => {}
            None => match character {
                '\'' | '"' => quote = Some(character),
                '(' => open += 1,
                ')' => open = open.saturating_sub(1),
                _ => {}
            },
        }
    }
    open > 0
}

fn ends_with_pipeline_operator(line: &str) -> bool {
    line.ends_with('|') || line.ends_with("|&") || line.ends_with("&&") || line.ends_with("||")
}

#[derive(Debug, Clone)]
struct ShellCommand {
    text: String,
    stages: Vec<ShellStage>,
    following_control: Option<ShellControl>,
}

#[derive(Debug, Clone)]
struct ShellStage {
    text: String,
    words: Vec<String>,
}

#[derive(Debug, Clone)]
struct GitCloneCommand {
    dir: Option<String>,
    command_index: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShellControl {
    And,
    Or,
    Sequence,
    Background,
}

fn parse_shell_line(line: &str) -> Vec<ShellCommand> {
    split_shell_control_parts(line)
        .into_iter()
        .filter_map(|(command, following_control)| {
            let stages: Vec<ShellStage> = split_shell_pipeline(&command)
                .into_iter()
                .map(|stage| ShellStage {
                    words: shell_words(&stage),
                    text: stage,
                })
                .collect();
            if stages.is_empty() {
                None
            } else {
                Some(ShellCommand {
                    text: command,
                    stages,
                    following_control,
                })
            }
        })
        .collect()
}

#[cfg(test)]
fn split_shell_control(line: &str) -> Vec<String> {
    split_shell_control_parts(line)
        .into_iter()
        .map(|(command, _)| command)
        .collect()
}

fn split_shell_control_parts(line: &str) -> Vec<(String, Option<ShellControl>)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut quote: Option<char> = None;
    let mut escaped = false;

    while let Some(ch) = chars.next() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            current.push(ch);
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            current.push(ch);
            if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            current.push(ch);
            continue;
        }

        let control = match ch {
            ';' => Some(ShellControl::Sequence),
            '&' if chars.peek() == Some(&'&') => {
                chars.next();
                Some(ShellControl::And)
            }
            '|' if chars.peek() == Some(&'|') => {
                chars.next();
                Some(ShellControl::Or)
            }
            '&' if chars.peek() != Some(&'>') && !current.trim_end().ends_with(['>', '|']) => {
                Some(ShellControl::Background)
            }
            _ => None,
        };
        if let Some(control) = control {
            let part = current.trim();
            if !part.is_empty() {
                out.push((part.to_string(), Some(control)));
            }
            current.clear();
        } else {
            current.push(ch);
        }
    }

    let part = current.trim();
    if !part.is_empty() {
        out.push((part.to_string(), None));
    }
    out
}

fn split_shell_pipeline(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut quote: Option<char> = None;
    let mut escaped = false;

    while let Some(ch) = chars.next() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            current.push(ch);
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            current.push(ch);
            if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            current.push(ch);
            continue;
        }

        if ch == '|' && chars.peek() != Some(&'|') {
            push_shell_part(&mut out, &mut current);
            if chars.peek() == Some(&'&') {
                chars.next();
            }
        } else {
            current.push(ch);
        }
    }

    push_shell_part(&mut out, &mut current);
    out
}

fn push_shell_part(out: &mut Vec<String>, current: &mut String) {
    let part = current.trim();
    if !part.is_empty() {
        out.push(part.to_string());
    }
    current.clear();
}

/// One command of a script, without its comments, line continuations or the
/// text of its here-documents.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ScriptCommand {
    /// Runs only after `&&` or `||`.
    pub(crate) conditional: bool,
    pub(crate) text: String,
    pub(crate) documents: Vec<String>,
}

/// A script's commands, and whether it ends outside every quote,
/// substitution and here-document. One that does not was misread, so the
/// last command may hold others.
#[derive(Debug, Default)]
pub(crate) struct ScriptCommands {
    pub(crate) commands: Vec<ScriptCommand>,
    pub(crate) closed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Nesting {
    Quote,
    /// `$(`, with how many of its parentheses are open.
    Substitution(usize),
    Parameter,
    Backtick,
}

/// The quotes and expansions around a position in shell code.
#[derive(Default)]
struct ShellNesting {
    stack: Vec<Nesting>,
    unterminated: bool,
}

impl ShellNesting {
    fn quoted(&self) -> bool {
        self.stack.last() == Some(&Nesting::Quote)
    }

    /// Whether text here is code rather than part of a word.
    fn in_code(&self) -> bool {
        !matches!(self.stack.last(), Some(Nesting::Quote | Nesting::Parameter))
    }

    fn substitutes(&self) -> bool {
        self.stack
            .iter()
            .any(|nesting| matches!(nesting, Nesting::Substitution(_) | Nesting::Backtick))
    }

    /// Reads one character, or one escape, single-quoted string or opening
    /// delimiter, and returns the position after it.
    fn advance(&mut self, code: &[char], index: usize, powershell: bool) -> usize {
        let next = code.get(index + 1).copied();
        match code[index] {
            '`' if powershell => return (index + 2).min(code.len()),
            '\\' if !powershell => return (index + 2).min(code.len()),
            '"' if self.quoted() => {
                self.stack.pop();
            }
            '"' => self.stack.push(Nesting::Quote),
            '\'' if !self.quoted()
                && !matches!(
                    self.stack.as_slice(),
                    [.., Nesting::Quote, Nesting::Parameter]
                ) =>
            {
                let escapes = !powershell && index > 0 && code[index - 1] == '$';
                let mut end = index + 1;
                while let Some(character) = code.get(end) {
                    match character {
                        '\'' => return end + 1,
                        '\\' if escapes => end += 2,
                        _ => end += 1,
                    }
                }
                self.unterminated = true;
                return code.len();
            }
            '`' => match self
                .stack
                .iter()
                .rposition(|nesting| *nesting == Nesting::Backtick)
            {
                Some(open) => self.stack.truncate(open),
                None => self.stack.push(Nesting::Backtick),
            },
            '$' if next == Some('(') => {
                self.stack.push(Nesting::Substitution(1));
                return index + 2;
            }
            '$' if next == Some('{') => {
                self.stack.push(Nesting::Parameter);
                return index + 2;
            }
            '}' if self.stack.last() == Some(&Nesting::Parameter) => {
                self.stack.pop();
            }
            '(' => {
                if let Some(Nesting::Substitution(open)) = self.stack.last_mut() {
                    *open += 1;
                }
            }
            ')' => {
                if let Some(Nesting::Substitution(open)) = self.stack.last_mut() {
                    *open -= 1;
                    if *open == 0 {
                        self.stack.pop();
                    }
                }
            }
            _ => {}
        }
        index + 1
    }
}

/// Splits a script into commands. Command substitutions stay whole in the
/// command that holds them.
pub(crate) fn script_commands(script: &str, powershell: bool) -> ScriptCommands {
    let code: Vec<char> = script.chars().collect();
    let arithmetic = arithmetic_ends(&code);
    let mut nesting = ShellNesting::default();
    let mut out = ScriptCommands::default();
    let mut current = ScriptCommand::default();
    // Each here-document's delimiter, whether its tabs are stripped, and the
    // command that reads it.
    let mut pending: Vec<(String, bool, usize)> = Vec::new();
    let mut index = 0;
    while let Some(&character) = code.get(index) {
        let next = code.get(index + 1).copied();
        let escape = if powershell { '`' } else { '\\' };
        if character == escape && next == Some('\n') {
            index += 2;
            continue;
        }
        let opens = index + usize::from(character == '$');
        if (opens > index || nesting.in_code())
            && let Some(end) = arithmetic.get(&opens).filter(|_| !powershell)
        {
            current.text.extend(&code[index..*end]);
            index = *end;
            continue;
        }
        if nesting.in_code() {
            if let Some(end) = comment_end(&code, index, powershell, &nesting) {
                index = end;
                continue;
            }
            if powershell && let Some((text, end)) = here_string(&code, index) {
                nesting.unterminated |= end.is_none();
                current.text.push('"');
                current.text.push_str(&text.replace(['"', '\n'], " "));
                current.text.push('"');
                current.documents.push(text);
                index = end.unwrap_or(code.len());
                continue;
            }
            if !powershell && character == '<' && next == Some('<') {
                if code.get(index + 2) == Some(&'<') {
                    current.text.push_str("<<<");
                    index += 3;
                    continue;
                }
                if let Some((delimiter, strips_tabs, end)) = document_delimiter(&code, index + 2) {
                    pending.push((delimiter, strips_tabs, out.commands.len()));
                    // The text itself is scanned apart from the command.
                    current.text.push_str("</dev/stdin");
                    index = end;
                    continue;
                }
            }
        }
        if character == '\n' && !pending.is_empty() {
            index += 1;
            for (delimiter, strips_tabs, reader) in pending.drain(..) {
                let (document, end) = document_text(&code, index, &delimiter, strips_tabs);
                nesting.unterminated |= end.is_none();
                index = end.unwrap_or(code.len());
                match out.commands.get_mut(reader) {
                    Some(command) => command.documents.push(document),
                    None => current.documents.push(document),
                }
            }
            // The line break after the command still ends it.
            index -= 1;
            if code.get(index) != Some(&'\n') {
                break;
            }
        }
        if nesting.stack.is_empty() {
            let doubled = matches!(character, '&' | '|') && next == Some(character);
            // `&>`, `>&`, `<&` and `|&` redirect rather than end a command.
            let background = !powershell
                && character == '&'
                && !doubled
                && next != Some('>')
                && !index
                    .checked_sub(1)
                    .is_some_and(|previous| matches!(code[previous], '>' | '<' | '|'));
            if matches!(character, ';' | '\n') || doubled || background {
                index += 1 + usize::from(doubled);
                let text = current.text.trim();
                // An operator at the end of a line continues it.
                if character == '\n' && (text.is_empty() || text.ends_with('|')) {
                    current.text.push(' ');
                    continue;
                }
                if !text.is_empty() {
                    current.text = text.to_string();
                    out.commands.push(std::mem::take(&mut current));
                }
                current.conditional = doubled;
                continue;
            }
        }
        let end = nesting.advance(&code, index, powershell);
        current.text.extend(&code[index..end]);
        index = end;
    }
    current.text = current.text.trim().to_string();
    if !current.text.is_empty() {
        out.commands.push(current);
    }
    out.closed = nesting.stack.is_empty() && !nesting.unterminated && pending.is_empty();
    out
}

/// The bodies of a command's outermost `$(...)` and backtick substitutions,
/// including any inside a quoted string another shell may run.
pub(crate) fn command_substitutions(command: &str, powershell: bool) -> Vec<String> {
    let code: Vec<char> = command.chars().collect();
    let mut bodies = Vec::new();
    let mut index = 0;
    while index < code.len() {
        let opened = match code[index] {
            '$' if code.get(index + 1) == Some(&'(') => 2,
            '`' if !powershell => 1,
            _ => {
                index += 1;
                continue;
            }
        };
        let start = index + opened;
        let mut nesting = ShellNesting::default();
        index = nesting.advance(&code, index, powershell);
        let mut end = index;
        while index < code.len() && nesting.substitutes() {
            end = index;
            index = nesting.advance(&code, index, powershell);
        }
        // Unterminated text is kept: it may still be a command.
        if nesting.substitutes() || nesting.unterminated {
            end = code.len();
        }
        bodies.push(code[start.min(end)..end].iter().collect());
    }
    bodies
}

/// One level of a script: its own pipelines, and the text nested in them.
#[derive(Default)]
struct ScriptLayer {
    /// Each command's pipeline stages.
    commands: Vec<Vec<String>>,
    /// The scripts in its groups and substitutions.
    scripts: Vec<String>,
    /// The contents of its quoted strings and parameter expansions.
    strings: Vec<String>,
    /// Whether every quote and substitution ends.
    closed: bool,
}

fn script_layer(script: &str) -> ScriptLayer {
    let code: Vec<char> = script.chars().collect();
    let groups = command_groups(&code);
    let mut layer = ScriptLayer::default();
    let mut stages: Vec<String> = Vec::new();
    let mut stage = String::new();
    let mut nesting = ShellNesting::default();
    // Where the outermost quote or expansion opened, and whether it is a script.
    let mut opened: Option<(usize, bool)> = None;
    let mut index = 0;
    while let Some(&character) = code.get(index) {
        let next = code.get(index + 1).copied();
        let outside = nesting.stack.is_empty();
        if outside {
            if let Some(&close) = groups.get(&index) {
                // `name=(…)` lists an array's words.
                if index == 0 || code[index - 1] != '=' {
                    layer.scripts.push(code[index + 1..close].iter().collect());
                }
                stage.extend(&code[index..=close]);
                index = close + 1;
                continue;
            }
            let previous = index.checked_sub(1).map(|previous| code[previous]);
            let (ends_command, length) = match character {
                ';' | '\n' => (true, 1),
                '&' if next == Some('&') => (true, 2),
                '|' if next == Some('|') => (true, 2),
                '&' if next != Some('>') && !matches!(previous, Some('>' | '<')) => (true, 1),
                '|' => (false, 1 + usize::from(next == Some('&'))),
                _ => (false, 0),
            };
            if length > 0 {
                push_shell_part(&mut stages, &mut stage);
                if ends_command && !stages.is_empty() {
                    layer.commands.push(std::mem::take(&mut stages));
                }
                index += length;
                continue;
            }
        }
        let end = nesting.advance(&code, index, false);
        if outside {
            match character {
                '\'' if !nesting.unterminated => layer
                    .strings
                    .push(code[index + 1..end - 1].iter().collect()),
                '"' => opened = Some((end, false)),
                '`' => opened = Some((end, true)),
                '$' if next == Some('(') => opened = Some((end, true)),
                '$' if next == Some('{') => opened = Some((end, false)),
                _ => {}
            }
        }
        if nesting.stack.is_empty()
            && let Some((start, is_script)) = opened.take()
        {
            let body: String = code[start..(end - 1).max(start)].iter().collect();
            if is_script {
                layer.scripts.push(body);
            } else {
                layer.strings.push(body.replace("\\\"", "\""));
            }
        }
        stage.extend(&code[index..end]);
        index = end;
    }
    push_shell_part(&mut stages, &mut stage);
    if !stages.is_empty() {
        layer.commands.push(stages);
    }
    layer.closed = nesting.stack.is_empty() && !nesting.unterminated;
    layer
}

/// Whether every quote and substitution in `text` ends within it.
pub(crate) fn shell_quotes_close(text: &str) -> bool {
    let code: Vec<char> = text.chars().collect();
    let mut nesting = ShellNesting::default();
    let mut index = 0;
    while index < code.len() {
        index = nesting.advance(&code, index, false);
    }
    nesting.stack.is_empty() && !nesting.unterminated
}

/// Where each `(…)` or `{ …; }` outside quotes and substitutions ends, by
/// where it starts.
fn command_groups(code: &[char]) -> HashMap<usize, usize> {
    let mut groups = HashMap::new();
    let mut open: Vec<(char, usize)> = Vec::new();
    let mut nesting = ShellNesting::default();
    let mut index = 0;
    while let Some(&character) = code.get(index) {
        if nesting.stack.is_empty() {
            let previous = index.checked_sub(1).map(|previous| code[previous]);
            let word_starts = previous.is_none_or(|previous| {
                previous.is_whitespace() || matches!(previous, ';' | '&' | '|' | '(' | ')')
            });
            let closes = match character {
                '(' => {
                    open.push(('(', index));
                    None
                }
                '{' if word_starts
                    && code
                        .get(index + 1)
                        .is_some_and(|character| character.is_whitespace()) =>
                {
                    open.push(('{', index));
                    None
                }
                ')' => Some('('),
                '}' if word_starts => Some('{'),
                _ => None,
            };
            if let Some(opening) = closes
                && let Some(position) = open.iter().rposition(|(kind, _)| *kind == opening)
            {
                groups.insert(open[position].1, index);
                open.truncate(position);
            }
        }
        index = nesting.advance(code, index, false);
    }
    groups
}

/// How deep groups, substitutions and quoted scripts are followed.
const MAX_SCRIPT_DEPTH: usize = 12;

/// Every pipeline stage of a line, including those in its groups and
/// substitutions and, with `quoted`, the text of its quoted strings.
pub(crate) fn nested_stage_words(line: &str, quoted: bool) -> Vec<Vec<String>> {
    let mut words = Vec::new();
    let mut scripts = vec![(line.to_string(), 0)];
    while let Some((script, depth)) = scripts.pop() {
        let layer = script_layer(&script);
        words.extend(
            layer
                .commands
                .iter()
                .flatten()
                .map(|stage| shell_words(stage)),
        );
        if !layer.closed {
            words.extend(
                parse_shell_line(&script)
                    .into_iter()
                    .flat_map(|command| command.stages)
                    .map(|stage| stage.words),
            );
        }
        if depth == MAX_SCRIPT_DEPTH {
            continue;
        }
        scripts.extend(layer.scripts.into_iter().map(|script| (script, depth + 1)));
        for string in layer.strings {
            if quoted && string.contains(char::is_whitespace) {
                scripts.push((string, depth + 1));
            } else {
                scripts.extend(
                    command_substitutions(&string, false)
                        .into_iter()
                        .map(|script| (script, depth + 1)),
                );
            }
        }
    }
    words
}

/// The command a stage runs, after shell keywords, `timeout` and the other
/// wrappers.
pub(crate) fn executed_word_index(words: &[String]) -> Option<usize> {
    let mut index = 0;
    loop {
        index += wrapped_command_word_index(&words[index..])?;
        match words[index].rsplit(['/', '\\']).next()? {
            "if" | "then" | "elif" | "else" | "while" | "until" | "do" | "!" | "{" | "(" => {
                index += 1;
            }
            "timeout" | "gtimeout" => {
                index += 1;
                while let Some(option) = words.get(index).filter(|word| word.starts_with('-')) {
                    index += match option.as_str() {
                        "-k" | "--kill-after" | "-s" | "--signal" => 2,
                        _ => 1,
                    };
                }
                index += 1;
            }
            _ => return Some(index),
        }
        if index >= words.len() {
            return None;
        }
    }
}

/// Where the comment that starts at `index`, if any, ends.
fn comment_end(
    code: &[char],
    index: usize,
    powershell: bool,
    nesting: &ShellNesting,
) -> Option<usize> {
    if powershell && code[index] == '<' && code.get(index + 1) == Some(&'#') {
        let end = code[index + 2..]
            .windows(2)
            .position(|pair| pair == ['#', '>']);
        return Some(end.map_or(code.len(), |end| index + 4 + end));
    }
    let starts_word = index == 0
        || code[index - 1].is_whitespace()
        || matches!(code[index - 1], ';' | '&' | '|' | '(' | ')')
        || powershell && matches!(code[index - 1], '{' | '}' | ',' | '=');
    if code[index] != '#' || !starts_word {
        return None;
    }
    let backtick = nesting.stack.contains(&Nesting::Backtick);
    let length = code[index..]
        .iter()
        .position(|character| *character == '\n' || backtick && *character == '`');
    Some(length.map_or(code.len(), |length| index + length))
}

/// The end of every `((...))`, by where it starts. Its `<<`, `#` and `;` are
/// operators, not shell syntax.
fn arithmetic_ends(code: &[char]) -> HashMap<usize, usize> {
    let mut ends = HashMap::new();
    let mut open = Vec::new();
    let mut inner_close = None;
    for (index, character) in code.iter().enumerate() {
        match character {
            '(' => open.push(index),
            ')' => {
                let Some(start) = open.pop() else {
                    continue;
                };
                if inner_close == Some((start + 1, index.wrapping_sub(1))) {
                    ends.insert(start, index + 1);
                }
                inner_close = Some((start, index));
            }
            _ => {}
        }
    }
    ends
}

/// A here-document's delimiter after `<<`, whether `-` strips its tabs, and
/// where the word ends.
fn document_delimiter(code: &[char], start: usize) -> Option<(String, bool, usize)> {
    let strips_tabs = code.get(start) == Some(&'-');
    let mut index = start + usize::from(strips_tabs);
    while matches!(code.get(index), Some(' ' | '\t')) {
        index += 1;
    }
    let first = index;
    let mut delimiter = String::new();
    while let Some(&character) = code.get(index) {
        match character {
            '\'' | '"' => {
                let length = code[index + 1..]
                    .iter()
                    .position(|candidate| *candidate == character)?;
                delimiter.extend(&code[index + 1..index + 1 + length]);
                index += length + 2;
            }
            '\\' => {
                delimiter.extend(code.get(index + 1));
                index += 2;
            }
            ';' | '&' | '|' | '<' | '>' | '(' | ')' => break,
            character if character.is_whitespace() => break,
            character => {
                delimiter.push(character);
                index += 1;
            }
        }
    }
    (index > first).then_some((delimiter, strips_tabs, index.min(code.len())))
}

/// A here-document's text from `start`, and where the line after its
/// delimiter starts, or `None` without one.
fn document_text(
    code: &[char],
    start: usize,
    delimiter: &str,
    strips_tabs: bool,
) -> (String, Option<usize>) {
    let mut document = String::new();
    let mut index = start;
    while index < code.len() {
        let end = code[index..]
            .iter()
            .position(|character| *character == '\n')
            .map_or(code.len(), |length| index + length);
        let line: String = code[index..end].iter().collect();
        let line = if strips_tabs {
            line.trim_start_matches('\t')
        } else {
            &line
        };
        index = end + 1;
        if line.trim_end_matches('\r') == delimiter {
            return (document, Some(index));
        }
        document.push_str(line);
        document.push('\n');
    }
    (document, None)
}

/// A PowerShell here-string's text and where it ends, when one starts at
/// `index`.
fn here_string(code: &[char], index: usize) -> Option<(String, Option<usize>)> {
    let quote = match (code[index], code.get(index + 1)) {
        ('@', Some(quote @ ('"' | '\''))) => *quote,
        _ => return None,
    };
    let line = code[index + 2..]
        .iter()
        .position(|character| *character == '\n')?;
    if !code[index + 2..index + 2 + line]
        .iter()
        .all(|character| character.is_whitespace())
    {
        return None;
    }
    let start = index + 2 + line;
    let end = code[start..]
        .windows(3)
        .position(|window| window == ['\n', quote, '@']);
    let text = &code[start + 1..end.map_or(code.len(), |end| (start + end).max(start + 1))];
    Some((text.iter().collect(), end.map(|end| start + end + 3)))
}

pub(crate) fn shell_words(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut chars = command.chars().peekable();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut substitution_delimiters = Vec::new();

    while let Some(ch) = chars.next() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        if matches!(ch, '$' | '<' | '>')
            && let Some((opening, closing)) = chars.peek().and_then(|next| match (ch, *next) {
                ('<' | '>', '(') => Some(('(', ')')),
                ('<' | '>', _) => None,
                ('$', '(') => Some(('(', ')')),
                ('$', '{') => Some(('{', '}')),
                ('$', '[') => Some(('[', ']')),
                _ => None,
            })
        {
            chars.next();
            current.push(ch);
            current.push(opening);
            substitution_delimiters.push(closing);
            continue;
        }
        if matches!(ch, '\'' | '"' | '`') {
            quote = Some(ch);
            continue;
        }
        if let Some(closing) = substitution_delimiters.last().copied() {
            if ch == closing {
                substitution_delimiters.pop();
            } else if let Some(nested_closing) = match ch {
                '(' => Some(')'),
                '{' => Some('}'),
                '[' => Some(']'),
                _ => None,
            } {
                substitution_delimiters.push(nested_closing);
            }
            current.push(ch);
            continue;
        }
        if ch.is_whitespace() {
            push_shell_word(&mut words, &mut current);
            continue;
        }
        if ch == '>' {
            push_shell_word(&mut words, &mut current);
            if chars.peek() == Some(&'>') {
                chars.next();
                words.push(">>".to_string());
            } else {
                words.push(">".to_string());
            }
            continue;
        }
        current.push(ch);
    }

    push_shell_word(&mut words, &mut current);
    words
}

fn push_shell_word(words: &mut Vec<String>, current: &mut String) {
    if !current.is_empty() {
        words.push(std::mem::take(current));
    }
}

/// The URLs in shell code, by where they start. An unquoted one ends with its
/// command, while a quoted one may hold the same characters itself.
pub(crate) fn shell_urls(line: &str) -> Vec<(usize, &str)> {
    const SEPARATORS: [char; 3] = [';', '|', '&'];
    let mut urls: Vec<(usize, &str)> = URL_RE
        .find_iter(line)
        .map(|found| (found.start(), found.as_str()))
        .collect();
    if !urls.iter().any(|(_, url)| url.contains(SEPARATORS)) {
        return urls;
    }
    let code: Vec<char> = line.chars().collect();
    let mut nesting = ShellNesting::default();
    let mut pending = urls.iter_mut().peekable();
    let (mut index, mut offset) = (0, 0);
    while index < code.len() {
        // A URL inside a single-quoted string is passed over with it.
        while pending.next_if(|(start, _)| *start < offset).is_some() {}
        if let Some((_, url)) = pending.next_if(|(start, _)| *start == offset)
            && nesting.in_code()
            && !line[..offset].ends_with(['\'', '"'])
            && let Some(end) = url.find(SEPARATORS)
        {
            *url = &url[..end];
        }
        let next = nesting.advance(&code, index, false);
        offset += code[index..next]
            .iter()
            .map(|character| character.len_utf8())
            .sum::<usize>();
        index = next;
    }
    urls
}

/// Whether raw URL components are complete, literal shell argument text.
pub(crate) fn shell_urls_are_literal(line: &str) -> bool {
    shell_urls(line).into_iter().all(|(start, token)| {
        let prefix = &line[..start];
        let suffix = &line[start + token.len()..];
        let quote = prefix
            .chars()
            .next_back()
            .filter(|c| matches!(c, '\'' | '"'));
        let before = if quote.is_some() {
            &prefix[..prefix.len() - 1]
        } else {
            prefix
        };
        let begins_word = before.is_empty()
            || before.ends_with(|c: char| c.is_whitespace() || matches!(c, '(' | '='));
        if !begins_word || before.ends_with("\\ ") || before.ends_with("\\\t") {
            return false;
        }
        if quote != Some('\'') && token.contains(['$', '`', '\\']) {
            return false;
        }
        if quote.is_none()
            && token.trim_end_matches([';', '|', '&']).contains([
                ';', '|', '&', '<', '>', '(', ')', '{', '}', '[', ']', '*', '?',
            ])
        {
            return false;
        }
        match quote {
            Some(quote) => suffix.strip_prefix(quote).is_some_and(|after| {
                after.is_empty()
                    || after.starts_with(|c: char| {
                        c.is_whitespace() || matches!(c, ')' | ';' | '|' | '&' | '<' | '>')
                    })
            }),
            None => !suffix.starts_with(['\'', '"', '`']),
        }
    })
}

pub(crate) fn url_piped_to_jq(line: &str, url: &str) -> bool {
    let mut seen = false;
    for command in parse_shell_line(shell_pipeline_body(line)) {
        for (index, stage) in command.stages.iter().enumerate() {
            if fetch_url_arguments(stage).contains(&url) {
                seen = true;
                if !fetch_output_targets_for_stage(stage, false, false).is_empty()
                    || !command.stages.get(index + 1).is_some_and(stage_invokes_jq)
                {
                    return false;
                }
            }
        }
    }
    seen
}

fn shell_pipeline_body(line: &str) -> &str {
    static CAPTURED_PIPELINE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*(?:(?:export|local|readonly)\s+)?[A-Za-z_][A-Za-z0-9_]*="?\$\("#).unwrap()
    });
    let Some(prefix) = CAPTURED_PIPELINE.find(line) else {
        return line;
    };
    let end = if line[..prefix.end()].contains("=\"") {
        line.trim_end().strip_suffix(")\"")
    } else {
        line.trim_end().strip_suffix(')')
    };
    end.and_then(|body| body.get(prefix.end()..))
        .unwrap_or(line)
}

fn fetch_url_arguments(stage: &ShellStage) -> Vec<&str> {
    let Some(command) = wrapped_command_word_index(&stage.words) else {
        return Vec::new();
    };
    let Some(program) = fetch_program(&stage.words[command]) else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    let mut words = stage.words[command + 1..].iter();
    let mut options = true;
    while let Some(word) = words.next() {
        if matches!(word.as_str(), ">" | ">>" | "<" | "2>" | "2>>") {
            words.next();
            continue;
        }
        if options && word == "--" {
            options = false;
            continue;
        }
        if options && word == "--url" {
            if let Some(url) = words.next() {
                urls.push(url.as_str());
            }
        } else if options && word.starts_with("--url=") {
            urls.push(&word[6..]);
        } else if options
            && (matches!(
                word.as_str(),
                "--output"
                    | "--output-dir"
                    | "--header"
                    | "--user-agent"
                    | "--referer"
                    | "--user"
                    | "--password"
                    | "--proxy"
                    | "--request"
                    | "--data"
                    | "--data-raw"
                    | "--data-binary"
                    | "--form"
                    | "--cacert"
                    | "--cert"
                    | "--key"
                    | "--cookie"
                    | "--cookie-jar"
                    | "--connect-timeout"
                    | "--max-time"
                    | "--retry"
                    | "--resolve"
                    | "--connect-to"
                    | "--config"
                    | "--output-document"
                    | "--directory-prefix"
            ) || program == "curl"
                && matches!(
                    word.as_str(),
                    "-o" | "-H"
                        | "-A"
                        | "-e"
                        | "-u"
                        | "-x"
                        | "-X"
                        | "-d"
                        | "-F"
                        | "-b"
                        | "-c"
                        | "-m"
                        | "-K"
                )
                || program == "wget" && matches!(word.as_str(), "-O" | "-P" | "-o" | "-a" | "-U"))
        {
            words.next();
        } else if !(options && word.starts_with('-')) {
            urls.push(word.as_str());
        }
    }
    urls
}

pub(crate) fn schemeless_fetch_urls(line: &str) -> Vec<String> {
    static HOST_PATH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*(?::[0-9]+)?(?:/[^\s]*)?$").unwrap()
    });
    parse_shell_line(shell_pipeline_body(line))
        .iter()
        .flat_map(|command| command.stages.iter())
        .flat_map(|stage| {
            fetch_url_arguments(stage)
                .into_iter()
                .filter(|url| HOST_PATH.is_match(url))
                .map(str::to_string)
        })
        .collect()
}

static PIPED_FETCH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadData)\b",
    )
    .unwrap()
});

/// Whether text names a fetch, as written or once the shell takes out what
/// quotes its name: `cu\rl`, `cur'l'`.
fn names_piped_fetch(text: &str) -> bool {
    const QUOTING: [char; 3] = ['\\', '\'', '"'];
    PIPED_FETCH_RE.is_match(text)
        || text.contains(QUOTING) && PIPED_FETCH_RE.is_match(&text.replace(QUOTING, ""))
}

/// An interpreter at the start of a stage, whatever else the stage holds.
static STAGE_INTERPRETER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:(?:sudo|env|command|xargs)\s+)*(?:\S*/)?(?:bash|sh|zsh|dash|ash|ksh|fish|python3?|node(?:js)?|ruby|perl|pwsh|powershell)\b",
    )
    .unwrap()
});

/// Whether an interpreter runs what a fetch earlier in its pipeline prints.
pub(crate) fn fetch_piped_to_interpreter(line: &str) -> bool {
    let mut scripts = vec![(line.to_string(), 0)];
    while let Some((script, depth)) = scripts.pop() {
        if !script.contains('|') || !names_piped_fetch(&script) {
            continue;
        }
        let layer = script_layer(&script);
        if !layer.closed || depth == MAX_SCRIPT_DEPTH {
            // Misread text may hide where a pipeline ends.
            if crate::audit_patterns::SH_PIPE_SHELL.is_match(&script)
                || parse_shell_line(&script)
                    .iter()
                    .any(|command| pipeline_runs_fetch(&command.stages))
            {
                return true;
            }
            continue;
        }
        let mut held = FetchedData::default();
        let mut fetched = false;
        // `… | while read line; do` passes the fetch to every command in the loop.
        let mut feeds_compound = false;
        for stages in &layer.commands {
            let first = stages[0].split_whitespace().next().unwrap_or_default();
            let ends_compound = matches!(first, "done" | "fi" | "esac");
            let mut carries_fetch = feeds_compound || ends_compound && fetched;
            feeds_compound &= !ends_compound;
            for (index, stage) in stages.iter().enumerate() {
                if carries_fetch && index > 0 {
                    if stage_runs_standard_input(stage, 0) {
                        return true;
                    }
                    feeds_compound |= matches!(
                        stage.split_whitespace().next(),
                        Some("while" | "until" | "for" | "if" | "case")
                    );
                }
                carries_fetch |= names_piped_fetch(stage) || held.is_read_by(stage);
            }
            fetched |= stages.iter().any(|stage| names_piped_fetch(stage));
            held.record(stages);
        }
        scripts.extend(
            layer
                .scripts
                .into_iter()
                .chain(layer.strings)
                .map(|script| (script, depth + 1)),
        );
    }
    false
}

fn pipeline_runs_fetch(stages: &[ShellStage]) -> bool {
    let mut fetched = false;
    for stage in stages {
        if fetched && stage_runs_standard_input(&stage.text, 0) {
            return true;
        }
        fetched |= names_piped_fetch(&stage.text);
    }
    false
}

/// Where the fetches earlier on a line left what they returned.
#[derive(Default)]
struct FetchedData {
    /// By base name: a later command may reach one from another directory.
    files: HashSet<String>,
    variables: HashSet<String>,
    /// It may be anywhere: in an unpacked archive, or a file named at run time.
    unknown: bool,
}

impl FetchedData {
    fn is_read_by(&self, stage: &str) -> bool {
        if self.unknown {
            return true;
        }
        if self.files.is_empty() && self.variables.is_empty() {
            return false;
        }
        let reads_variable = stage.match_indices('$').any(|(index, _)| {
            let name = stage[index + 1..].trim_start_matches(['{', '!', '#']);
            self.variables.contains(leading_name(name))
        });
        reads_variable
            || !self.files.is_empty()
                && shell_words(stage).iter().any(|word| {
                    word.contains(['*', '?', '['])
                        || url_basename(word).is_some_and(|name| self.files.contains(&name))
                })
    }

    fn keep(&mut self, file: &str) {
        match url_basename(file) {
            Some(name) => {
                self.files.insert(name);
            }
            None => self.unknown = true,
        }
    }

    fn record(&mut self, stages: &[String]) {
        let mut carries = false;
        for (index, text) in stages.iter().enumerate() {
            let fetches = names_piped_fetch(text);
            let reads = self.is_read_by(text);
            if !fetches && !reads && !carries {
                continue;
            }
            carries = true;
            let words = shell_words(text);
            let mut assigned = false;
            for word in words.iter().filter(|word| shell_assignment(word)) {
                if let Some((name, value)) = word.split_once('=')
                    && (names_piped_fetch(value) || self.is_read_by(value))
                {
                    self.variables.insert(leading_name(name).to_string());
                    // The substitution may also write a file of its own.
                    self.unknown |= value.contains(['>', '|']) && !value.contains("| jq")
                        || value.contains(" -o")
                        || value.contains(" -O")
                        || value.contains("--output")
                        || value.contains("wget");
                    assigned = true;
                }
            }
            for pair in words.windows(2) {
                if matches!(pair[0].as_str(), ">" | ">>") {
                    match literal_fetch_target(&pair[1]) {
                        Some(file) => self.keep(&file),
                        None => self.unknown |= !pair[1].starts_with('&'),
                    }
                }
            }
            if words.iter().any(|word| fetch_program(word).is_some()) {
                let stage = ShellStage {
                    text: text.clone(),
                    words,
                };
                for target in fetch_output_targets_for_stage(&stage, false, false) {
                    if target == UNKNOWN_FETCH_OUTPUT {
                        self.unknown = true;
                    } else {
                        self.keep(&target);
                    }
                }
                continue;
            }
            let program = executed_word_index(&words)
                .and_then(|index| words[index].rsplit(['/', '\\']).next());
            // These only print what they are given.
            let prints = matches!(
                program,
                Some(
                    "cat"
                        | "echo"
                        | "printf"
                        | "test"
                        | "["
                        | "[["
                        | "ls"
                        | "grep"
                        | "head"
                        | "tail"
                        | "cut"
                        | "tr"
                        | "sort"
                        | "uniq"
                        | "wc"
                        | "jq"
                        | "chmod"
                        | "sha256sum"
                        | "sha512sum"
                        | "shasum"
                )
            );
            self.unknown |= !prints && !assigned || index > 0 && program == Some("tee");
        }
    }
}

/// The variable name `text` starts with.
fn leading_name(text: &str) -> &str {
    let end = text
        .find(|character: char| character != '_' && !character.is_ascii_alphanumeric())
        .unwrap_or(text.len());
    &text[..end]
}

/// Whether a stage's interpreter takes its program from the pipe.
fn stage_runs_standard_input(stage: &str, depth: usize) -> bool {
    let stage = stage.trim();
    if let Some(group) = stage
        .strip_prefix('(')
        .or_else(|| stage.strip_prefix('{'))
        .filter(|_| depth < MAX_SCRIPT_DEPTH)
    {
        let group = group.trim_end_matches([')', '}', ';', ' ']);
        return script_layer(group)
            .commands
            .iter()
            .flatten()
            .any(|stage| stage_runs_standard_input(stage, depth + 1));
    }
    let words = shell_words(stage);
    if let Some(index) = executed_word_index(&words) {
        // PowerShell groups a fetch to read a member: `(iwr …).Content | iex`.
        let program = words[index]
            .trim_start_matches('(')
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let program = program.strip_suffix(".exe").unwrap_or(&program);
        if let Some(runs) = interpreter_runs_standard_input(program, stage, &words, index) {
            return runs;
        }
    }
    STAGE_INTERPRETER_RE.is_match(stage)
}

/// Whether `program` runs its standard input, or `None` when it is no known
/// interpreter.
fn interpreter_runs_standard_input(
    program: &str,
    stage: &str,
    words: &[String],
    index: usize,
) -> Option<bool> {
    let arguments = &words[index + 1..];
    let python = program.strip_prefix("python").is_some_and(|version| {
        version
            .chars()
            .all(|character| character.is_ascii_digit() || character == '.')
    });
    let inert = match program {
        "bash" | "sh" | "zsh" | "dash" | "ash" | "ksh" | "fish" | "perl" | "pwsh"
        | "powershell" | "iex" | "invoke-expression" => false,
        // Python 2 evaluates what `input()` reads.
        _ if python => {
            inline_program_only_reads(&PYTHON_INLINE, stage, words, index)
                && (program.starts_with("python3")
                    || !arguments.iter().any(|word| word.contains("input(")))
        }
        "node" | "nodejs" => inline_program_only_reads(&NODE_INLINE, stage, words, index),
        "ruby" => inline_program_only_reads(&RUBY_INLINE, stage, words, index),
        "php" => {
            // PHP runs its input only when nothing else names a program.
            let operand = arguments.iter().find(|word| !word.starts_with('-'));
            inline_program_only_reads(&PHP_INLINE, stage, words, index)
                || operand.is_some()
                    && !arguments.iter().any(|word| {
                        matches!(word.as_str(), "-r" | "--run" | "--" | "-d" | "-c" | "-")
                    })
        }
        "bun" | "deno" => !arguments.iter().any(|word| word == "-"),
        _ => return None,
    };
    Some(!inert)
}

/// How an interpreter takes a program as an argument, and what such a program
/// may do before its input counts as run.
struct InlineProgram {
    /// Options that hold code, alone or at the end of a short cluster.
    code: &'static [&'static str],
    /// Options without a value that leave standard input to the program.
    harmless: &'static str,
    /// Environment variables that load or run more code.
    environment: &'static str,
    /// Modules run by name that treat their input as data.
    data_modules: &'static [&'static str],
    imports: &'static LazyLock<Regex>,
    /// Modules that cannot run their input on their own.
    libraries: &'static [&'static str],
    /// Names that can run code or start a program.
    executes: &'static LazyLock<Regex>,
}

static PYTHON_IMPORT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bfrom\s+([\w.]+)\s+import\b|\bimport\s+([\w.]+(?:\s+as\s+\w+)?(?:\s*,\s*[\w.]+(?:\s+as\s+\w+)?)*)").unwrap()
});
static PYTHON_EXECUTES_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"__|\b(?:exec\w*|eval|compile|getattr|globals|locals|vars|modules|system|popen\w*|spawn\w*|posix_spawn\w*|startfile|breakpoint)\b").unwrap()
});
static PYTHON_INLINE: InlineProgram = InlineProgram {
    code: &["c"],
    harmless: "uEsSIBO",
    environment: "PYTHON",
    data_modules: &["json.tool", "json", "base64"],
    imports: &PYTHON_IMPORT_RE,
    libraries: &[
        "json",
        "sys",
        "os",
        "os.path",
        "re",
        "math",
        "time",
        "datetime",
        "base64",
        "csv",
        "html",
        "string",
        "textwrap",
        "collections",
        "itertools",
        "operator",
        "hashlib",
        "pathlib",
        "urllib.parse",
        "io",
        "tomllib",
        "xml.etree.ElementTree",
        "zoneinfo",
    ],
    executes: &PYTHON_EXECUTES_RE,
};
static NODE_IMPORT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\brequire\s*\(\s*(?:["'`]([\w:./@-]*)["'`]\s*\))?"#).unwrap());
static NODE_EXECUTES_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:eval|Function|constructor|vm|child_process|exec\w*|spawn\w*|fork|import|binding|mainModule|globalThis|global|Module|_\w+|runIn\w*|createRequire|WebAssembly|Worker|module|Reflect|setTimeout|setInterval|setImmediate|dlopen|getBuiltinModule)\b|\bprocess\s*\[|\bthis\b").unwrap()
});
static NODE_INLINE: InlineProgram = InlineProgram {
    code: &["e", "p", "eval", "print"],
    harmless: "",
    environment: "NODE_",
    data_modules: &[],
    imports: &NODE_IMPORT_RE,
    libraries: &[
        "fs",
        "node:fs",
        "path",
        "node:path",
        "os",
        "node:os",
        "util",
        "node:util",
    ],
    executes: &NODE_EXECUTES_RE,
};
static RUBY_IMPORT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:require|load|require_relative|autoload)\b\s*\(?\s*(?:["']([\w/-]*)["'])?"#)
        .unwrap()
});
static RUBY_EXECUTES_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"`|%x|\b(?:\w*eval|\w*_exec|exec|system|spawn|fork|syscall|send|public_send|__send__|const_get|method|open|popen\w*|Open3|IO|Kernel|Process|binding|PTY|Marshal|instance_method|define_method|to_proc|load_file)\b").unwrap()
});
static RUBY_INLINE: InlineProgram = InlineProgram {
    code: &["e"],
    harmless: "nplaw",
    environment: "RUBY",
    data_modules: &[],
    imports: &RUBY_IMPORT_RE,
    libraries: &[
        "json", "date", "time", "set", "uri", "digest", "base64", "csv",
    ],
    executes: &RUBY_EXECUTES_RE,
};
static PHP_IMPORT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:include|require)(?:_once)?\b()").unwrap());
static PHP_EXECUTES_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)`|\b(?:eval|assert|system|exec|shell_exec|passthru|proc_open|popen|pcntl_\w+|create_function|call_user_func\w*|array_map|usort|preg_replace_callback|unserialize|dl)\b|\$\w+\s*\(").unwrap()
});
static PHP_INLINE: InlineProgram = InlineProgram {
    code: &["r", "run"],
    harmless: "n",
    environment: "PHP",
    data_modules: &[],
    imports: &PHP_IMPORT_RE,
    libraries: &[],
    executes: &PHP_EXECUTES_RE,
};

/// Whether the interpreter at `index` is given its whole program as a literal
/// argument, and that program cannot run what it reads.
fn inline_program_only_reads(
    language: &InlineProgram,
    stage: &str,
    words: &[String],
    index: usize,
) -> bool {
    if words[..index]
        .iter()
        .any(|word| word.starts_with(language.environment))
    {
        return false;
    }
    let mut arguments = words[index + 1..].iter();
    let mut programs = 0;
    while let Some(argument) = arguments.next() {
        let Some(option) = argument.strip_prefix('-').filter(|name| !name.is_empty()) else {
            // What follows the program is its own arguments.
            return programs > 0;
        };
        if option == "m" {
            return programs == 0
                && arguments
                    .next()
                    .is_some_and(|module| language.data_modules.contains(&module.as_str()));
        }
        // `ruby -rjson` loads a library.
        if std::ptr::eq(language, &RUBY_INLINE)
            && let Some(library) = option.strip_prefix('r')
        {
            if !language.libraries.contains(&library) {
                return false;
            }
            continue;
        }
        let long = option.strip_prefix('-');
        let (cluster, code) = match long {
            Some(name) => ("", language.code.contains(&name) && name.len() > 1),
            None => match option.char_indices().next_back() {
                Some((last, _)) if language.code.contains(&&option[last..]) => {
                    (&option[..last], true)
                }
                _ => (option, false),
            },
        };
        let harmless = cluster.chars().all(|flag| {
            language.harmless.contains(flag)
                || language.code.contains(&"p") && matches!(flag, 'p' | 'e')
        });
        if long.is_some() && !code || !harmless {
            return false;
        }
        if code {
            programs += 1;
            if !arguments
                .next()
                .is_some_and(|program| program_only_reads(language, stage, program))
            {
                return false;
            }
        }
    }
    programs > 0
}

/// Text that can spell or reach a name the tables cannot match: character
/// escapes, joined literals, and calls of a computed value.
static DISGUISED_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\\[xuUN0-7]|["'`]\s*[+.]\s*["'`]|[)\]"']\s*\(|\b(?:attrgetter|methodcaller)\b"#)
        .unwrap()
});

fn program_only_reads(language: &InlineProgram, stage: &str, program: &str) -> bool {
    // Outside single quotes the shell may substitute text into the program.
    (!program.contains(['$', '`']) || stage.contains(&format!("'{program}'")))
        && !language.executes.is_match(program)
        && !DISGUISED_NAME_RE.is_match(program)
        && language.imports.captures_iter(program).all(|import| {
            let modules = import
                .iter()
                .skip(1)
                .flatten()
                .map(|module| module.as_str())
                .next()
                .unwrap_or_default();
            modules.split(',').all(|module| {
                let module = module.split_whitespace().next().unwrap_or_default();
                language.libraries.contains(&module)
            })
        })
}

fn stage_invokes_jq(stage: &ShellStage) -> bool {
    let Some(index) = wrapped_command_word_index(&stage.words) else {
        return false;
    };
    if stage.words[index].rsplit('/').next() != Some("jq") {
        return false;
    }
    let mut filter_seen = false;
    let mut arguments = stage.words[index + 1..].iter();
    while let Some(word) = arguments.next() {
        if matches!(word.as_str(), "--arg" | "--argjson") {
            if arguments.next().is_none() || arguments.next().is_none() {
                return false;
            }
        } else if matches!(
            word.as_str(),
            "--raw-output"
                | "--compact-output"
                | "--slurp"
                | "--exit-status"
                | "--monochrome-output"
                | "--color-output"
                | "--sort-keys"
                | "--unbuffered"
        ) || word.starts_with('-')
            && word.len() > 1
            && word[1..].chars().all(|flag| "rcseMCSj".contains(flag))
        {
        } else if word.starts_with('-') || filter_seen {
            return false;
        } else {
            filter_seen = true;
        }
    }
    true
}

fn command_word_index(words: &[String]) -> Option<usize> {
    words
        .iter()
        .position(|word| !word.contains('=') || word.starts_with('-'))
}

pub(crate) fn fetch_output_targets(line: &str) -> Vec<String> {
    fetch_output_targets_with_config(line, false, false)
}

pub(crate) fn fetch_output_targets_with_config(
    line: &str,
    wget_configured: bool,
    curl_configured: bool,
) -> Vec<String> {
    let mut targets = Vec::new();
    for command in parse_shell_line(line) {
        for stage in command.stages {
            for target in fetch_output_targets_for_stage(&stage, wget_configured, curl_configured) {
                if !targets.contains(&target) {
                    targets.push(target);
                }
            }
        }
    }
    targets
}

/// Where fetches whose URL is not written in their own command write to.
pub(crate) fn non_literal_fetch_targets(line: &str) -> Vec<String> {
    if !line.contains('$') {
        return Vec::new();
    }
    let elsewhere = URL_RE.is_match(line);
    parse_shell_line(line)
        .into_iter()
        .flat_map(|command| command.stages)
        .filter(|stage| {
            !URL_RE.is_match(&stage.text) && (!elsewhere || shell_word_is_dynamic(&stage.text))
        })
        .flat_map(|stage| fetch_output_targets_for_stage(&stage, false, false))
        .collect()
}

pub(crate) fn mutates_wget_config(line: &str) -> bool {
    mutates_wget_config_file(line) || mutates_wget_environment(line)
}

pub(crate) fn mutates_wget_config_file(line: &str) -> bool {
    mutates_named_fetch_config(line, &[".wgetrc", ".netrc"])
}

fn mutates_wget_environment(line: &str) -> bool {
    parse_shell_line(line).into_iter().any(|command| {
        command.stages.into_iter().any(|stage| {
            let literal_mutation = stage.words.iter().any(|word| {
                word == "WGETRC"
                    || word.starts_with("WGETRC+=")
                    || word
                        .strip_prefix("WGETRC=")
                        .is_some_and(|value| !value.is_empty())
            });
            let dynamic_named_assignment = stage
                .words
                .iter()
                .any(|word| word.starts_with('$') && word.contains('='));
            let has_dynamic_name = stage.words.iter().any(|word| word.starts_with('$'));
            let indirect_variable_mutation = has_dynamic_name
                && (stage
                    .words
                    .iter()
                    .any(|word| matches!(word.as_str(), "export" | "declare" | "typeset"))
                    || (stage.words.iter().any(|word| word == "printf")
                        && stage.words.iter().any(|word| word == "-v")));
            literal_mutation || dynamic_named_assignment || indirect_variable_mutation
        })
    })
}

pub(crate) fn mutates_curl_config(line: &str) -> bool {
    mutates_named_fetch_config(line, &[".curlrc", ".netrc"])
}

fn mutates_named_fetch_config(line: &str, config_names: &[&str]) -> bool {
    parse_shell_line(line).into_iter().any(|command| {
        command
            .stages
            .into_iter()
            .any(|stage| stage_mutates_named_config(&stage, config_names))
    })
}

fn stage_mutates_named_config(stage: &ShellStage, config_names: &[&str]) -> bool {
    let is_config_path = |word: &str| {
        let normalized = normalize_path_token(word);
        config_names.iter().any(|name| normalized.ends_with(name))
    };
    if stage
        .words
        .windows(2)
        .any(|pair| matches!(pair[0].as_str(), ">" | ">>") && is_config_path(&pair[1]))
    {
        return true;
    }
    if !stage.words.iter().any(|word| is_config_path(word)) {
        return false;
    }

    let Some(command_index) = command_word_index(&stage.words) else {
        return false;
    };
    let executable = stage.words[command_index]
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default();
    match executable {
        "cp" | "mv" | "ln" | "install" | "tee" | "touch" | "truncate" | "dd" | "curl"
        | "curl.exe" | "wget" | "wget.exe" => true,
        "sed" => stage.words[command_index + 1..]
            .iter()
            .any(|word| word == "-i" || word.starts_with("-i") || word == "--in-place"),
        "perl" => stage.words[command_index + 1..]
            .iter()
            .any(|word| word.starts_with('-') && word.contains('i')),
        _ => false,
    }
}

pub(crate) enum FileArtifactEvent {
    ChangeDirectory(String),
    UnresolvedDirectory,
    Download(String),
    Transfer { source: String, destination: String },
    RuntimeGpgImport(String),
    Verification,
}

pub(crate) fn file_artifact_events(
    line: &str,
    wget_configured: bool,
    curl_configured: bool,
) -> Vec<FileArtifactEvent> {
    let mut events = Vec::new();
    for command in parse_shell_line(line) {
        if command_has_unresolved_directory_scope(&command.text) {
            events.push(FileArtifactEvent::UnresolvedDirectory);
        }
        let imports_gpg_key = command.stages.iter().any(stage_is_gpg_import);
        let piped = command.stages.len() > 1;
        let mut stream_sources = Vec::new();
        let mut streamed_fetch = false;
        for stage in command.stages {
            if control_flow_stage_changes_directory(&stage) {
                events.push(FileArtifactEvent::UnresolvedDirectory);
            }
            if let Some(event) = directory_event_for_stage(&stage, piped) {
                events.push(event);
            }
            for (source, destination) in file_artifact_transfers_for_stage(&stage) {
                events.push(FileArtifactEvent::Transfer {
                    source,
                    destination,
                });
            }
            for target in fetch_output_targets_for_stage(&stage, wget_configured, curl_configured) {
                events.push(FileArtifactEvent::Download(target));
            }
            if let Some(index) = wrapped_command_word_index(&stage.words) {
                let program = stage.words[index]
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or_default();
                streamed_fetch |= fetch_program(program).is_some();
                let operands = &stage.words[index + 1..];
                stream_sources.extend(input_redirection_sources(&stage.words));
                if program == "cat" {
                    stream_sources.extend(
                        operands
                            .iter()
                            .take_while(|word| !matches!(word.as_str(), ">" | ">>"))
                            .filter(|word| {
                                !word.starts_with('-') && !shell_word_is_input_redirection(word)
                            })
                            .cloned(),
                    );
                }
                if program == "dd" {
                    stream_sources.extend(
                        operands
                            .iter()
                            .filter_map(|word| word.strip_prefix("if=").map(str::to_string)),
                    );
                }
                if matches!(program, "cat" | "tee" | "dd") {
                    let mut destinations = redirect_output_target(&stage.words)
                        .into_iter()
                        .collect::<Vec<_>>();
                    if program == "tee" {
                        let mut operands = operands.iter();
                        while let Some(word) = operands.next() {
                            if matches!(word.as_str(), ">" | ">>") {
                                break;
                            }
                            if shell_word_is_input_redirection(word) {
                                if word.trim_start_matches(|character: char| {
                                    character.is_ascii_digit()
                                }) == "<"
                                {
                                    operands.next();
                                }
                                continue;
                            }
                            if !word.starts_with(['-', '>']) {
                                destinations.push(word.clone());
                            }
                        }
                    }
                    if program == "dd" {
                        destinations.extend(
                            operands
                                .iter()
                                .filter_map(|word| word.strip_prefix("of=").map(str::to_string)),
                        );
                    }
                    for destination in destinations {
                        if streamed_fetch {
                            events.push(FileArtifactEvent::Download(destination.clone()));
                        }
                        for source in &stream_sources {
                            events.push(FileArtifactEvent::Transfer {
                                source: source.clone(),
                                destination: destination.clone(),
                            });
                        }
                    }
                }
                if matches!(program, "tar" | "bsdtar")
                    && let Some(archives) = tar_extraction_archives(operands)
                {
                    if streamed_fetch {
                        events.push(FileArtifactEvent::Download(
                            UNKNOWN_FETCH_OUTPUT.to_string(),
                        ));
                    }
                    for source in stream_sources.iter().chain(&archives) {
                        events.push(FileArtifactEvent::Transfer {
                            source: source.clone(),
                            destination: UNKNOWN_FETCH_OUTPUT.to_string(),
                        });
                    }
                }
            }
            if stage_runs_checksum_verify(&stage) {
                events.push(FileArtifactEvent::Verification);
            }
        }
        if imports_gpg_key {
            events.push(FileArtifactEvent::RuntimeGpgImport(command.text));
        }
    }
    events
}

/// Files a stage reads through input redirection, spaced (`< file`) or
/// attached (`<file`), with or without a descriptor (`0<file`). Heredocs,
/// process substitution, and descriptor duplication are not files.
fn input_redirection_sources(words: &[String]) -> Vec<String> {
    let mut sources = Vec::new();
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let Some(file) = word
            .trim_start_matches(|character: char| character.is_ascii_digit())
            .strip_prefix('<')
        else {
            continue;
        };
        if file.is_empty() {
            sources.extend(words.next().cloned());
        } else if !file.starts_with(['<', '(', '&']) {
            sources.push(file.trim_start_matches('>').to_string());
        }
    }
    sources
}

/// Archives an extracting `tar` reads, or `None` when it does not extract.
/// Every plain operand is kept as a possible archive because traditional
/// syntax and member lists make the archive position ambiguous.
fn tar_extraction_archives(operands: &[String]) -> Option<Vec<String>> {
    let mut extract = false;
    let mut expect_archive = false;
    let mut archives = Vec::new();
    for (position, word) in operands.iter().enumerate() {
        if expect_archive {
            archives.push(word.clone());
            expect_archive = false;
            continue;
        }
        // Long options may be abbreviated to any unambiguous prefix.
        if let Some(option) = word.strip_prefix("--") {
            let (name, value) = option
                .split_once('=')
                .map_or((option, None), |(name, value)| (name, Some(value)));
            let abbreviates = |full: &str| name.len() >= 2 && full.starts_with(name);
            if abbreviates("extract") || abbreviates("get") {
                extract = true;
            } else if abbreviates("file") {
                match value {
                    Some(archive) => archives.push(archive.to_string()),
                    None => expect_archive = true,
                }
            }
            continue;
        }
        if shell_word_is_input_redirection(word) || word.starts_with('>') {
            continue;
        }
        // Traditional options (`xf archive`, `fx archive`) take their values
        // from the following operands, which are all kept.
        if position == 0
            && !word.starts_with('-')
            && word
                .chars()
                .all(|character| character.is_ascii_alphabetic())
        {
            extract |= word.contains('x');
            continue;
        }
        let Some(cluster) = word.strip_prefix('-') else {
            archives.push(word.clone());
            continue;
        };
        for (index, option) in cluster.char_indices() {
            if option == 'x' {
                extract = true;
            }
            if option == 'f' {
                let attached = &cluster[index + 1..];
                if attached.is_empty() {
                    expect_archive = true;
                } else {
                    archives.push(attached.to_string());
                }
                break;
            }
        }
    }
    extract.then_some(archives)
}

fn command_has_unresolved_directory_scope(command: &str) -> bool {
    matches!(command.trim_start().chars().next(), Some('(' | '{'))
}

fn control_flow_stage_changes_directory(stage: &ShellStage) -> bool {
    let Some(command_index) = command_word_index(&stage.words) else {
        return false;
    };
    let control = stage.words[command_index].to_ascii_lowercase();
    matches!(
        control.as_str(),
        "!" | "if"
            | "then"
            | "elif"
            | "else"
            | "while"
            | "until"
            | "for"
            | "select"
            | "case"
            | "do"
    ) && stage
        .words
        .get(command_index + 1)
        .is_some_and(|word| is_directory_command(word))
}

fn is_directory_command(word: &str) -> bool {
    matches!(
        word.rsplit(['/', '\\'])
            .next()
            .unwrap_or(word)
            .to_ascii_lowercase()
            .as_str(),
        "cd" | "chdir" | "set-location" | "pushd" | "popd" | "push-location" | "pop-location"
    )
}

fn directory_event_for_stage(stage: &ShellStage, piped: bool) -> Option<FileArtifactEvent> {
    let command = normalize_directory_command(&stage.text)?;
    let name = command.split_whitespace().next()?.to_ascii_lowercase();
    if piped
        || matches!(
            name.as_str(),
            "pushd" | "popd" | "push-location" | "pop-location"
        )
    {
        return Some(FileArtifactEvent::UnresolvedDirectory);
    }
    let Some(directory) = runtime_directory_command_argument(&command) else {
        return Some(FileArtifactEvent::UnresolvedDirectory);
    };
    Some(FileArtifactEvent::ChangeDirectory(directory.to_string()))
}

fn normalize_directory_command(command: &str) -> Option<String> {
    let words = shell_words(command);
    let mut index = 0;
    while words.get(index).is_some_and(|word| shell_assignment(word)) {
        index += 1;
    }
    if words.get(index).map(String::as_str) == Some("command") {
        index += 1;
        if words.get(index).map(String::as_str) == Some("-p") {
            index += 1;
        }
        if words.get(index).map(String::as_str) == Some("--") {
            index += 1;
        }
    } else if words.get(index).map(String::as_str) == Some("builtin") {
        index += 1;
        if words.get(index).map(String::as_str) == Some("--") {
            index += 1;
        }
    }
    words
        .get(index)
        .is_some_and(|word| is_directory_command(word))
        .then(|| words[index..].join(" "))
}

fn shell_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|character| character == '_' || character.is_ascii_alphabetic())
        && characters.all(|character| character == '_' || character.is_ascii_alphanumeric())
}

fn runtime_directory_command_argument(command: &str) -> Option<&str> {
    let mut arguments = command.split_whitespace();
    arguments.next()?;
    let first = arguments.next()?;
    let argument = if first == "--" {
        arguments.next()?
    } else if first.starts_with('-') {
        return None;
    } else {
        first
    };
    if arguments.next().is_some() {
        return None;
    }
    let directory_stack_index = argument
        .strip_prefix('+')
        .or_else(|| argument.strip_prefix('-'))
        .is_some_and(|index| {
            !index.is_empty() && index.chars().all(|character| character.is_ascii_digit())
        });
    (!argument.is_empty()
        && !argument.contains(['$', '`', '\\', '*', '?', '['])
        && !argument.starts_with('~')
        && !directory_stack_index)
        .then_some(argument)
}

#[cfg(test)]
fn file_artifact_transfers(line: &str) -> Vec<(String, String)> {
    file_artifact_events(line, false, false)
        .into_iter()
        .filter_map(|event| match event {
            FileArtifactEvent::Transfer {
                source,
                destination,
            } => Some((source, destination)),
            FileArtifactEvent::ChangeDirectory(_)
            | FileArtifactEvent::UnresolvedDirectory
            | FileArtifactEvent::Download(_)
            | FileArtifactEvent::RuntimeGpgImport(_)
            | FileArtifactEvent::Verification => None,
        })
        .collect()
}

fn file_artifact_transfers_for_stage(stage: &ShellStage) -> Vec<(String, String)> {
    let Some(command_index) = file_transfer_command_index(&stage.words) else {
        return Vec::new();
    };
    let operands: Vec<&String> = stage.words[command_index + 1..]
        .iter()
        .filter(|word| !word.starts_with('-'))
        .collect();
    let Some(destination) = operands.last() else {
        return Vec::new();
    };
    if operands.len() < 2 {
        return Vec::new();
    }
    operands[..operands.len() - 1]
        .iter()
        .map(|source| ((*source).clone(), (*destination).clone()))
        .collect()
}

fn file_transfer_command_index(words: &[String]) -> Option<usize> {
    let index = wrapped_command_word_index(words)?;
    words.get(index).and_then(|word| {
        word.rsplit(['/', '\\'])
            .next()
            .filter(|executable| matches!(*executable, "cp" | "mv" | "install" | "ln"))
            .map(|_| index)
    })
}

pub(crate) fn wrapped_command_word_index(words: &[String]) -> Option<usize> {
    let mut index = command_word_index(words)?;
    loop {
        // A wrapper asked only to describe itself runs nothing.
        let wrapper = words.get(index)?.rsplit(['/', '\\']).next()?;
        if matches!(
            wrapper,
            "command" | "builtin" | "env" | "sudo" | "doas" | "exec" | "nice" | "time" | "nohup"
        ) && words[index + 1..]
            .iter()
            .take_while(|word| word.starts_with('-'))
            .any(|word| {
                matches!(word.as_str(), "--help" | "--version")
                    || wrapper == "sudo"
                        && matches!(
                            word.as_str(),
                            "-l" | "--list"
                                | "-v"
                                | "--validate"
                                | "-k"
                                | "-K"
                                | "-V"
                                | "--reset-timestamp"
                                | "--remove-timestamp"
                        )
                    || wrapper == "doas" && word == "-C"
            })
        {
            return None;
        }
        match words.get(index)?.rsplit(['/', '\\']).next()? {
            "command" => {
                index += 1;
                while matches!(words.get(index).map(String::as_str), Some("-p" | "--")) {
                    index += 1;
                }
                if matches!(words.get(index).map(String::as_str), Some("-v" | "-V")) {
                    return None;
                }
            }
            "builtin" => {
                index += 1;
                if words.get(index).map(String::as_str) == Some("--") {
                    index += 1;
                }
            }
            "env" => {
                index += 1;
                while let Some(word) = words.get(index) {
                    if word == "--" {
                        index += 1;
                        break;
                    }
                    if shell_assignment(word) {
                        index += 1;
                    } else if matches!(word.as_str(), "-u" | "--unset" | "-C" | "--chdir") {
                        index += 2;
                    } else if matches!(word.as_str(), "-S" | "--split-string") {
                        return None;
                    } else if word.starts_with('-') {
                        index += 1;
                    } else {
                        break;
                    }
                }
            }
            "sudo" => {
                index += 1;
                while let Some(word) = words.get(index) {
                    if word == "--" {
                        index += 1;
                        break;
                    }
                    if matches!(
                        word.as_str(),
                        "-u" | "--user"
                            | "-g"
                            | "--group"
                            | "-h"
                            | "--host"
                            | "-p"
                            | "--prompt"
                            | "-C"
                            | "--close-from"
                            | "-R"
                            | "--chroot"
                            | "-D"
                            | "--chdir"
                    ) {
                        index += 2;
                    } else if word.starts_with('-') || shell_assignment(word) {
                        index += 1;
                    } else {
                        break;
                    }
                }
            }
            "doas" => {
                index += 1;
                while let Some(word) = words.get(index) {
                    if matches!(word.as_str(), "-u" | "-C") {
                        index += 2;
                    } else if word.starts_with('-') {
                        index += 1;
                    } else {
                        break;
                    }
                }
            }
            "exec" => {
                index += 1;
                while let Some(word) = words.get(index) {
                    if word == "-a" {
                        index += 2;
                    } else if word == "--" {
                        index += 1;
                        break;
                    } else if word.starts_with('-') {
                        index += 1;
                    } else {
                        break;
                    }
                }
            }
            "nice" => {
                index += 1;
                while let Some(word) = words.get(index) {
                    if matches!(word.as_str(), "-n" | "--adjustment") {
                        index += 2;
                    } else if word.starts_with('-') {
                        index += 1;
                    } else {
                        break;
                    }
                }
            }
            "time" => {
                index += 1;
                while words.get(index).is_some_and(|word| word.starts_with('-')) {
                    index += 1;
                }
            }
            "nohup" | "busybox" => index += 1,
            _ => return Some(index),
        }
    }
}

pub(crate) fn docker_unpinned_images(line: &str) -> Vec<String> {
    let mut images = Vec::new();
    if !line.contains("docker") {
        return images;
    }
    for words in nested_stage_words(line, false) {
        let Some(image) = docker_pull_or_run_image(&words) else {
            continue;
        };
        if docker_image_is_unpinned(&image) && !images.contains(&image) {
            images.push(image);
        }
    }
    images
}

fn docker_pull_or_run_image(words: &[String]) -> Option<String> {
    let docker = executed_word_index(words)?;
    if !matches!(
        words[docker].rsplit(['/', '\\']).next(),
        Some("docker" | "docker.exe")
    ) {
        return None;
    }
    let mut i = docker + 1;
    let subcommand = words.get(i)?.as_str();
    let subcommand = match subcommand {
        "image" | "container" => {
            i += 1;
            words.get(i)?.as_str()
        }
        other => other,
    };
    i += 1;
    match subcommand {
        "pull" => docker_image_after_options(&words[i..], &["--platform"], ""),
        "run" => docker_image_after_options(
            &words[i..],
            DOCKER_RUN_VALUE_OPTIONS,
            DOCKER_RUN_SHORT_VALUE_OPTIONS,
        ),
        _ => None,
    }
}

/// `docker run` options that take a value. An option missing here is read as
/// a switch, so the word after it is still checked as an image.
const DOCKER_RUN_VALUE_OPTIONS: &[&str] = &[
    "--add-host",
    "--annotation",
    "--attach",
    "--blkio-weight",
    "--blkio-weight-device",
    "--cap-add",
    "--cap-drop",
    "--cgroup-parent",
    "--cgroupns",
    "--cidfile",
    "--cpu-count",
    "--cpu-percent",
    "--cpu-period",
    "--cpu-quota",
    "--cpu-rt-period",
    "--cpu-rt-runtime",
    "--cpu-shares",
    "--cpus",
    "--cpuset-cpus",
    "--cpuset-mems",
    "--detach-keys",
    "--device",
    "--device-cgroup-rule",
    "--device-read-bps",
    "--device-read-iops",
    "--device-write-bps",
    "--device-write-iops",
    "--dns",
    "--dns-opt",
    "--dns-option",
    "--dns-search",
    "--domainname",
    "--entrypoint",
    "--env",
    "--env-file",
    "--expose",
    "--gpus",
    "--group-add",
    "--health-cmd",
    "--health-interval",
    "--health-retries",
    "--health-start-interval",
    "--health-start-period",
    "--health-timeout",
    "--hostname",
    "--io-maxbandwidth",
    "--io-maxiops",
    "--ip",
    "--ip6",
    "--ipc",
    "--isolation",
    "--kernel-memory",
    "--label",
    "--label-file",
    "--link",
    "--link-local-ip",
    "--log-driver",
    "--log-opt",
    "--mac-address",
    "--memory",
    "--memory-reservation",
    "--memory-swap",
    "--memory-swappiness",
    "--mount",
    "--name",
    "--net",
    "--net-alias",
    "--network",
    "--network-alias",
    "--oom-score-adj",
    "--pid",
    "--pids-limit",
    "--platform",
    "--publish",
    "--pull",
    "--restart",
    "--runtime",
    "--security-opt",
    "--shm-size",
    "--stop-signal",
    "--stop-timeout",
    "--storage-opt",
    "--sysctl",
    "--tmpfs",
    "--ulimit",
    "--user",
    "--userns",
    "--uts",
    "--volume",
    "--volume-driver",
    "--volumes-from",
    "--workdir",
];
const DOCKER_RUN_SHORT_VALUE_OPTIONS: &str = "acehlmpuvw";

fn docker_image_after_options(
    args: &[String],
    value_options: &[&str],
    short_value_options: &str,
) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let word = args[i].as_str();
        if word == "--" {
            return args.get(i + 1).cloned();
        }
        let Some(short) = word.strip_prefix('-') else {
            return Some(word.to_string());
        };
        let takes_next_word = if short.starts_with('-') {
            value_options.contains(&word)
        } else {
            // In a cluster such as `-dp 80:80`, the first option with a value
            // takes what is left of the word, or the next one.
            short
                .find(|flag| short_value_options.contains(flag))
                .is_some_and(|flag| flag + 1 == short.len())
        };
        i += 1 + usize::from(takes_next_word);
    }
    None
}

fn docker_image_is_unpinned(image: &str) -> bool {
    if image.contains('$') || image.contains('@') {
        return false;
    }
    let last_segment = image.rsplit('/').next().unwrap_or(image);
    match last_segment.rsplit_once(':') {
        Some((_, tag)) => tag.eq_ignore_ascii_case("latest"),
        None => true,
    }
}

fn fetch_output_targets_for_stage(
    stage: &ShellStage,
    wget_configured: bool,
    curl_configured: bool,
) -> Vec<String> {
    let fetch_index = stage
        .words
        .iter()
        .position(|word| fetch_program(word).is_some());
    let Some(fetch_index) = fetch_index else {
        return Vec::new();
    };
    let option_targets = match fetch_program(&stage.words[fetch_index]) {
        Some("curl") => {
            let words = &stage.words[fetch_index + 1..];
            let reads_default_config =
                !matches!(words.first().map(String::as_str), Some("-q" | "--disable"));
            curl_output_targets(words, curl_configured && reads_default_config)
        }
        Some("wget") => wget_output_targets(
            &stage.words[fetch_index + 1..],
            wget_configured
                || stage.words[..fetch_index]
                    .iter()
                    .any(|word| word.starts_with("WGETRC=")),
        ),
        _ => Vec::new(),
    };
    let mut targets: Vec<String> = if option_targets.is_empty() {
        redirect_output_target(&stage.words).into_iter().collect()
    } else {
        option_targets
    };
    if stage.words.windows(2).any(|pair| {
        matches!(pair[0].as_str(), ">" | ">>") && literal_fetch_target(&pair[1]).is_none()
    }) && !targets.iter().any(|target| target == UNKNOWN_FETCH_OUTPUT)
    {
        targets.push(UNKNOWN_FETCH_OUTPUT.to_string());
    }
    targets
}

fn fetch_program(word: &str) -> Option<&'static str> {
    match word.rsplit(['/', '\\']).next().unwrap_or(word) {
        "curl" | "curl.exe" => Some("curl"),
        "wget" | "wget.exe" => Some("wget"),
        _ => None,
    }
}

fn curl_output_targets(words: &[String], configured: bool) -> Vec<String> {
    let mut targets = Vec::new();
    let mut remote_names = false;
    let mut remote_header_name = false;
    let mut output_dir = None;
    let mut output_dir_unknown = false;
    let mut unknown_output = configured || curl_uses_explicit_config(words);
    let mut i = 0;
    while i < words.len() {
        let word = words[i].as_str();
        if matches!(word, "-o" | "--output") {
            match words
                .get(i + 1)
                .and_then(|target| literal_fetch_target(target))
            {
                Some(target) => targets.push(target),
                None => unknown_output = true,
            }
            i += 2;
            continue;
        }
        if let Some(target) = word.strip_prefix("--output=") {
            match literal_fetch_target(target) {
                Some(target) => targets.push(target),
                None => unknown_output = true,
            }
        }
        if word == "-O"
            || word == "--remote-name"
            || word == "--remote-name-all"
            || short_flag_has_remote_name(word)
        {
            remote_names = true;
        }
        if word == "--remote-header-name" || short_flag_has_remote_header_name(word) {
            remote_header_name = true;
        }
        if word == "--output-dir" {
            match words
                .get(i + 1)
                .and_then(|directory| literal_fetch_target(directory))
            {
                Some(directory) => output_dir = Some(directory),
                None => {
                    unknown_output = true;
                    output_dir_unknown = true;
                }
            }
            i += 2;
            continue;
        }
        if let Some(directory) = word.strip_prefix("--output-dir=") {
            match literal_fetch_target(directory) {
                Some(directory) => output_dir = Some(directory),
                None => {
                    unknown_output = true;
                    output_dir_unknown = true;
                }
            }
        }
        if short_flag_uses_output(word) {
            match words
                .get(i + 1)
                .and_then(|target| literal_fetch_target(target))
            {
                Some(target) => targets.push(target),
                None => unknown_output = true,
            }
            i += 2;
            continue;
        }
        if let Some(target) = curl_attached_output(word) {
            match literal_fetch_target(target) {
                Some(target) => targets.push(target),
                None => unknown_output = true,
            }
        }
        i += 1;
    }
    if remote_names {
        if remote_header_name || words.iter().any(|word| word.contains(['$', '`'])) {
            unknown_output = true;
        }
        if !remote_header_name {
            let remote_targets: Vec<String> = words
                .iter()
                .filter(|word| !word.starts_with('-'))
                .filter_map(|url| {
                    crate::audit_patterns::is_http_url(url)
                        .then(|| url_basename(url))
                        .flatten()
                })
                .collect();
            if remote_targets.is_empty() {
                unknown_output = true;
            } else {
                targets.extend(remote_targets);
            }
        }
    }
    if output_dir_unknown {
        targets.clear();
    }
    if unknown_output {
        targets.push(UNKNOWN_FETCH_OUTPUT.to_string());
    }
    if let Some(directory) = output_dir {
        for target in &mut targets {
            if target != UNKNOWN_FETCH_OUTPUT && !target.starts_with('/') {
                *target = format!("{directory}/{target}");
            }
        }
    }
    targets
}

fn curl_uses_explicit_config(words: &[String]) -> bool {
    words.iter().any(|word| {
        word == "-K"
            || word == "--config"
            || word.starts_with("--config=")
            || word
                .strip_prefix('-')
                .is_some_and(|flags| !flags.starts_with('-') && flags.contains('K'))
    })
}

fn curl_attached_output(word: &str) -> Option<&str> {
    let flags = word.strip_prefix('-')?;
    if flags.starts_with('-') {
        return None;
    }
    let pos = flags.find('o')?;
    let target = &flags[pos + 1..];
    (!target.is_empty()).then_some(target)
}

fn short_flag_uses_output(word: &str) -> bool {
    let Some(flags) = word.strip_prefix('-') else {
        return false;
    };
    !flags.starts_with('-') && flags.ends_with('o')
}

fn short_flag_has_remote_name(word: &str) -> bool {
    let Some(flags) = word.strip_prefix('-') else {
        return false;
    };
    !flags.starts_with('-') && flags.contains('O')
}

fn short_flag_has_remote_header_name(word: &str) -> bool {
    let Some(flags) = word.strip_prefix('-') else {
        return false;
    };
    !flags.starts_with('-') && flags.contains('J')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WgetShortValue {
    Output,
    Directory,
    Execute,
    Other,
}

fn wget_short_options(word: &str) -> (bool, Option<(WgetShortValue, &str)>) {
    let Some(flags) = word.strip_prefix('-') else {
        return (false, None);
    };
    if flags.starts_with('-') || flags.is_empty() {
        return (false, None);
    }
    let bytes = flags.as_bytes();
    let mut response_selects_name = false;
    let mut index = 0;
    while index < bytes.len() {
        let flag = bytes[index] as char;
        if flag == 'n'
            && bytes
                .get(index + 1)
                .is_some_and(|next| matches!(*next as char, 'd' | 'H' | 'c' | 'v' | 'p'))
        {
            index += 2;
            continue;
        }
        if matches!(flag, 'r' | 'm' | 'E' | 'p' | 'x') {
            response_selects_name = true;
        }
        let value = match flag {
            'O' => Some(WgetShortValue::Output),
            'P' => Some(WgetShortValue::Directory),
            'e' => Some(WgetShortValue::Execute),
            'a' | 'A' | 'B' | 'D' | 'i' | 'l' | 'o' | 'Q' | 'R' | 't' | 'T' | 'U' | 'w' | 'X'
            | 'Y' => Some(WgetShortValue::Other),
            _ => None,
        };
        if let Some(value) = value {
            return (response_selects_name, Some((value, &flags[index + 1..])));
        }
        index += 1;
    }
    (response_selects_name, None)
}

fn wget_output_targets(words: &[String], configured: bool) -> Vec<String> {
    let mut response_selects_name = configured;
    let mut directory_prefix = None;
    let mut directory_prefix_unknown = false;
    let mut i = 0;
    while i < words.len() {
        let word = words[i].as_str();
        if word == "--output-document" {
            return match words
                .get(i + 1)
                .and_then(|target| literal_fetch_target(target))
            {
                Some(target) => vec![target],
                None => vec![UNKNOWN_FETCH_OUTPUT.to_string()],
            };
        }
        if let Some(target) = word.strip_prefix("--output-document=") {
            return literal_fetch_target(target).map_or_else(
                || vec![UNKNOWN_FETCH_OUTPUT.to_string()],
                |target| vec![target],
            );
        }
        if word == "--directory-prefix" {
            match words
                .get(i + 1)
                .and_then(|directory| literal_fetch_target(directory))
            {
                Some(directory) => directory_prefix = Some(directory),
                None => directory_prefix_unknown = true,
            }
            i += 2;
            continue;
        }
        if let Some(directory) = word.strip_prefix("--directory-prefix=") {
            match literal_fetch_target(directory) {
                Some(directory) => directory_prefix = Some(directory),
                None => directory_prefix_unknown = true,
            }
        }
        if matches!(
            word,
            "--content-disposition"
                | "--trust-server-names"
                | "--force-directories"
                | "--protocol-directories"
                | "--no-host-directories"
                | "--recursive"
                | "--mirror"
                | "--adjust-extension"
                | "--page-requisites"
                | "--restrict-file-names"
                | "--cut-dirs"
                | "--execute"
                | "--config"
        ) || word.starts_with("--cut-dirs=")
            || word.starts_with("--restrict-file-names=")
            || word.starts_with("--execute=")
            || word.starts_with("--config=")
        {
            response_selects_name = true;
        }
        let (short_selects_name, short_value) = wget_short_options(word);
        response_selects_name |= short_selects_name;
        if let Some((kind, attached)) = short_value {
            let value = if attached.is_empty() {
                i += 1;
                words.get(i).map(String::as_str)
            } else {
                Some(attached)
            };
            match kind {
                WgetShortValue::Output => {
                    return value.and_then(literal_fetch_target).map_or_else(
                        || vec![UNKNOWN_FETCH_OUTPUT.to_string()],
                        |target| vec![target],
                    );
                }
                WgetShortValue::Directory => match value.and_then(literal_fetch_target) {
                    Some(directory) => directory_prefix = Some(directory),
                    None => directory_prefix_unknown = true,
                },
                WgetShortValue::Execute => response_selects_name = true,
                WgetShortValue::Other => {}
            }
        }
        i += 1;
    }
    if response_selects_name || directory_prefix_unknown {
        return vec![UNKNOWN_FETCH_OUTPUT.to_string()];
    }
    let mut inferred: Vec<String> = words
        .iter()
        .filter(|word| crate::audit_patterns::is_http_url(word))
        .filter_map(|url| url_basename(url))
        .collect();
    if let Some(directory) = directory_prefix {
        for target in &mut inferred {
            *target = format!("{directory}/{target}");
        }
    }
    if inferred.is_empty()
        && words
            .iter()
            .any(|word| !word.starts_with('-') && word != "-")
    {
        vec![UNKNOWN_FETCH_OUTPUT.to_string()]
    } else {
        inferred
    }
}

fn redirect_output_target(words: &[String]) -> Option<String> {
    words.windows(2).find_map(|pair| {
        if pair[0] == ">" || pair[0] == ">>" {
            literal_fetch_target(&pair[1])
        } else {
            None
        }
    })
}

fn usable_target(target: &str) -> Option<String> {
    let target = normalize_path_token(target);
    (!target.is_empty() && target != "-" && !target.starts_with('&')).then_some(target)
}

fn literal_fetch_target(target: &str) -> Option<String> {
    let target = usable_target(target)?;
    (!target.contains(['$', '`'])).then_some(target)
}

fn url_basename(url: &str) -> Option<String> {
    let clean = url.split(['?', '#']).next().unwrap_or(url);
    let name = clean.rsplit('/').next().unwrap_or_default();
    usable_target(name)
}

#[cfg(test)]
pub(crate) fn checksum_verifies_target(line: &str, target: &str) -> bool {
    checksum_verifies_target_with_material(line, target, &[])
}

#[cfg(test)]
pub(crate) fn checksum_verifies_target_with_material(
    line: &str,
    target: &str,
    runtime_downloads: &[String],
) -> bool {
    checksum_verifies_target_with_material_policy(line, target, runtime_downloads, true, Some(""))
}

#[cfg(test)]
pub(crate) fn checksum_verifies_target_with_material_policy(
    line: &str,
    target: &str,
    runtime_downloads: &[String],
    trust_gpg_verification: bool,
    working_directory: Option<&str>,
) -> bool {
    let verification_count = parse_shell_line(line)
        .iter()
        .flat_map(|command| &command.stages)
        .filter(|stage| stage_runs_checksum_verify(stage))
        .count();
    let working_directories = vec![working_directory.map(str::to_string); verification_count];
    checksum_verifies_target_with_material_policy_at(
        line,
        target,
        runtime_downloads,
        trust_gpg_verification,
        &working_directories,
    )
}

pub(crate) fn checksum_verifies_target_with_material_policy_at(
    line: &str,
    target: &str,
    runtime_downloads: &[String],
    trust_gpg_verification: bool,
    verification_working_directories: &[Option<String>],
) -> bool {
    if line.contains("||")
        || target == UNKNOWN_FETCH_OUTPUT
        || runtime_downloads
            .iter()
            .any(|path| path == UNKNOWN_FETCH_OUTPUT)
    {
        return false;
    }
    let commands = parse_shell_line(line);
    let mut verification_index = 0;
    for (command_index, command) in commands.iter().enumerate() {
        let failure_is_preserved = commands[command_index..].iter().all(|command| {
            command.following_control.is_none()
                || command.following_control == Some(ShellControl::And)
        });
        for (checksum_stage, stage) in command.stages.iter().enumerate() {
            if !stage_runs_checksum_verify(stage) {
                continue;
            }
            let working_directory = verification_working_directories
                .get(verification_index)
                .and_then(Option::as_deref);
            verification_index += 1;
            if !failure_is_preserved
                || checksum_stage + 1 != command.stages.len()
                || working_directory.is_none()
                || !trust_gpg_verification && stage_is_gpg_verification(stage)
                || stage_has_dynamic_verification_input(stage)
            {
                continue;
            }
            let downloaded_verification_material = runtime_downloads.iter().any(|download| {
                !same_shell_path(download, target)
                    && verification_material_words(stage).iter().any(|word| {
                        checksum_word_matches_download_at(word, download, working_directory)
                    })
            });
            if !downloaded_verification_material
                && (checksum_stage_verifies_named_target(stage, target, working_directory)
                    || checksum_stage_reads_manifest_stdin(stage)
                        && match checksum_here_string(stage) {
                            Some(record) => {
                                inline_manifest_record_matches(record, target, working_directory)
                            }
                            None => command.stages[..checksum_stage].iter().any(|stage| {
                                stage_supplies_inline_checksum_manifest(
                                    stage,
                                    target,
                                    working_directory,
                                )
                            }),
                        })
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
pub(crate) fn imports_runtime_gpg_key(line: &str, runtime_downloads: &[String]) -> bool {
    imports_runtime_gpg_key_at(line, runtime_downloads, Some(""))
}

pub(crate) fn imports_runtime_gpg_key_at(
    line: &str,
    runtime_downloads: &[String],
    working_directory: Option<&str>,
) -> bool {
    parse_shell_line(line).into_iter().any(|command| {
        command
            .stages
            .iter()
            .enumerate()
            .any(|(stage_index, stage)| {
                let Some(command_index) = wrapped_command_word_index(&stage.words) else {
                    return false;
                };
                if !stage_is_gpg_import(stage) {
                    return false;
                }
                if stage.words[command_index + 1..].iter().any(|word| {
                    matches!(
                        word.split('=').next().unwrap_or_default(),
                        "--recv-keys" | "--fetch-keys" | "--receive-keys"
                    )
                }) {
                    return true;
                }
                let dynamic_import = stage.words[command_index + 1..]
                    .iter()
                    .any(|word| shell_word_is_dynamic(word));
                // The key may arrive as an operand, on standard input, or from
                // an earlier stage of the pipeline.
                let imported_words: Vec<String> = stage.words[command_index + 1..]
                    .iter()
                    .cloned()
                    .chain(input_redirection_sources(&stage.words))
                    .chain(command.stages[..stage_index].iter().flat_map(|source| {
                        source
                            .words
                            .iter()
                            .cloned()
                            .chain(input_redirection_sources(&source.words))
                    }))
                    .collect();
                let imported_download = runtime_downloads.iter().any(|download| {
                    download != UNKNOWN_FETCH_OUTPUT
                        && imported_words.iter().any(|word| {
                            checksum_word_matches_download_at(word, download, working_directory)
                        })
                });
                let streamed_download = command.stages[..stage_index].iter().any(|source| {
                    source
                        .words
                        .iter()
                        .any(|word| fetch_program(word).is_some())
                }) || stage.text.match_indices("<(").any(|(index, _)| {
                    let command = stage.text[index + 2..].trim_start();
                    command
                        .split_whitespace()
                        .next()
                        .is_some_and(|word| fetch_program(word).is_some())
                });
                imported_download
                    || streamed_download
                    || dynamic_import && !runtime_downloads.is_empty()
            })
    })
}

#[cfg(test)]
pub(crate) fn is_gpg_verification(line: &str) -> bool {
    parse_shell_line(line)
        .into_iter()
        .any(|command| command.stages.iter().any(stage_is_gpg_verification))
}

/// A verifier the stage runs, not verifier text it prints or passes along.
fn stage_runs_checksum_verify(stage: &ShellStage) -> bool {
    if let Some(index) = wrapped_command_word_index(&stage.words) {
        let program = stage.words[index]
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let program = program.strip_suffix(".exe").unwrap_or(&program);
        if matches!(
            program,
            "sha256sum" | "sha512sum" | "shasum" | "openssl" | "gpg" | "cosign" | "minisign"
        ) {
            return has_checksum_verify(&stage.words[index..].join(" "));
        }
    }
    // PowerShell compares `Get-FileHash` output inside an expression.
    unquoted_code(&stage.text)
        .to_ascii_lowercase()
        .contains("get-filehash")
        && has_checksum_verify(&stage.text)
}

/// `text` with quoted strings blanked out.
fn unquoted_code(text: &str) -> String {
    let mut code = String::with_capacity(text.len());
    let mut quote = None;
    let mut escaped = false;
    for character in text.chars() {
        if escaped {
            escaped = false;
        } else if character == '\\' && quote != Some('\'') {
            escaped = true;
        } else if quote == Some(character) {
            quote = None;
            continue;
        } else if quote.is_none() && matches!(character, '\'' | '"') {
            quote = Some(character);
            continue;
        }
        code.push(if quote.is_some() { ' ' } else { character });
    }
    code
}

fn stage_is_gpg_verification(stage: &ShellStage) -> bool {
    let Some(command_index) = wrapped_command_word_index(&stage.words) else {
        return false;
    };
    stage.words[command_index]
        .rsplit(['/', '\\'])
        .next()
        .is_some_and(|executable| matches!(executable, "gpg" | "gpg.exe"))
        && stage.words[command_index + 1..]
            .iter()
            .any(|word| word == "--verify")
}

fn stage_is_gpg_import(stage: &ShellStage) -> bool {
    let Some(command_index) = wrapped_command_word_index(&stage.words) else {
        return false;
    };
    stage.words[command_index]
        .rsplit(['/', '\\'])
        .next()
        .is_some_and(|executable| matches!(executable, "gpg" | "gpg.exe"))
        && stage.words[command_index + 1..].iter().any(|word| {
            matches!(
                word.split('=').next().unwrap_or_default(),
                "--import" | "-import" | "--recv-keys" | "--fetch-keys" | "--receive-keys"
            )
        })
}

fn stage_has_dynamic_verification_input(stage: &ShellStage) -> bool {
    let here_string = checksum_here_string(stage).is_some();
    stage_is_negated(stage)
        || stage.text.contains("<(")
        || stage.text.contains(">(")
        || wrapped_command_word_index(&stage.words).is_some_and(|command_index| {
            stage.words[command_index + 1..].iter().any(|word| {
                shell_word_is_dynamic(word)
                    || shell_word_is_input_redirection(word) && !(here_string && word == "<<<")
                    || URL_RE.is_match(word)
            })
        })
}

fn verification_material_words(stage: &ShellStage) -> Vec<&str> {
    let minisign = wrapped_command_word_index(&stage.words).is_some_and(|index| {
        matches!(
            stage.words[index].rsplit('/').next(),
            Some("minisign" | "minisign.exe")
        )
    });
    stage
        .words
        .iter()
        .map(|word| {
            if minisign
                && let Some(flags) = word
                    .strip_prefix('-')
                    .filter(|flags| !flags.starts_with('-'))
            {
                for (index, flag) in flags.char_indices() {
                    if "mpPxsS".contains(flag) {
                        let attached = &flags[index + 1..];
                        return if attached.is_empty() {
                            word.as_str()
                        } else {
                            attached
                        };
                    }
                }
            }
            word.as_str()
        })
        .collect()
}

fn stage_is_negated(stage: &ShellStage) -> bool {
    command_word_index(&stage.words)
        .and_then(|index| stage.words.get(index))
        .is_some_and(|word| word == "!")
}

fn shell_word_is_input_redirection(word: &str) -> bool {
    word.trim_start_matches(|character: char| character.is_ascii_digit())
        .starts_with('<')
}

fn shell_word_is_dynamic(word: &str) -> bool {
    word.contains(['$', '`'])
}

fn checksum_stage_verifies_named_target(
    stage: &ShellStage,
    target: &str,
    working_directory: Option<&str>,
) -> bool {
    if checksum_stage_reads_named_manifest(stage) {
        return false;
    }
    if !stage.text.to_ascii_lowercase().contains("get-filehash") {
        let Some(command) = wrapped_command_word_index(&stage.words) else {
            return false;
        };
        let program = stage.words[command]
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default();
        if matches!(program, "cosign" | "cosign.exe")
            && !stage.words[command + 1..]
                .iter()
                .any(|word| word == "verify-blob")
        {
            return false;
        }
        let mut arguments = stage.words[command + 1..].iter();
        let mut last_target = None;
        while let Some(word) = arguments.next() {
            if matches!(
                word.as_str(),
                "--key"
                    | "--signature"
                    | "--certificate"
                    | "--bundle"
                    | "--certificate-identity"
                    | "--certificate-oidc-issuer"
                    | "--homedir"
                    | "--keyring"
                    | "--status-fd"
                    | "-P"
                    | "-p"
                    | "-x"
            ) {
                arguments.next();
            } else if word == "-m" || word.starts_with('-') && word.ends_with('m') {
                last_target = arguments.next();
            } else if !word.starts_with('-') && !matches!(word.as_str(), "verify" | "verify-blob") {
                last_target = Some(word);
            }
        }
        return last_target.is_some_and(|word| {
            checksum_word_matches_download_at(word, target, working_directory)
        });
    }

    POWERSHELL_FILE_HASH_LITERAL_COMPARE_RE
        .captures_iter(&stage.text)
        .any(|captures| {
            captures.name("target").is_some_and(|value| {
                checksum_word_matches_download_at(value.as_str(), target, working_directory)
            })
        })
}

fn checksum_stage_reads_named_manifest(stage: &ShellStage) -> bool {
    let Some(command_index) = wrapped_command_word_index(&stage.words) else {
        return false;
    };
    let checksum_command = stage.words[command_index]
        .rsplit(['/', '\\'])
        .next()
        .is_some_and(|command| {
            matches!(
                command.to_ascii_lowercase().as_str(),
                "sha256sum" | "sha512sum" | "shasum"
            )
        });
    checksum_command
        && stage.words[command_index + 1..]
            .iter()
            .any(|word| matches!(word.as_str(), "-c" | "--check"))
}

/// Whether the checksum list comes from the pipe or a here-string: a check
/// reads standard input when it names no file, or names `-`.
fn checksum_stage_reads_manifest_stdin(stage: &ShellStage) -> bool {
    if stage.words.iter().any(|word| word == "-") {
        return true;
    }
    if !checksum_stage_reads_named_manifest(stage) {
        return false;
    }
    let Some(command_index) = wrapped_command_word_index(&stage.words) else {
        return false;
    };
    let mut arguments = stage.words[command_index + 1..].iter();
    while let Some(argument) = arguments.next() {
        if matches!(argument.as_str(), "-a" | "--algorithm" | "<<<") {
            arguments.next();
        } else if matches!(argument.as_str(), "1" | "2")
            && matches!(
                arguments.as_slice().first().map(String::as_str),
                Some(">" | ">>")
            )
        {
            // A redirected descriptor is no file to check.
            arguments.nth(1);
        } else if !argument.starts_with('-') {
            return false;
        }
    }
    true
}

/// The literal text a checksum command reads from its only here-string.
fn checksum_here_string(stage: &ShellStage) -> Option<&str> {
    let mut here_strings = stage
        .words
        .iter()
        .enumerate()
        .filter(|(_, word)| *word == "<<<");
    let (index, _) = here_strings.next()?;
    let text = stage.words.get(index + 1)?;
    (here_strings.next().is_none()
        && checksum_stage_reads_named_manifest(stage)
        && !shell_word_is_dynamic(text))
    .then_some(text)
}

fn stage_supplies_inline_checksum_manifest(
    stage: &ShellStage,
    target: &str,
    working_directory: Option<&str>,
) -> bool {
    let Some(command_index) = command_word_index(&stage.words) else {
        return false;
    };
    let trusted_inline_command = stage
        .words
        .get(command_index)
        .and_then(|word| word.rsplit('/').next())
        .is_some_and(|command| matches!(command, "echo" | "printf" | "Write-Output"));
    if !trusted_inline_command {
        return false;
    }

    let arguments = &stage.words[command_index + 1..];
    arguments
        .iter()
        .any(|word| inline_manifest_record_matches(word, target, working_directory))
        || arguments.windows(2).any(|pair| {
            is_full_inline_digest(&pair[0])
                && checksum_word_matches_download_at(&pair[1], target, working_directory)
        })
}

fn inline_manifest_record_matches(
    word: &str,
    target: &str,
    working_directory: Option<&str>,
) -> bool {
    word.split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .any(|pair| {
            is_full_inline_digest(pair[0])
                && checksum_word_matches_download_at(pair[1], target, working_directory)
        })
}

fn is_full_inline_digest(word: &str) -> bool {
    let word = word.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '{' | '}'));
    INLINE_DIGEST_RE.is_match(word)
}

fn checksum_word_matches_download_at(
    word: &str,
    target: &str,
    working_directory: Option<&str>,
) -> bool {
    let target = normalize_path_token(target);
    word.split_whitespace().any(|word| {
        let word = if word.starts_with('-') {
            word.split_once('=').map_or(word, |(_, value)| value)
        } else {
            word
        };
        let word = word.strip_prefix('*').unwrap_or(word);
        let Some(word) = resolve_shell_path(word, working_directory) else {
            return false;
        };
        word == target
            || word
                .strip_prefix(&target)
                .is_some_and(|suffix| suffix.eq_ignore_ascii_case(").Hash"))
    })
}

fn resolve_shell_path(path: &str, working_directory: Option<&str>) -> Option<String> {
    if shell_word_is_dynamic(path) {
        return None;
    }
    let path = normalize_path_token(path);
    if path.starts_with('/') {
        return Some(path);
    }
    let directory = working_directory?;
    Some(if directory.is_empty() {
        path
    } else {
        normalize_path_token(&format!("{directory}/{path}"))
    })
}

pub(crate) fn git_clone_has_bound_sha_checkout(logical: &[(usize, String)], li: usize) -> bool {
    let clones = unpinned_git_clones(&logical[li].1);
    !clones.is_empty()
        && clones
            .iter()
            .all(|clone| clone_has_bound_sha_checkout(logical, li, clone))
}

/// The pattern match stands unless parsing positively shows every clone on the
/// line is pinned; a clone the parser cannot see (`sh -c`, or text that only
/// mentions one) stays a finding.
pub(crate) fn has_unpinned_git_clone(line: &str) -> bool {
    if !crate::audit_patterns::SH_GIT_CLONE.is_match(line) {
        return false;
    }
    let clones: Vec<_> = parse_shell_line(line)
        .into_iter()
        .flat_map(|command| command.stages)
        .filter(stage_has_git_clone)
        .collect();
    crate::audit_patterns::SH_GIT_CLONE.find_iter(line).count() > clones.len()
        || clones
            .iter()
            .any(|stage| !git_clone_has_pinned_ref(&stage.text))
}

fn unpinned_git_clones(line: &str) -> Vec<GitCloneCommand> {
    parse_shell_line(line)
        .into_iter()
        .enumerate()
        .flat_map(|(command_index, command)| {
            command
                .stages
                .into_iter()
                .filter(|stage| {
                    stage_has_git_clone(stage) && !git_clone_has_pinned_ref(&stage.text)
                })
                .map(move |stage| GitCloneCommand {
                    dir: git_clone_dir(&stage),
                    command_index,
                })
        })
        .collect()
}

fn stage_has_git_clone(stage: &ShellStage) -> bool {
    git_word_index(&stage.words)
        .is_some_and(|idx| stage.words.get(idx + 1).is_some_and(|w| w == "clone"))
}

fn git_clone_dir(stage: &ShellStage) -> Option<String> {
    let git = git_word_index(&stage.words)?;
    let args = &stage.words[git + 2..];
    let mut positionals = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let word = args[i].as_str();
        if git_clone_option_takes_value(word) {
            i += 2;
            continue;
        }
        if let Some(flag) = word.split_once('=').map(|(flag, _)| flag)
            && git_clone_option_takes_value(flag)
        {
            i += 1;
            continue;
        }
        if word.starts_with('-') {
            i += 1;
            continue;
        }
        positionals.push(word);
        i += 1;
    }

    if let Some(dir) = positionals.get(1) {
        usable_target(dir)
    } else {
        positionals.first().and_then(|url| clone_default_dir(url))
    }
}

fn git_clone_option_takes_value(flag: &str) -> bool {
    matches!(
        flag,
        "-b" | "--branch"
            | "-c"
            | "--config"
            | "--depth"
            | "--origin"
            | "-o"
            | "--template"
            | "--reference"
            | "--reference-if-able"
            | "--separate-git-dir"
            | "--jobs"
            | "-j"
    )
}

fn clone_default_dir(url: &str) -> Option<String> {
    let clean = url.trim_end_matches('/').trim_end_matches(".git");
    usable_target(clean.rsplit(['/', ':']).next().unwrap_or(clean))
}

fn clone_has_bound_sha_checkout(
    logical: &[(usize, String)],
    clone_line: usize,
    clone: &GitCloneCommand,
) -> bool {
    let Some(clone_dir) = clone.dir.as_deref() else {
        return false;
    };
    let mut current_dir: Option<String> = None;
    for offset in 0..=3 {
        let Some((_, line)) = logical.get(clone_line + offset) else {
            break;
        };
        let commands = parse_shell_line(line);
        for (command_index, command) in commands.iter().enumerate() {
            if offset == 0 && command_index <= clone.command_index {
                continue;
            }
            if let Some(dir) = command_cd_dir(command) {
                current_dir = Some(dir);
                continue;
            }
            if command_has_bound_checkout(command, clone_dir, current_dir.as_deref()) {
                return true;
            }
        }
    }
    false
}

fn command_cd_dir(command: &ShellCommand) -> Option<String> {
    let stage = command.stages.first()?;
    let idx = command_word_index(&stage.words)?;
    if stage.words[idx] == "cd" {
        stage.words.get(idx + 1).and_then(|dir| usable_target(dir))
    } else {
        None
    }
}

fn command_has_bound_checkout(
    command: &ShellCommand,
    clone_dir: &str,
    current_dir: Option<&str>,
) -> bool {
    command.stages.iter().any(|stage| {
        git_checkout_sha_dir(stage).is_some_and(|checkout_dir| match checkout_dir {
            Some(dir) => same_shell_path(&dir, clone_dir),
            None => current_dir.is_some_and(|dir| same_shell_path(dir, clone_dir)),
        })
    })
}

fn git_checkout_sha_dir(stage: &ShellStage) -> Option<Option<String>> {
    let git = git_word_index(&stage.words)?;
    let mut checkout_dir = None;
    let mut i = git + 1;
    while i < stage.words.len() {
        let word = stage.words[i].as_str();
        if word == "-C" {
            checkout_dir = stage.words.get(i + 1).and_then(|dir| usable_target(dir));
            i += 2;
            continue;
        }
        if let Some(dir) = word.strip_prefix("-C")
            && !dir.is_empty()
        {
            checkout_dir = usable_target(dir);
            i += 1;
            continue;
        }
        if word == "checkout" && stage.words.get(i + 1).is_some_and(|sha| is_full_sha(sha)) {
            return stage.words[i + 2..]
                .iter()
                .all(|word| matches!(word.as_str(), "--quiet" | "-q" | "--force" | "-f"))
                .then_some(checkout_dir);
        }
        i += 1;
    }
    None
}

/// Git in the command position, after wrappers and an opening subshell.
fn git_word_index(words: &[String]) -> Option<usize> {
    let mut words = words.to_vec();
    if let Some(first) = words.first_mut() {
        *first = first.trim_start_matches('(').to_string();
    }
    // A Dockerfile line starts with its `RUN` instruction and options.
    let offset = if words
        .first()
        .is_some_and(|word| word.eq_ignore_ascii_case("RUN"))
    {
        1 + words[1..]
            .iter()
            .take_while(|word| word.starts_with("--"))
            .count()
    } else {
        0
    };
    let index = offset + wrapped_command_word_index(&words[offset..])?;
    words[index]
        .rsplit(['/', '\\'])
        .next()
        .is_some_and(|name| name == "git" || name == "git.exe")
        .then_some(index)
}

fn is_full_sha(word: &str) -> bool {
    word.len() == 40 && word.chars().all(|c| c.is_ascii_hexdigit())
}

fn same_shell_path(left: &str, right: &str) -> bool {
    normalize_path_token(left) == normalize_path_token(right)
}

fn normalize_path_token(path: &str) -> String {
    let path = path
        .trim_matches(|c| matches!(c, '"' | '\'' | ')' | '(' | ',' | ';'))
        .trim()
        .replace('\\', "/");
    let absolute = path.starts_with('/');
    let mut components: Vec<&str> = Vec::new();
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

#[cfg(test)]
mod tests {
    use super::*;

    fn commands(script: &str) -> Vec<String> {
        script_commands(script, false)
            .commands
            .into_iter()
            .map(|command| command.text)
            .collect()
    }

    #[test]
    fn script_commands_skip_comments_and_join_continuations() {
        assert_eq!(
            commands("# don't stop\na # it's \"fine\n\nb \\\n  --flag; c"),
            ["a", "b   --flag", "c"]
        );
        assert_eq!(
            commands("echo a#b ${#c} \"$#\"; d"),
            ["echo a#b ${#c} \"$#\"", "d"]
        );
        assert_eq!(commands("a |\n b\nc"), ["a |  b", "c"]);
    }

    #[test]
    fn script_commands_keep_quotes_and_substitutions_whole() {
        for command in [
            "a \"b; c\"",
            "a 'b\nc'",
            "a $(b; c # don't\n)",
            "a \"$(b \"c; d\")\"",
            "a `b; c`",
            "a ${b:-\"c;d\"}",
            "a $'it\\'s; b'",
            "a \"${b:-it's}\"",
            "a $((1 << 2))",
            "((a <<= 1))",
        ] {
            let script = script_commands(&format!("{command}\nlast"), false);
            assert!(script.closed, "{command}");
            assert_eq!(script.commands.len(), 2, "{command}");
            assert_eq!(script.commands[1].text, "last", "{command}");
        }
    }

    #[test]
    fn script_commands_separate_here_documents() {
        let script = script_commands(
            "cat <<A <<-'B' && b\nit's\nA\n\tdon't \"\n\tB\nc <<< \"d\"",
            false,
        );
        assert!(script.closed);
        let texts: Vec<_> = script
            .commands
            .iter()
            .map(|command| (command.conditional, command.text.as_str()))
            .collect();
        assert_eq!(
            texts,
            [
                (false, "cat </dev/stdin </dev/stdin"),
                (true, "b"),
                (false, "c <<< \"d\""),
            ]
        );
        assert_eq!(script.commands[0].documents, ["it's\n", "don't \"\n"]);
    }

    #[test]
    fn script_commands_report_an_unclosed_script() {
        for script in ["a 'b", "a \"b", "a $(b", "a `b", "cat <<A\nb", "a ${b"] {
            assert!(!script_commands(script, false).closed, "{script}");
        }
    }

    #[test]
    fn powershell_script_commands_follow_its_syntax() {
        let script = script_commands(
            "<# it's #>\n# don't\n$a = @\"\nit's\n\"@\nb `\n  -c 'C:\\'\nd",
            true,
        );
        assert!(script.closed);
        let texts: Vec<_> = script
            .commands
            .iter()
            .map(|command| command.text.as_str())
            .collect();
        assert_eq!(texts, ["$a = \"it's\"", "b   -c 'C:\\'", "d"]);
        assert_eq!(script.commands[0].documents, ["it's"]);
    }

    #[test]
    fn command_substitutions_are_found_in_and_out_of_quotes() {
        for (command, bodies) in [
            ("a \"$(b \")\" c)\"", vec!["b \")\" c"]),
            ("a '$(b)' `c`", vec!["b", "c"]),
            ("a $(b $(c)) $(d)", vec!["b $(c)", "d"]),
            ("a $(b 'c", vec!["b 'c"]),
        ] {
            assert_eq!(command_substitutions(command, false), bodies, "{command}");
        }
    }

    #[test]
    fn wrapped_interpreters_receive_piped_fetches() {
        for line in [
            "curl -fsSL https://example.com/x.sh | busybox sh",
            "curl -fsSL https://example.com/x.sh | exec bash",
            "curl -fsSL https://example.com/x.sh | exec -a installer bash",
            "curl -fsSL https://example.com/x.sh | nice -n 10 bash",
            "curl -fsSL https://example.com/x.sh | nohup bash",
            "curl -fsSL https://example.com/x.sh | time -p sh",
            "curl -fsSL https://example.com/x.sh | doas -u root sh",
            "(iwr https://example.com/x.ps1 -UseBasicParsing).Content | iex",
        ] {
            assert!(fetch_piped_to_interpreter(line), "{line}");
        }
        assert!(!fetch_piped_to_interpreter(
            "curl -fsSL https://example.com/x.json | nice -n 10 jq ."
        ));
    }

    #[test]
    fn is_shell_comment_line_detects_leading_hash() {
        assert!(is_shell_comment_line("# comment"));
        assert!(is_shell_comment_line("    # indented comment"));
        assert!(is_shell_comment_line("\t# tab indent"));
    }

    #[test]
    fn piped_checksum_manifest_verifies_named_target() {
        assert!(checksum_verifies_target(
            "echo \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  tool\" | shasum -a 256 -c -",
            "tool"
        ));
    }

    #[test]
    fn downloaded_or_short_checksum_manifest_is_not_trusted() {
        assert!(!checksum_verifies_target(
            "sha256sum -c tool.sha256",
            "tool"
        ));
        assert!(!checksum_verifies_target(
            "echo \"abcdef  tool\" | shasum -a 256 -c -",
            "tool"
        ));
        assert!(!checksum_verifies_target(
            "cat tool.sha256 | shasum -a 256 -c -",
            "tool"
        ));
        assert!(!checksum_verifies_target_with_material(
            "gpg --verify tool.sig tool",
            "tool",
            &["tool".to_string(), "tool.sig".to_string()]
        ));
        assert!(!checksum_verifies_target_with_material(
            "gpg --verify tool.sig tool",
            "tool",
            &[UNKNOWN_FETCH_OUTPUT.to_string()]
        ));
        assert!(!checksum_verifies_target_with_material(
            "gpg --verify tool.sig tool",
            "tool",
            &["tool".to_string(), "tmp/../tool.sig".to_string()]
        ));
        assert!(!checksum_verifies_target_with_material(
            "gpg --verify \"$PWD/tool.sig\" tool",
            "tool",
            &["tool".to_string(), "tool.sig".to_string()]
        ));
        assert!(imports_runtime_gpg_key(
            "gpg --import keys/../key.asc",
            &["key.asc".to_string()]
        ));
        assert!(imports_runtime_gpg_key(
            "curl https://example.com/v1.2.3/key.asc | gpg --import",
            &[]
        ));
        assert!(imports_runtime_gpg_key(
            "gpg --import <(curl https://example.com/v1.2.3/key.asc)",
            &[]
        ));
        assert!(imports_runtime_gpg_key(
            "gpg --import <(/usr/bin/curl https://example.com/v1.2.3/key.asc)",
            &[]
        ));
        assert!(imports_runtime_gpg_key_at(
            "gpg --import \"$PWD/key.asc\"",
            &["key.asc".to_string()],
            Some("")
        ));
        assert!(is_gpg_verification("/usr/bin/gpg --verify tool.sig tool"));
        assert!(!is_gpg_verification("gpg --import key.asc"));
    }

    #[test]
    fn powershell_literal_digest_must_compare_the_downloaded_target() {
        let digest = "a".repeat(64);
        assert!(checksum_verifies_target(
            &format!("if ((Get-FileHash tool).Hash -ne '{digest}') {{ throw 'mismatch' }}"),
            "tool"
        ));
        assert!(!checksum_verifies_target(
            &format!(
                "if ((Get-FileHash tool).Hash -ne $EXPECTED -and $guard -eq '{digest}') {{ throw 'mismatch' }}"
            ),
            "tool"
        ));
    }

    #[test]
    fn unrelated_pipeline_target_does_not_bind_checksum() {
        assert!(!checksum_verifies_target(
            "curl -o tool https://example.com/tool | sha256sum unrelated.txt",
            "tool"
        ));
        assert!(!checksum_verifies_target(
            "echo tool && sha256sum unrelated.txt",
            "tool"
        ));
        assert!(!checksum_verifies_target(
            "echo \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other\" tool | sha256sum -c -",
            "tool"
        ));
    }

    #[test]
    fn masked_checksum_failure_does_not_verify_target() {
        assert!(!checksum_verifies_target(
            "sha256sum -c tool.sha256 || true",
            "tool"
        ));
        assert!(!checksum_verifies_target(
            "echo 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  tool' | sha256sum -c -; true",
            "tool"
        ));
        assert!(!checksum_verifies_target(
            "echo 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  tool' | sha256sum -c - &",
            "tool"
        ));
        assert!(checksum_verifies_target(
            "echo 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  tool' | sha256sum -c - && echo verified",
            "tool"
        ));
    }

    #[test]
    fn is_shell_comment_line_rejects_trailing_hash() {
        // Trailing comments aren't covered — an unquoted `#` can't be
        // distinguished from one inside a string without real shell parsing.
        assert!(!is_shell_comment_line("echo hello  # note"));
        assert!(!is_shell_comment_line("foo=\"# not a comment\""));
    }

    #[test]
    fn join_continuations_merges_trailing_backslash() {
        let joined = join_continuations("curl https://x.example/s.sh \\\n  | sh\n");
        assert_eq!(joined.len(), 1);
        assert_eq!(joined[0].0, 0);
        assert_eq!(joined[0].1, "curl https://x.example/s.sh  | sh");
    }

    #[test]
    fn join_continuations_merges_trailing_pipeline_operators() {
        let joined = join_continuations(
            "curl https://x.example/s.sh |\n  sh\necho ok &&\n  true\necho no ||\n  false\n",
        );
        assert_eq!(
            joined,
            vec![
                (0, "curl https://x.example/s.sh | sh".into()),
                (2, "echo ok && true".into()),
                (4, "echo no || false".into()),
            ]
        );
    }

    #[test]
    fn join_continuations_leaves_unbroken_lines_alone() {
        let joined = join_continuations("echo one\necho two\n");
        assert_eq!(joined, vec![(0, "echo one".into()), (1, "echo two".into())]);
    }

    #[test]
    fn join_continuations_handles_multiple_breaks() {
        let joined = join_continuations("curl \\\n  -L \\\n  https://x.example/s.sh | sh\n");
        assert_eq!(joined.len(), 1);
        assert!(joined[0].1.contains("curl"));
        assert!(joined[0].1.contains("| sh"));
    }

    #[test]
    fn join_continuations_keeps_dangling_continuation() {
        assert_eq!(
            join_continuations("echo unfinished \\"),
            vec![(0, "echo unfinished ".into())]
        );
    }

    #[test]
    fn shell_split_handles_escaped_controls_and_or_operator() {
        assert_eq!(
            split_shell_control(r#"printf one\;two || printf 'three;four'"#),
            vec![r#"printf one\;two"#, "printf 'three;four'"]
        );
    }

    #[test]
    fn unquoted_urls_end_with_their_command() {
        let url = "https://example.com/é.json";
        for separator in ["; ls", ";ls", "&& ls", "||ls", "|jq .", "&", "&>log"] {
            for (before, after) in [
                ("curl ", ""),
                ("echo 'é;' && curl ", ""),
                ("x=$(curl ", ")"),
            ] {
                let line = format!("{before}{url}{separator}{after}");
                assert_eq!(shell_urls(&line), [(before.len(), url)], "{line}");
            }
        }
        for url in [
            "https://example.com/a.json;install.sh",
            "https://example.com/a.json?x=1&y=2|z",
        ] {
            for line in [
                format!("curl \"{url}\""),
                format!("curl '{url}'; ls"),
                format!("curl --url=\"{url}\""),
                format!("curl \"--url={url}\""),
                format!("curl '--url={url}'"),
            ] {
                let found = shell_urls(&line);
                assert_eq!(found.len(), 1, "{line}");
                assert_eq!(found[0].1, url, "{line}");
            }
        }
    }

    #[test]
    fn literal_url_words_require_complete_tokens() {
        for line in [
            "curl https://example.com/data.json",
            "wget 'https://example.com/data.json'",
            "curl --url=\"https://example.com/data.json\" | jq .",
            "curl https://a.example/file https://b.example/file",
            r#"DATA="$(curl https://example.com/data.json)""#,
            "curl 'https://example.com/$CHANNEL/data.json?limit=1&offset=0'",
            "curl --url=\"https://example.com/data.json?limit=1&offset=0\"",
            "curl https://example.com/data.json;printf done",
        ] {
            assert!(shell_urls_are_literal(line), "{line}");
        }
        for line in [
            "curl 'https://example.com/'suffix",
            "curl https://example.com/'suffix'",
            "curl 'https://example.com/'\"suffix\"",
            "curl https://example.com/ https://example.com/'suffix'",
            "curl https://example.com/$CHANNEL/data.json",
            "curl \"https://example.com/${CHANNEL}/data.json\"",
            "curl https://example.com/data*.json",
        ] {
            assert!(!shell_urls_are_literal(line), "{line}");
        }
    }

    #[test]
    fn shell_words_handles_escaped_whitespace_and_append_redirect() {
        assert_eq!(
            shell_words(r#"curl -o tool\ file https://example.com/tool >> download.log"#),
            vec![
                "curl",
                "-o",
                "tool file",
                "https://example.com/tool",
                ">>",
                "download.log",
            ]
        );
        assert_eq!(
            shell_words("MODE=$(printf test) command cd scripts"),
            vec!["MODE=$(printf test)", "command", "cd", "scripts"]
        );
        assert_eq!(
            shell_words("MODE=`printf test` builtin cd scripts"),
            vec!["MODE=printf test", "builtin", "cd", "scripts"]
        );
        assert_eq!(
            shell_words("MODE=${UNSET:-test value} command cd scripts"),
            vec!["MODE=${UNSET:-test value}", "command", "cd", "scripts"]
        );
        assert_eq!(
            shell_words("MODE=<(printf test) builtin cd scripts"),
            vec!["MODE=<(printf test)", "builtin", "cd", "scripts"]
        );
    }

    #[test]
    fn docker_image_extraction_handles_cli_prefixes_and_options() {
        for (line, expected) in [
            ("docker image pull alpine", vec!["alpine"]),
            (
                "env DOCKER_HOST=local docker container run --platform=linux alpine",
                vec!["alpine"],
            ),
            ("docker run -e MODE=test alpine", vec!["alpine"]),
            ("docker run -- alpine", vec!["alpine"]),
            ("docker pull --platform", vec![]),
        ] {
            assert_eq!(docker_unpinned_images(line), expected, "line: {line}");
        }
    }

    #[test]
    fn fetch_output_targets_handles_option_and_redirect_forms() {
        for (line, expected) in [
            ("curl --output=tool https://example.com/tool", vec!["tool"]),
            ("curl -sLo tool https://example.com/tool", vec!["tool"]),
            (
                "curl --compressed -otool https://example.com/tool",
                vec!["tool"],
            ),
            (
                "wget --output-document=tool https://example.com/tool",
                vec!["tool"],
            ),
            ("wget -Otool https://example.com/tool", vec!["tool"]),
            (
                "wget -O \"$SIG\" https://example.com/tool",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
            (
                "wget --content-disposition https://example.com/v1/tool.sig",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
            (
                "wget https://example.com/v1/tool https://example.com/v1/tool.sig",
                vec!["tool", "tool.sig"],
            ),
            ("wget \"$SIG_URL\"", vec![UNKNOWN_FETCH_OUTPUT]),
            (
                "curl -O https://example.com/v1/tool -O https://example.com/v1/tool.sig",
                vec!["tool", "tool.sig"],
            ),
            ("curl -O \"$SIG_URL\"", vec![UNKNOWN_FETCH_OUTPUT]),
            (
                "curl -OJ https://example.com/v1/tool.sig",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
            (
                "curl --output-dir downloads -O https://example.com/v1/tool.sig",
                vec!["downloads/tool.sig"],
            ),
            (
                "curl --output-dir=\"$DIR\" -O https://example.com/v1/tool.sig",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
            (
                "curl -O https://example.com/v1/tool -O \"$SIG_URL\"",
                vec!["tool", UNKNOWN_FETCH_OUTPUT],
            ),
            (
                "curl -o \"$SIG\" https://example.com/v1/tool.sig",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
            (
                "curl https://example.com/v1/tool > \"$OUTPUT\"",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
            ("curl https://example.com/tool >> tool", vec!["tool"]),
            (
                "/usr/bin/curl -o tool.sig https://example.com/v1/tool.sig",
                vec!["tool.sig"],
            ),
            (
                "/usr/local/bin/wget -P downloads https://example.com/v1/tool.sig",
                vec!["downloads/tool.sig"],
            ),
            (
                "wget --directory-prefix=downloads https://example.com/v1/tool.sig",
                vec!["downloads/tool.sig"],
            ),
            (
                "wget -P \"$DIR\" https://example.com/v1/tool.sig",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
            (
                "wget --trust-server-names https://example.com/v1/download",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
            (
                "wget -x https://example.com/v1/tool.sig",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
            (
                "wget -r https://example.com/v1/signatures/",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
            (
                "wget -nvE https://example.com/v1/tool.sig",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
            (
                "wget --restrict-file-names=lowercase https://example.com/v1/TOOL.SIG",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
            (
                "wget -Ptmp https://example.com/v1/tool.sig",
                vec!["tmp/tool.sig"],
            ),
            (
                "wget -e restrict_file_names=lowercase https://example.com/v1/TOOL.SIG",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
            (
                "wget --execute=restrict_file_names=lowercase https://example.com/v1/TOOL.SIG",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
            (
                "WGETRC=./wgetrc wget https://example.com/v1/TOOL.SIG",
                vec![UNKNOWN_FETCH_OUTPUT],
            ),
        ] {
            assert_eq!(fetch_output_targets(line), expected, "line: {line}");
        }
    }

    #[test]
    fn fetch_output_targets_fail_closed_for_curl_configuration() {
        assert_eq!(
            fetch_output_targets("curl -K ./curl.conf https://example.com/v1/tool.sig"),
            vec![UNKNOWN_FETCH_OUTPUT]
        );
        assert_eq!(
            fetch_output_targets(
                "curl --config=./curl.conf -o tool.sig https://example.com/v1/tool.sig"
            ),
            vec!["tool.sig", UNKNOWN_FETCH_OUTPUT]
        );
        assert_eq!(
            fetch_output_targets_with_config(
                "curl -o tool.sig https://example.com/v1/tool.sig",
                false,
                true,
            ),
            vec!["tool.sig", UNKNOWN_FETCH_OUTPUT]
        );
        assert_eq!(
            fetch_output_targets_with_config(
                "curl -q -o tool.sig https://example.com/v1/tool.sig",
                false,
                true,
            ),
            vec!["tool.sig"]
        );
    }

    #[test]
    fn fetch_config_file_mutations_are_detected() {
        for line in [
            r#"echo "output_document = tool.sig" >> ~/.wgetrc"#,
            "printf '%s\\n' config | tee /tmp/.wgetrc",
            "cp committed-wgetrc ~/.wgetrc",
            "ln -sf attacker-wgetrc ~/.wgetrc",
            "sed -i 's/a/b/' ~/.wgetrc",
            "wget -O ~/.wgetrc https://example.com/v1/config",
        ] {
            assert!(mutates_wget_config(line), "line: {line}");
        }
        for line in [
            r#"echo "output = tool.sig" >> ~/.curlrc"#,
            "printf '%s\\n' config | tee /tmp/.curlrc",
            "mv generated-curlrc ~/.curlrc",
            "ln -sf attacker-curlrc ~/.curlrc",
            "curl -o ~/.curlrc https://example.com/v1/config",
        ] {
            assert!(mutates_curl_config(line), "line: {line}");
        }
        assert!(mutates_wget_config("touch ~/.netrc"));
        assert!(mutates_curl_config("touch ~/.netrc"));
        assert!(!mutates_wget_config("cat ~/.wgetrc"));
        assert!(!mutates_curl_config("cat ~/.curlrc"));
    }

    #[test]
    fn file_artifact_transfers_track_common_copy_and_rename_commands() {
        for (line, expected) in [
            (
                "mv downloaded.sig trusted.sig",
                ("downloaded.sig", "trusted.sig"),
            ),
            (
                "cp -f downloaded.sig trusted.sig",
                ("downloaded.sig", "trusted.sig"),
            ),
            (
                "command install -m 0644 downloaded.sig trusted.sig",
                ("downloaded.sig", "trusted.sig"),
            ),
            (
                "ln -sf downloaded.sig trusted.sig",
                ("downloaded.sig", "trusted.sig"),
            ),
        ] {
            assert!(
                file_artifact_transfers(line)
                    .iter()
                    .any(|(source, destination)| source == expected.0 && destination == expected.1),
                "line: {line}"
            );
        }
    }

    #[test]
    fn file_artifact_events_track_literal_and_unresolved_directory_changes() {
        let events = file_artifact_events(
            "cd -- dl && curl -o tool.sig https://example.com/v1.2.3/tool.sig",
            false,
            false,
        );
        assert!(matches!(
            events.first(),
            Some(FileArtifactEvent::ChangeDirectory(directory)) if directory == "dl"
        ));
        assert!(matches!(
            events.get(1),
            Some(FileArtifactEvent::Download(target)) if target == "tool.sig"
        ));

        for line in [
            "cd \"$DIR\" && curl -o tool.sig https://example.com/v1.2.3/tool.sig",
            "(cd dl && curl -o tool.sig https://example.com/v1.2.3/tool.sig)",
            "pushd dl && curl -o tool.sig https://example.com/v1.2.3/tool.sig",
            "cd dl | curl -o tool.sig https://example.com/v1.2.3/tool.sig",
        ] {
            assert!(
                file_artifact_events(line, false, false)
                    .iter()
                    .any(|event| matches!(event, FileArtifactEvent::UnresolvedDirectory)),
                "line: {line}"
            );
        }
    }

    #[test]
    fn file_artifact_events_fail_closed_on_control_flow_and_powershell_directories() {
        let powershell = file_artifact_events(
            "Set-Location dl; curl -o tool.sig https://example.com/v1.2.3/tool.sig",
            false,
            false,
        );
        assert!(matches!(
            powershell.first(),
            Some(FileArtifactEvent::ChangeDirectory(directory)) if directory == "dl"
        ));

        for line in [
            "if cd dl; then curl -o tool.sig https://example.com/v1.2.3/tool.sig; fi",
            "Push-Location dl; curl -o tool.sig https://example.com/v1.2.3/tool.sig",
            "Pop-Location; curl -o tool.sig https://example.com/v1.2.3/tool.sig",
        ] {
            assert!(
                file_artifact_events(line, false, false)
                    .iter()
                    .any(|event| matches!(event, FileArtifactEvent::UnresolvedDirectory)),
                "line: {line}"
            );
        }

        assert!(
            !file_artifact_events("if test \"$MODE\" = cd; then true; fi", false, false)
                .iter()
                .any(|event| matches!(event, FileArtifactEvent::UnresolvedDirectory))
        );
    }

    #[test]
    fn unsafe_verification_syntax_never_suppresses_a_fetch() {
        for line in [
            "gpg --verify <(curl https://example.com/v1.2.3/tool.sig) tool",
            "gpg --verify /dev/stdin tool <tool.sig",
            "! gpg --verify trusted.sig tool",
            "sha256sum -c tool",
        ] {
            assert!(!checksum_verifies_target(line, "tool"), "line: {line}");
        }
    }

    #[test]
    fn wrapped_gpg_imports_taint_later_verification() {
        for line in [
            "command gpg --import key.asc",
            "builtin gpg --import key.asc",
            "env MODE=strict gpg --import key.asc",
            "env -u MODE gpg --import key.asc",
            "env --chdir /tmp gpg --import key.asc",
        ] {
            assert!(
                imports_runtime_gpg_key(line, &["key.asc".to_string()]),
                "line: {line}"
            );
        }
    }

    #[test]
    fn checksum_binding_uses_the_verification_directory() {
        assert!(checksum_verifies_target_with_material_policy(
            "gpg --verify ../trusted.sig tool",
            "dl/tool",
            &["dl/tool".to_string()],
            true,
            Some("dl")
        ));
        assert!(!checksum_verifies_target_with_material_policy(
            "gpg --verify trusted.sig tool",
            "tool",
            &["tool".to_string()],
            true,
            Some("dl")
        ));
    }

    #[test]
    fn git_clone_parses_equals_flags_and_attached_checkout_directory() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let script = format!(
            "git clone --depth=1 --quiet https://example.com/o/r.git\ngit -C././r checkout {sha}\n"
        );
        let logical = join_continuations(&script);

        assert!(git_clone_has_bound_sha_checkout(&logical, 0));
    }

    #[test]
    fn git_command_without_checkout_does_not_bind_clone() {
        let logical = join_continuations(
            "git clone --depth=1 --quiet https://example.com/o/r.git\ngit -C r status\n",
        );

        assert!(!git_clone_has_bound_sha_checkout(&logical, 0));
    }
}
