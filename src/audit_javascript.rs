//! Scope-aware analysis of JavaScript and TypeScript sources that execute a
//! file through their own or the action's location.
//!
//! Location provenance follows resolved symbols, so an unrelated value that
//! shares a name with a located one does not inherit its provenance. A field
//! belongs to the object that holds it: a class, an object literal, or a
//! variable. A field of an object the analysis cannot identify matches every
//! field of that name.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};

use oxc_allocator::Allocator;
use oxc_ast::AstKind;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, AssignmentExpression, AssignmentOperator, AssignmentTarget,
    BinaryOperator, BindingPattern, CallExpression, Class, ClassElement, Declaration,
    ExportDefaultDeclarationKind, Expression, ForStatementInit, ForStatementLeft, FormalParameters,
    Function, FunctionBody, IdentifierReference, ImportDeclarationSpecifier, ImportExpression,
    LogicalOperator, MethodDefinitionKind, ModuleExportName, NumericLiteral, ObjectExpression,
    ObjectMethodKind, ObjectPropertyKind, PropertyKey, SimpleAssignmentTarget, Statement,
    UnaryOperator, VariableDeclaration, VariableDeclarationKind,
};
use oxc_parser::Parser;
use oxc_semantic::{AstNodes, NodeId, Scoping, SemanticBuilder, SymbolFlags, SymbolId};
use oxc_span::{GetSpan, SourceType, Span};
use sha2::{Digest, Sha256};

use crate::audit_fetches::Reading;
use crate::audit_shell::shell_words;
use crate::audit_source::{
    ACTION_LOCATION, DYNAMIC_VALUE, JavaScriptLocations, LocatedDirectory, LocatedExecution,
    MAX_LOCATION_DEPTH, MAX_LOCATION_VALUE_BYTES, MAX_LOCATION_WORDS, ModuleArgument, ModuleCall,
    ModuleEntry, ModuleExport, SELF_FILE, SELF_LOCATION, ShellLocationState, ShellScan,
    SourceContext, SourceFileKind, UNRESOLVED_LOCATION, command_located_executions,
    dirname_location, executable_source_kind, is_copied_data_path, is_location_derived,
    join_location, merge_location_values, shell_script_executions,
};

pub(crate) const EXECUTION_CALLS: &[&str] = &[
    "execSync",
    "execFileSync",
    "execFile",
    "exec",
    "spawnSync",
    "spawn",
    "fork",
    "getExecOutput",
    "execa",
    "execaSync",
    "execaCommand",
    "execaCommandSync",
    "execaNode",
];

const COPY_CALLS: &[&str] = &[
    "cp",
    "cpSync",
    "io_cp",
    "copyFile",
    "copyFileSync",
    "copySync",
    "rename",
    "renameSync",
    "move",
    "mv",
    "link",
    "linkSync",
    "symlink",
    "symlinkSync",
];

const MODULE_COPY_CALLS: &[&str] = &["copy", "moveSync"];

/// Methods that store their arguments in the receiver.
const MUTATING_METHODS: &[&str] = &[
    "push", "unshift", "splice", "fill", "set", "add", "append", "prepend",
];

/// Execution options that cannot choose what runs, unlike `shell`,
/// `execPath`, `execArgv`, `env` or `input`; `cwd` is resolved separately.
const INERT_OPTIONS: &[&str] = &[
    "cwd",
    "encoding",
    "stdio",
    "timeout",
    "maxBuffer",
    "killSignal",
    "signal",
    "windowsHide",
    "windowsVerbatimArguments",
    "detached",
    "uid",
    "gid",
    "argv0",
    "silent",
    "failOnStdErr",
    "ignoreReturnCode",
    "delay",
    "listeners",
    "outStream",
    "errStream",
];

/// Names for the global object.
const GLOBAL_OBJECTS: &[&str] = &["globalThis", "global", "window", "self"];

/// Methods the language calls without naming them, so a location they
/// return reaches whatever uses the instance.
const IMPLICIT_METHODS: &[&str] = &["toString", "toJSON", "valueOf", "toLocaleString", "then"];

/// Functions that store their later arguments in their first.
const STORING_FUNCTIONS: &[&str] = &["assign", "defineProperty", "defineProperties"];

/// Names whose mention anywhere a value can come from draws on a location.
const LOCATION_NAMES: [&str; 3] = ["__dirname", "__filename", "GITHUB_ACTION_PATH"];

/// A regular expression's own properties and methods, which read it and
/// hand out nothing that reaches its prototype.
const REGEX_PROPERTIES: &[&str] = &[
    "exec",
    "test",
    "lastIndex",
    "source",
    "flags",
    "global",
    "ignoreCase",
    "multiline",
    "sticky",
    "unicode",
    "unicodeSets",
    "dotAll",
    "hasIndices",
    "toString",
];

/// Methods that read a regular expression they are given without being able
/// to replace its `exec`.
const REGEX_CONSUMERS: &[&str] = &[
    "replace",
    "replaceAll",
    "match",
    "matchAll",
    "split",
    "search",
];

/// Node's built-in modules, which a loader resolves ahead of any file,
/// except those that can replace or reach around the loader itself.
const NODE_BUILTINS: &[&str] = &[
    "assert",
    "assert/strict",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "diagnostics_channel",
    "dns",
    "dns/promises",
    "domain",
    "events",
    "fs",
    "fs/promises",
    "http",
    "http2",
    "https",
    "net",
    "os",
    "path",
    "path/posix",
    "path/win32",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "readline/promises",
    "stream",
    "stream/consumers",
    "stream/promises",
    "stream/web",
    "string_decoder",
    "sys",
    "timers",
    "timers/promises",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "util/types",
    "v8",
    "wasi",
    "worker_threads",
    "zlib",
];

/// Built-in modules that can replace Node's module loader or run code
/// outside this analysis.
const LOADER_MODULES: &[&str] = &["module", "vm", "inspector", "repl"];

/// The `BuiltinUse::patched` entry for a file that may replace
/// `process.platform`: see `LoaderGuard::replaces_platform`.
pub(crate) const PLATFORM_PATCH: &str = "process:platform";

/// Code that bundlers pass to `eval` and `Function` to reach the loader or
/// the global object, which loads nothing itself.
const INERT_CODE: &[&str] = &["require", "this", "return this", "return this;"];

/// Runs the analysis in place of the command line: see `in_worker`.
pub(crate) const WORKER_ARGUMENT: &str = "--javascript-location-worker";

/// Parsing recurses once per level of nesting, at up to 2 KiB of stack each.
const WORKER_STACK_BYTES: usize = 256 << 20;

/// Analysis takes about a second for the largest bundles; a worker still
/// running long after that is treated as failed.
const WORKER_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(serde::Serialize, serde::Deserialize)]
enum WorkerTask {
    Executions,
    BuiltinUse,
    Fetches,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct WorkerRequest {
    task: WorkerTask,
    path: String,
    code: String,
    context: SourceContext,
}

/// What a file visibly does to Node's module loader and built-in modules,
/// which the heuristic model of their normal behavior depends on.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct BuiltinUse {
    /// Whether it replaces or reaches around the loader: see
    /// `LoaderGuard::replaces`.
    pub(crate) replaces_loader: bool,
    pub(crate) other_loader_replacement: bool,
    pub(crate) dynamic_evaluations: Vec<u32>,
    /// Members it may replace on built-in modules, as `module:member` with
    /// the root of the module's name; `module:*` is any member.
    pub(crate) patched: Vec<String>,
    pub(crate) loads: ModuleLoads,
}

/// The files a source loads beside itself. The default, for a source that
/// cannot be read, is incomplete.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct ModuleLoads {
    /// Relative specifiers, as written.
    pub(crate) specifiers: Vec<String>,
    /// Specifiers a package manifest or `node_modules` resolves.
    pub(crate) packages: Vec<String>,
    pub(crate) chunks: Vec<ChunkFiles>,
    /// Literal code it evaluates, which may load more.
    pub(crate) evaluated: Vec<String>,
    /// Whether every load names a package, one of `specifiers` or one of
    /// `chunks`.
    pub(crate) complete: bool,
}

/// The files a bundler's runtime loads by chunk ID: `prefix`, the ID, then
/// `suffix`. `ids` are the ones the source asks for by name.
#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ChunkFiles {
    pub(crate) prefix: String,
    pub(crate) suffix: String,
    pub(crate) ids: Vec<String>,
}

/// Whether a specifier names a file relative to the one that loads it.
pub(crate) fn is_relative_specifier(specifier: &str) -> bool {
    matches!(specifier, "." | "..") || specifier.starts_with("./") || specifier.starts_with("../")
}

/// See `BuiltinUse`. Code that cannot be read replaces the loader.
pub(crate) fn builtin_use(path: &str, code: &str) -> BuiltinUse {
    let request = WorkerRequest {
        task: WorkerTask::BuiltinUse,
        path: path.to_string(),
        code: code.to_string(),
        context: SourceContext::default(),
    };
    if cfg!(test) {
        return parsed_builtin_use(&request.path, &request.code);
    }
    in_worker(&request).unwrap_or(BuiltinUse {
        replaces_loader: true,
        other_loader_replacement: true,
        ..BuiltinUse::default()
    })
}

/// The calls in `code` that fetch at runtime.
pub(crate) fn fetches(path: &str, code: &str) -> Reading {
    if cfg!(test) {
        return crate::audit_javascript_fetches::parsed_fetches(path, code);
    }
    in_worker(&WorkerRequest {
        task: WorkerTask::Fetches,
        path: path.to_string(),
        code: code.to_string(),
        context: SourceContext::default(),
    })
    .unwrap_or(Reading::Failed)
}

fn parsed_builtin_use(path: &str, code: &str) -> BuiltinUse {
    let source_type = SourceType::from_path(path).unwrap_or_else(|_| SourceType::unambiguous());
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, code, source_type).parse();
    if parsed.fatal_error || !parsed.diagnostics.is_empty() {
        return BuiltinUse {
            replaces_loader: true,
            other_loader_replacement: true,
            ..BuiltinUse::default()
        };
    }
    let semantic = SemanticBuilder::new()
        .with_build_nodes(true)
        .build(&parsed.program)
        .semantic;
    let guard = LoaderGuard::new(semantic.nodes(), semantic.scoping());
    let unknown_strings = has_lone_surrogates(semantic.nodes());
    let mut builtin_use = BuiltinUse {
        replaces_loader: unknown_strings,
        other_loader_replacement: unknown_strings,
        ..BuiltinUse::default()
    };
    for node in semantic.nodes().iter() {
        let replaces = guard.replaces(node.id());
        builtin_use.replaces_loader |= replaces;
        let evaluates = match node.kind() {
            AstKind::CallExpression(call) => matches!(inner(&call.callee),
                Expression::Identifier(callee) if matches!(callee.name.as_str(), "eval" | "Function")),
            AstKind::NewExpression(call) => matches!(inner(&call.callee),
                Expression::Identifier(callee) if callee.name.as_str() == "Function"),
            _ => false,
        };
        if replaces && evaluates {
            builtin_use
                .dynamic_evaluations
                .push(node.kind().span().start);
        }
        builtin_use.other_loader_replacement |= replaces && !evaluates;
        if let Some((modules, member)) = guard.patches(node.id()) {
            for module in modules {
                let patch = format!("{module}:{}", member.unwrap_or("*"));
                if !builtin_use.patched.contains(&patch) {
                    builtin_use.patched.push(patch);
                }
            }
        }
    }
    if guard.replaces_platform()
        && !builtin_use
            .patched
            .iter()
            .any(|patch| patch == PLATFORM_PATCH)
    {
        builtin_use.patched.push(PLATFORM_PATCH.to_string());
    }
    if guard.replaces_assert() && !builtin_use.patched.iter().any(|patch| patch == "assert:*") {
        builtin_use.patched.push("assert:*".to_string());
    }
    builtin_use.patched.sort_unstable();
    builtin_use.loads = guard.module_loads();
    builtin_use
}

#[cfg(test)]
thread_local! {
    pub(crate) static TRUSTED_LOCATION_ANALYSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Executions `code` performs through a location, and the located values it
/// passes into the action's other files. `path` selects the dialect; code
/// without one parses as a script or module by its content.
pub(crate) fn located_executions(
    path: &str,
    code: &str,
    context: &SourceContext,
) -> JavaScriptLocations {
    // Escapes can spell a name the raw text does not contain.
    let mentions_location = is_location_derived(code)
        || code.contains("import.meta")
        || code.contains("\\u")
        || code.contains("\\x")
        || code.contains("&#")
        || LOCATION_NAMES
            .iter()
            .copied()
            .chain(context.environment.iter().map(|(name, _)| name.as_str()))
            .any(|token| code.contains(token));
    if context.directory == LocatedDirectory::Caller
        && !mentions_location
        && !code.contains("require")
        && !code.contains("import")
        && context.calls.is_empty()
    {
        return JavaScriptLocations::default();
    }
    #[cfg(test)]
    if context.native_modules {
        TRUSTED_LOCATION_ANALYSES.with(|count| count.set(count.get() + 1));
    }
    if cfg!(test) {
        return analyze(path, code, context);
    }
    in_worker(&WorkerRequest {
        task: WorkerTask::Executions,
        path: path.to_string(),
        code: code.to_string(),
        context: SourceContext {
            directory: context.directory.clone(),
            environment: context.environment.clone(),
            native_modules: context.native_modules,
            patched_builtins: context.patched_builtins.clone(),
            calls: context.calls.clone(),
            packages: context.packages.clone(),
        },
    })
    .unwrap_or_else(|| JavaScriptLocations {
        executions: vec![LocatedExecution::unresolved(SourceFileKind::JavaScript)],
        entries: Vec::new(),
    })
}

/// Parses and analyzes in a child process. No stack bounds nesting as deep
/// as a source file can hold, and an overflow aborts the process, so a child
/// that fails or outlives `WORKER_DEADLINE` gives no answer instead of
/// ending the scan. Following dependencies asks again about every file each
/// time it finds another, so answers are kept by request.
fn in_worker<T: serde::de::DeserializeOwned>(request: &WorkerRequest) -> Option<T> {
    type Answers = HashMap<[u8; 32], Option<Arc<[u8]>>>;
    static ANSWERS: LazyLock<Mutex<Answers>> = LazyLock::new(Mutex::default);
    const MAX_ANSWERS: usize = 4096;

    let request = serde_json::to_vec(request).ok()?;
    let key: [u8; 32] = Sha256::digest(&request).into();
    let known = ANSWERS
        .lock()
        .ok()
        .and_then(|answers| answers.get(&key).cloned());
    let answer = known.unwrap_or_else(|| {
        let answer = worker_answer(request).map(Arc::from);
        if let Ok(mut answers) = ANSWERS.lock() {
            if answers.len() >= MAX_ANSWERS {
                answers.clear();
            }
            answers.insert(key, answer.clone());
        }
        answer
    });
    serde_json::from_slice(&answer?).ok()
}

/// What a worker process writes for a serialized `WorkerRequest`.
fn worker_answer(request: Vec<u8>) -> Option<Vec<u8>> {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let mut child = Command::new(std::env::current_exe().ok()?)
        .arg(WORKER_ARGUMENT)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    // Each pipe has its own thread, so a worker that stops reading or
    // writing cannot hold the deadline off.
    let writer = std::thread::spawn(move || stdin.write_all(&request));
    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        stdout.read_to_end(&mut output).map(|_| output)
    });
    let deadline = Instant::now() + WORKER_DEADLINE;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let written = writer.join();
    let output = reader.join();
    if !status?.success() || !matches!(written, Ok(Ok(()))) {
        return None;
    }
    output.ok()?.ok()
}

/// The worker side of `in_worker`.
pub(crate) fn run_worker() -> std::process::ExitCode {
    use std::io::{Read, Write};
    use std::process::ExitCode;

    let mut input = Vec::new();
    if std::io::stdin().read_to_end(&mut input).is_err() {
        return ExitCode::FAILURE;
    }
    let Ok(request) = serde_json::from_slice::<WorkerRequest>(&input) else {
        return ExitCode::FAILURE;
    };
    let analysis = std::thread::Builder::new()
        .stack_size(WORKER_STACK_BYTES)
        .spawn(move || match request.task {
            WorkerTask::Executions => {
                serde_json::to_value(analyze(&request.path, &request.code, &request.context))
            }
            WorkerTask::BuiltinUse => {
                serde_json::to_value(parsed_builtin_use(&request.path, &request.code))
            }
            WorkerTask::Fetches => serde_json::to_value(
                crate::audit_javascript_fetches::parsed_fetches(&request.path, &request.code),
            ),
        });
    let Ok(Ok(Ok(answer))) = analysis.map(std::thread::JoinHandle::join) else {
        return ExitCode::FAILURE;
    };
    let mut stdout = std::io::stdout().lock();
    match serde_json::to_writer(&mut stdout, &answer).map(|()| stdout.flush()) {
        Ok(Ok(())) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

fn analyze(path: &str, code: &str, context: &SourceContext) -> JavaScriptLocations {
    let source_type = SourceType::from_path(path).unwrap_or_else(|_| SourceType::unambiguous());
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, code, source_type).parse();
    if parsed.fatal_error || !parsed.diagnostics.is_empty() {
        // Source that does not parse cleanly cannot be shown not to run
        // something through its location.
        return JavaScriptLocations {
            executions: vec![LocatedExecution::unresolved(SourceFileKind::JavaScript)],
            entries: Vec::new(),
        };
    }
    let semantic = SemanticBuilder::new()
        .with_build_nodes(true)
        .build(&parsed.program)
        .semantic;
    let analysis = Analysis::new(semantic.nodes(), semantic.scoping(), context);
    let mut executions = analysis.executions();
    if has_lone_surrogates(semantic.nodes()) {
        executions.push(LocatedExecution::unresolved(SourceFileKind::JavaScript));
    }
    JavaScriptLocations {
        executions,
        entries: analysis.module_entries(),
    }
}

/// The location and module models use UTF-8 strings. A lone UTF-16 surrogate
/// cannot become a semantic key or path in those models: diagnostic display
/// would alias it with literal escape text. Keep other evidence, but withdraw
/// completeness and native-module assumptions for a file containing one.
fn has_lone_surrogates(nodes: &AstNodes<'_>) -> bool {
    nodes.iter().any(|node| match node.kind() {
        AstKind::StringLiteral(literal) => literal.value.has_lone_surrogate(),
        AstKind::TemplateElement(quasi) => quasi
            .value
            .cooked
            .is_some_and(|cooked| cooked.has_lone_surrogate()),
        _ => false,
    })
}

fn builtin_module(specifier: &str) -> bool {
    match specifier.strip_prefix("node:") {
        Some(name) => !LOADER_MODULES.contains(&name),
        None => NODE_BUILTINS.contains(&specifier),
    }
}

/// The root of a built-in module's name, which its subpath modules share:
/// `fs` for `node:fs/promises`.
fn builtin_root(specifier: &str) -> &str {
    let name = specifier.strip_prefix("node:").unwrap_or(specifier);
    name.split('/').next().unwrap_or(name)
}

fn loader_module(specifier: &str) -> bool {
    LOADER_MODULES.contains(&specifier.strip_prefix("node:").unwrap_or(specifier))
}

/// A string literal, or a template literal with nothing substituted.
fn literal_text<'a>(expression: &'a Expression<'a>) -> Option<&'a str> {
    match expression.get_inner_expression() {
        Expression::StringLiteral(literal) => literal.value.as_str(),
        Expression::TemplateLiteral(template) if template.expressions.is_empty() => template
            .quasis
            .first()
            .and_then(|quasi| quasi.value.cooked.as_ref())
            .and_then(|cooked| cooked.as_str()),
        _ => None,
    }
}

/// Bindings `process.binding` hands out that hold no loader or compiler.
const INERT_BINDINGS: &[&str] = &["buffer", "constants", "fs", "os", "util", "uv", "tty_wrap"];

/// The built-in modules each expression may hold, by its span.
type Holders<'a> = HashMap<(u32, u32), Vec<&'a str>>;

struct LoaderGuard<'s, 'a> {
    nodes: &'s AstNodes<'a>,
    scoping: &'s Scoping,
    /// Functions `copies_only` has judged.
    copiers: RefCell<HashMap<NodeId, bool>>,
    /// What `holders` found, once computed.
    holders: RefCell<Option<Holders<'a>>>,
    /// Identifiers by position, once `identifiers_within` has indexed them.
    identifiers: RefCell<Option<Vec<(u32, u32, NodeId)>>>,
    /// What `assigned` found for each variable.
    assigned: RefCell<HashMap<SymbolId, Vec<&'a Expression<'a>>>>,
    /// The calls to each function, once `calls_to` has indexed them.
    callers: RefCell<Option<HashMap<NodeId, Vec<NodeId>>>>,
    /// What `module_table` found, once computed.
    bundle: RefCell<Option<Bundle<'a>>>,
    /// What `alias_value` found for each variable.
    aliases: RefCell<HashMap<SymbolId, Option<&'a Expression<'a>>>>,
}

/// A bundler's require function and the built-in modules its table hands
/// back, by their keys, with where each entry loads its own: see
/// `LoaderGuard::module_table`.
type Bundle<'a> = Option<(SymbolId, HashMap<&'a str, (&'a str, u32)>)>;

/// The names webpack and ncc give the function that runs a bundled module.
const BUNDLER_REQUIRES: &[&str] = &["__webpack_require__", "__nccwpck_require__"];

/// What becomes of an object this analysis takes as Node's own: see
/// `LoaderGuard::object_use`.
enum ObjectUse<'a> {
    /// Tested, compared, converted to a string or discarded.
    Read,
    /// The object of this member expression.
    Member(NodeId),
    /// The value a variable is given.
    Bound(SymbolId),
    /// Taken apart by an object pattern.
    Destructured,
    Called,
    /// An argument of a call, by position.
    Argument(&'a CallExpression<'a>, usize),
    /// What this function returns.
    Returned(NodeId),
    /// Stored, spread or passed where this does not follow it.
    Escapes,
}

impl<'s, 'a> LoaderGuard<'s, 'a> {
    fn new(nodes: &'s AstNodes<'a>, scoping: &'s Scoping) -> Self {
        Self {
            nodes,
            scoping,
            copiers: RefCell::default(),
            holders: RefCell::default(),
            identifiers: RefCell::default(),
            assigned: RefCell::default(),
            callers: RefCell::default(),
            bundle: RefCell::default(),
            aliases: RefCell::default(),
        }
    }

    fn symbol(&self, reference: &IdentifierReference) -> Option<SymbolId> {
        reference
            .reference_id
            .get()
            .and_then(|reference| self.scoping.get_reference(reference).symbol_id())
    }

    fn span(&self, node: NodeId) -> Span {
        self.nodes.kind(node).span()
    }

    /// Whether `node` is what a call calls, through `(0, f)` indirection.
    fn called(&self, node: NodeId) -> bool {
        self.nodes
            .ancestor_ids(node)
            .take(3)
            .any(|ancestor| match self.nodes.kind(ancestor) {
                AstKind::CallExpression(call) => inner(&call.callee).span() == self.span(node),
                AstKind::NewExpression(call) => inner(&call.callee).span() == self.span(node),
                _ => false,
            })
    }

    fn compared(&self, node: NodeId) -> bool {
        match self.nodes.parent_kind(node) {
            AstKind::BinaryExpression(binary) => {
                binary.operator.is_equality()
                    || binary.operator == BinaryOperator::Instanceof
                        && binary.right.span() == self.span(node)
            }
            AstKind::UnaryExpression(unary) => unary.operator == UnaryOperator::Typeof,
            _ => false,
        }
    }

    /// The property a member read of `node` names.
    fn read_property(&self, node: NodeId) -> Option<&'a str> {
        match self.nodes.parent_kind(node) {
            AstKind::StaticMemberExpression(member) if member.object.span() == self.span(node) => {
                Some(member.property.name.as_str())
            }
            _ => None,
        }
    }

    /// The one value a variable holds: its initializer, or the only
    /// assignment to one declared without it.
    fn bound_value(&self, symbol: SymbolId) -> Option<&'a Expression<'a>> {
        let AstKind::VariableDeclarator(declarator) =
            self.nodes.kind(self.scoping.symbol_declaration(symbol))
        else {
            return None;
        };
        let mut writes = self
            .scoping
            .get_resolved_references(symbol)
            .filter(|reference| reference.is_write());
        match (&declarator.init, writes.next(), writes.next()) {
            (Some(init), None, _) => Some(init),
            (None, Some(write), None) => match self.nodes.parent_kind(write.node_id()) {
                AstKind::AssignmentExpression(assignment) => Some(&assignment.right),
                _ => None,
            },
            _ => None,
        }
    }

    /// `createRequire` imported from `node:module`, or read from a `module`
    /// object that is used for nothing else.
    fn factory(&self, callee: &'a Expression<'a>, depth: usize) -> bool {
        match inner(callee) {
            Expression::Identifier(identifier) => self.symbol(identifier).is_some_and(|symbol| {
                let declaration = self.scoping.symbol_declaration(symbol);
                matches!(self.nodes.kind(declaration), AstKind::ImportSpecifier(specifier)
                    if specifier.imported.name().as_str() == "createRequire")
                    && matches!(self.nodes.parent_kind(declaration), AstKind::ImportDeclaration(import)
                        if matches!(import.source.value.as_str(), Some("module" | "node:module")))
            }),
            expression => expression_property(expression).is_some_and(|(object, name)| {
                name == "createRequire"
                    && matches!(inner(object), Expression::Identifier(module)
                        if self.symbol(module).is_some_and(|symbol| self.module_object(symbol, depth + 1)))
            }),
        }
    }

    /// A variable holding the `module` built-in a loader returned.
    fn module_object(&self, symbol: SymbolId, depth: usize) -> bool {
        depth <= MAX_LOCATION_DEPTH
            && self.bound_value(symbol).is_some_and(|value| {
                matches!(inner(value), Expression::CallExpression(call)
                    if self.loads(call, depth + 1)
                        && self.specifier(call).is_some_and(|specifier| matches!(specifier, "module" | "node:module"))
                        || self.bundled(call) && self.makes_loaders(symbol))
            })
    }

    /// A call for a bundled module, whose entry may be in another chunk.
    fn bundled(&self, call: &CallExpression) -> bool {
        matches!(call.callee.get_inner_expression(), Expression::Identifier(callee)
            if BUNDLER_REQUIRES.contains(&callee.name.as_str()) && self.symbol(callee).is_some())
    }

    /// Whether a variable's `createRequire` is read, which only the `module`
    /// built-in has.
    fn makes_loaders(&self, symbol: SymbolId) -> bool {
        self.scoping
            .get_resolved_references(symbol)
            .any(|reference| self.read_property(reference.node_id()) == Some("createRequire"))
    }

    /// A variable holding a loader `createRequire` returned.
    fn loader(&self, symbol: SymbolId, depth: usize) -> bool {
        depth <= MAX_LOCATION_DEPTH
            && self.bound_value(symbol).is_some_and(|value| {
                matches!(inner(value), Expression::CallExpression(call)
                    if self.factory(&call.callee, depth + 1))
            })
    }

    /// Whether a call loads a module: through `require`, a loader
    /// `createRequire` returned, or `eval("require")`.
    fn loads(&self, call: &'a CallExpression<'a>, depth: usize) -> bool {
        match inner(&call.callee) {
            Expression::Identifier(identifier) => match self.symbol(identifier) {
                None => identifier.name.as_str() == "require",
                Some(symbol) => self.loader(symbol, depth),
            },
            Expression::CallExpression(factory) => {
                self.factory(&factory.callee, depth)
                    || matches!(inner(&factory.callee), Expression::Identifier(eval)
                        if eval.name.as_str() == "eval" && self.symbol(eval).is_none())
            }
            _ => false,
        }
    }

    /// Every module the source loads: static imports and re-exports,
    /// `import()`, and calls to anything named `require` or that `loads`
    /// accepts. A bundler's own numeric module IDs are not files.
    fn module_loads(&self) -> ModuleLoads {
        let mut loads = ModuleLoads {
            complete: true,
            ..ModuleLoads::default()
        };
        for node in self.nodes.iter() {
            let argument = match node.kind() {
                AstKind::ImportDeclaration(import) if !import.import_kind.is_type() => {
                    loads.add(import.source.value.as_str());
                    continue;
                }
                AstKind::ExportFromDeclaration(export) => {
                    loads.add(export.source.value.as_str());
                    continue;
                }
                AstKind::ExportAllDeclaration(export) => {
                    loads.add(export.source.value.as_str());
                    continue;
                }
                AstKind::TSExternalModuleReference(reference) => {
                    loads.add(reference.expression.value.as_str());
                    continue;
                }
                AstKind::ImportExpression(import) => Some(&import.source),
                AstKind::NewExpression(call) => {
                    loads.evaluate(self.global_name(&call.callee), &call.arguments);
                    continue;
                }
                AstKind::CallExpression(call)
                    if self.loads(call, 0) || named_require(&call.callee) =>
                {
                    match call.arguments.first() {
                        Some(argument) => argument.as_expression(),
                        None => continue,
                    }
                }
                AstKind::CallExpression(call) => {
                    loads.evaluate(self.global_name(&call.callee), &call.arguments);
                    continue;
                }
                _ => continue,
            };
            let argument = argument.map(inner);
            if matches!(argument, Some(Expression::NumericLiteral(_))) {
                continue;
            }
            if let Some(passed) = argument.and_then(|argument| self.passed_literals(argument)) {
                for specifier in passed {
                    loads.add(Some(specifier));
                }
                continue;
            }
            match argument.and_then(|argument| self.chunk_files(argument)) {
                Some(chunks) if !loads.chunks.contains(&chunks) => loads.chunks.push(chunks),
                Some(_) => {}
                None => loads.add(argument.and_then(literal_text)),
            }
        }
        loads
    }

    /// The literal text every call of a declared function passes as the
    /// parameter an expression names, when the function is not exported, is
    /// only ever called by name and never assigns the parameter.
    fn passed_literals(&self, argument: &'a Expression<'a>) -> Option<Vec<&'a str>> {
        let Expression::Identifier(argument) = argument else {
            return None;
        };
        let parameter = self.symbol(argument)?;
        let declaration = self.scoping.symbol_declaration(parameter);
        if !matches!(self.nodes.kind(declaration), AstKind::FormalParameter(_))
            || self
                .scoping
                .get_resolved_references(parameter)
                .any(|reference| reference.is_write())
        {
            return None;
        }
        let enclosing = self.enclosing_function(declaration)?;
        let AstKind::Function(function) = self.nodes.kind(enclosing) else {
            return None;
        };
        if !matches!(
            self.nodes.parent_kind(enclosing),
            AstKind::Program(_) | AstKind::FunctionBody(_) | AstKind::BlockStatement(_)
        ) {
            return None;
        }
        let position = function.params.items.iter().position(|item| {
            matches!(&item.pattern, BindingPattern::BindingIdentifier(binding)
                if binding.symbol_id.get() == Some(parameter) && item.initializer.is_none())
        })?;
        let name = function.id.as_ref()?.symbol_id.get()?;
        if !function.is_declaration() || !self.scoping.symbol_redeclarations(name).is_empty() {
            return None;
        }
        self.scoping
            .get_resolved_references(name)
            .map(
                |reference| match self.nodes.parent_kind(reference.node_id()) {
                    AstKind::CallExpression(call)
                        if call.callee.span() == self.span(reference.node_id())
                            && !call.arguments.iter().any(Argument::is_spread) =>
                    {
                        literal_text(call.arguments.get(position)?.as_expression()?)
                    }
                    _ => None,
                },
            )
            .collect::<Option<Vec<_>>>()
            .filter(|passed| !passed.is_empty())
    }

    /// The name of a global a callee is.
    fn global_name(&self, callee: &'a Expression<'a>) -> Option<&'a str> {
        match inner(callee) {
            Expression::Identifier(identifier) if self.symbol(identifier).is_none() => {
                Some(identifier.name.as_str())
            }
            _ => None,
        }
    }

    /// The files a bundler's chunk loader reads:
    /// `require("./" + runtime.u(id))`, where `runtime.u` is assigned once,
    /// a function that only joins its parameter to literal text.
    fn chunk_files(&self, specifier: &'a Expression<'a>) -> Option<ChunkFiles> {
        let Expression::BinaryExpression(joined) = specifier else {
            return None;
        };
        let directory = literal_text(&joined.left).filter(|text| is_relative_specifier(text))?;
        let Expression::CallExpression(call) = inner(&joined.right) else {
            return None;
        };
        let (runtime, name) = expression_property(inner(&call.callee))?;
        let Expression::Identifier(runtime) = inner(runtime) else {
            return None;
        };
        let runtime = self.symbol(runtime)?;
        if joined.operator != BinaryOperator::Addition || call.arguments.len() != 1 {
            return None;
        }
        let owned = |object: &'a Expression<'a>| {
            matches!(inner(object), Expression::Identifier(object)
                if self.symbol(object) == Some(runtime))
        };
        let mut file_name = None;
        let mut ids = Vec::new();
        for node in self.nodes.iter() {
            match node.kind() {
                AstKind::AssignmentExpression(assignment) => {
                    if let Some((object, property)) = expression_target(&assignment.left)
                        && owned(object)
                        && property.is_none_or(|property| property == name)
                        && file_name
                            .replace(chunk_file_name(&assignment.right)?)
                            .is_some()
                    {
                        return None;
                    }
                }
                // `runtime.e` is the bundlers' name for loading a chunk.
                AstKind::CallExpression(call) => {
                    if let Some((object, "e")) = expression_property(inner(&call.callee))
                        && owned(object)
                        && let Some(id) = call.arguments.first().and_then(Argument::as_expression)
                        && let Some(id) = match inner(id) {
                            Expression::NumericLiteral(id) => numeric_name(id),
                            id => literal_text(id),
                        }
                        && !ids.iter().any(|known| known == id)
                    {
                        ids.push(id.to_string());
                    }
                }
                _ => {}
            }
        }
        let (prefix, suffix) = file_name?;
        Some(ChunkFiles {
            prefix: format!("{directory}{prefix}"),
            suffix,
            ids,
        })
    }

    /// The built-in module a table entry is: a function whose only
    /// statement assigns its module's `exports` one a loader returned by a
    /// literal name, as bundlers define a module they leave external.
    fn external_entry(&self, entry: &'a Expression<'a>) -> Option<(&'a str, u32)> {
        match inner(entry) {
            Expression::ArrowFunctionExpression(arrow) => {
                self.external_module(&arrow.params, arrow.body.as_function_body()?)
            }
            Expression::FunctionExpression(function) => {
                self.external_module(&function.params, function.body.as_ref()?)
            }
            _ => None,
        }
    }

    /// `external_entry` for the parameters and body of a function or method.
    fn external_module(
        &self,
        parameters: &'a FormalParameters<'a>,
        body: &'a FunctionBody<'a>,
    ) -> Option<(&'a str, u32)> {
        let BindingPattern::BindingIdentifier(module) = &parameters.items.first()?.pattern else {
            return None;
        };
        let [Statement::ExpressionStatement(statement)] = body.statements.as_slice() else {
            return None;
        };
        let Expression::AssignmentExpression(assignment) = inner(&statement.expression) else {
            return None;
        };
        let (Expression::Identifier(target), Some("exports")) =
            expression_target(&assignment.left).map(|(object, name)| (inner(object), name))?
        else {
            return None;
        };
        let Expression::CallExpression(load) = inner(&assignment.right) else {
            return None;
        };
        if assignment.operator != AssignmentOperator::Assign
            || self.symbol(target) != module.symbol_id.get()
            || !self.loads(load, 0)
        {
            return None;
        }
        self.specifier(load)
            .filter(|specifier| builtin_module(specifier))
            .map(|specifier| (builtin_root(specifier), load.span.start))
    }

    /// A bundler's require function and the built-in modules its table
    /// hands back: a function declared once under one of `BUNDLER_REQUIRES`
    /// and never reassigned, which returns only a module's `exports` and
    /// calls the entry its one parameter selects from an object literal.
    /// That table, and the cache the function also indexes by its
    /// parameter, which starts empty, are reached nowhere else, so no other
    /// code can change what an entry is.
    /// A function that only resembles a bundler's is a documented limit of
    /// the model.
    fn module_table(&self) -> Bundle<'a> {
        self.nodes.iter().find_map(|node| match node.kind() {
            AstKind::Function(function)
                if function
                    .id
                    .as_ref()
                    .is_some_and(|id| BUNDLER_REQUIRES.contains(&id.name.as_str())) =>
            {
                self.table_of(function)
            }
            _ => None,
        })
    }

    /// `module_table` for one function declared under a bundler's name.
    fn table_of(&self, function: &'a Function<'a>) -> Bundle<'a> {
        let require = function.id.as_ref()?.symbol_id.get()?;
        let [parameter] = function.params.items.as_slice() else {
            return None;
        };
        let BindingPattern::BindingIdentifier(parameter) = &parameter.pattern else {
            return None;
        };
        let parameter = parameter.symbol_id.get()?;
        // The last of several declarations is the one that runs.
        if function.params.rest.is_some()
            || !self.scoping.symbol_redeclarations(require).is_empty()
            || self
                .scoping
                .get_resolved_references(require)
                .any(|reference| reference.is_write())
        {
            return None;
        }
        let indexed = |expression: &'a Expression<'a>| match inner(expression) {
            Expression::ComputedMemberExpression(member) => {
                match (inner(&member.object), inner(&member.expression)) {
                    (Expression::Identifier(object), Expression::Identifier(key))
                        if self.symbol(key) == Some(parameter) =>
                    {
                        self.symbol(object)
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        let mut table = None;
        // Everything the function indexes by its parameter: the table and
        // the module cache.
        let mut indexes = Vec::new();
        for node in self.nodes.iter() {
            if !contains(function.span, node.kind().span()) {
                continue;
            }
            match node.kind() {
                AstKind::ReturnStatement(statement) => {
                    if !statement.argument.as_ref().is_some_and(|value| {
                        matches!(expression_property(inner(value)), Some((_, "exports")))
                    }) {
                        return None;
                    }
                }
                AstKind::CallExpression(call) => {
                    let callee = inner(&call.callee);
                    let entry = match expression_property(callee) {
                        Some((entry, "call")) => entry,
                        _ => callee,
                    };
                    if let Some(symbol) = indexed(entry) {
                        if table.is_some_and(|known| known != symbol) {
                            return None;
                        }
                        table = Some(symbol);
                    }
                }
                AstKind::ComputedMemberExpression(member) => {
                    if let (Expression::Identifier(object), Expression::Identifier(key)) =
                        (inner(&member.object), inner(&member.expression))
                        && self.symbol(key) == Some(parameter)
                    {
                        indexes.push(self.symbol(object)?);
                    }
                }
                _ => {}
            }
        }
        let table = table?;
        // The cache starts empty, or it could hold a module before the
        // function runs the entry for it.
        let confined = |symbol: SymbolId| {
            self.alias_value(symbol).is_some_and(|value| {
                matches!(inner(value), Expression::ObjectExpression(object)
                    if symbol == table || object.properties.is_empty())
            }) && self
                .scoping
                .get_resolved_references(symbol)
                .all(|reference| contains(function.span, self.span(reference.node_id())))
        };
        if !indexes.into_iter().all(confined) {
            return None;
        }
        let Expression::ObjectExpression(modules) = inner(self.alias_value(table)?) else {
            return None;
        };
        let mut externals = HashMap::new();
        let mut keys = HashSet::new();
        for property in &modules.properties {
            let (key, entry) = match property {
                ObjectPropertyKind::ObjectProperty(property) => {
                    (&property.key, self.external_entry(&property.value))
                }
                ObjectPropertyKind::MethodProperty(method)
                    if method.kind == ObjectMethodKind::Method =>
                {
                    let function = &method.value;
                    let entry = function
                        .body
                        .as_ref()
                        .and_then(|body| self.external_module(&function.params, body));
                    (&method.key, entry)
                }
                _ => return None,
            };
            let key = key_name(key)?;
            if !keys.insert(key) {
                return None;
            }
            if let Some(module) = entry {
                externals.insert(key, module);
            }
        }
        Some((require, externals))
    }

    /// The built-in module a call to a bundler's require function hands
    /// back: see `module_table`.
    fn bundled_builtin(&self, call: &'a CallExpression<'a>) -> Option<&'a str> {
        let Expression::Identifier(callee) = inner(&call.callee) else {
            return None;
        };
        if !BUNDLER_REQUIRES.contains(&callee.name.as_str()) {
            return None;
        }
        let key = match call
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .map(inner)?
        {
            Expression::NumericLiteral(number) => numeric_name(number)?,
            Expression::StringLiteral(key) => key.value.as_str()?,
            _ => return None,
        };
        let bundle = self.bundle();
        let (require, externals) = bundle.as_ref()?;
        (self.symbol(callee) == Some(*require))
            .then(|| externals.get(key).map(|(module, _)| *module))
            .flatten()
    }

    fn bundle(&self) -> std::cell::Ref<'_, Bundle<'a>> {
        if self.bundle.borrow().is_none() {
            let bundle = self.module_table();
            *self.bundle.borrow_mut() = Some(bundle);
        }
        std::cell::Ref::map(self.bundle.borrow(), |bundle| {
            bundle.as_ref().expect("computed above")
        })
    }

    /// Whether a call is where a bundler's table entry loads the built-in it
    /// hands back, which `bundled_builtin` follows from the require function.
    fn external_load(&self, call: &'a CallExpression<'a>) -> bool {
        self.bundle().as_ref().is_some_and(|(_, externals)| {
            externals
                .values()
                .any(|(_, start)| *start == call.span.start)
        })
    }

    /// The value a variable declared once, by name, only ever holds. A
    /// second `var` declaration can give it another without writing it.
    fn alias_value(&self, symbol: SymbolId) -> Option<&'a Expression<'a>> {
        if let Some(value) = self.aliases.borrow().get(&symbol) {
            return *value;
        }
        let value = (self.scoping.symbol_redeclarations(symbol).is_empty()
            && matches!(self.nodes.kind(self.scoping.symbol_declaration(symbol)),
                AstKind::VariableDeclarator(declarator)
                    if matches!(declarator.id, BindingPattern::BindingIdentifier(_))))
        .then(|| self.bound_value(symbol))
        .flatten();
        self.aliases.borrow_mut().insert(symbol, value);
        value
    }

    /// Whether an expression is the global object: one of its names, a
    /// property of it under one of them, what `Function("return this")()`
    /// hands back, or a variable only ever holding one of those. With `may`,
    /// whether it may be: also a logical or conditional expression with one
    /// among its results.
    fn global_object(&self, expression: &'a Expression<'a>, may: bool, depth: usize) -> bool {
        if depth > MAX_LOCATION_DEPTH {
            return false;
        }
        match inner(expression) {
            Expression::Identifier(identifier) => match self.symbol(identifier) {
                None => GLOBAL_OBJECTS.contains(&identifier.name.as_str()),
                Some(symbol) => self
                    .alias_value(symbol)
                    .is_some_and(|value| self.global_object(value, may, depth + 1)),
            },
            Expression::LogicalExpression(logical) => {
                may && (logical.operator != LogicalOperator::And
                    && self.global_object(&logical.left, may, depth + 1)
                    || self.global_object(&logical.right, may, depth + 1))
            }
            Expression::ConditionalExpression(conditional) => {
                may && (self.global_object(&conditional.consequent, may, depth + 1)
                    || self.global_object(&conditional.alternate, may, depth + 1))
            }
            Expression::CallExpression(call) => {
                let (callee, arguments) = match inner(&call.callee) {
                    Expression::CallExpression(function) => (&function.callee, &function.arguments),
                    Expression::NewExpression(function) => (&function.callee, &function.arguments),
                    _ => return false,
                };
                call.arguments.is_empty()
                    && matches!(inner(callee), Expression::Identifier(function)
                        if function.name.as_str() == "Function" && self.symbol(function).is_none())
                    && matches!(
                        arguments.as_slice(),
                        [argument] if argument
                            .as_expression()
                            .and_then(literal_text)
                            .is_some_and(|code| code.trim().trim_end_matches(';') == "return this")
                    )
            }
            expression => expression_property(expression).is_some_and(|(object, name)| {
                GLOBAL_OBJECTS.contains(&name) && self.global_object(object, may, depth + 1)
            }),
        }
    }

    fn process_identifier(
        &self,
        identifier: &IdentifierReference<'a>,
        may: bool,
        depth: usize,
    ) -> bool {
        let Some(symbol) = self.symbol(identifier) else {
            return identifier.name.as_str() == "process";
        };
        let declaration = self.scoping.symbol_declaration(symbol);
        match (
            self.nodes.kind(declaration),
            self.nodes.parent_kind(declaration),
        ) {
            (
                AstKind::ImportDefaultSpecifier(_) | AstKind::ImportNamespaceSpecifier(_),
                AstKind::ImportDeclaration(import),
            ) => matches!(
                import.source.value.as_str(),
                Some("process" | "node:process")
            ),
            _ => self
                .alias_value(symbol)
                .is_some_and(|value| self.process_object(value, may, depth + 1)),
        }
    }

    fn process_load(&self, call: &'a CallExpression<'a>) -> bool {
        self.bundled_builtin(call) == Some("process")
            || matches!(self.specifier(call), Some("process" | "node:process"))
                && self.loads(call, 0)
                && !self.external_load(call)
    }

    /// Whether an expression is Node's `process` object: the global, the
    /// global object's `process`, the `process` module a loader returned or
    /// an import of it, or a variable only ever holding one of those. With
    /// `may`, whether it may be: also a logical or conditional expression
    /// with one among its results, and a `process` property of any object
    /// this file did not create, which code can make the global object
    /// without naming it.
    fn process_object(&self, expression: &'a Expression<'a>, may: bool, depth: usize) -> bool {
        if depth > MAX_LOCATION_DEPTH {
            return false;
        }
        match inner(expression) {
            Expression::Identifier(identifier) => self.process_identifier(identifier, may, depth),
            Expression::CallExpression(call) => self.process_load(call),
            Expression::LogicalExpression(logical) => {
                may && (logical.operator != LogicalOperator::And
                    && self.process_object(&logical.left, may, depth + 1)
                    || self.process_object(&logical.right, may, depth + 1))
            }
            Expression::ConditionalExpression(conditional) => {
                may && (self.process_object(&conditional.consequent, may, depth + 1)
                    || self.process_object(&conditional.alternate, may, depth + 1))
            }
            expression => expression_property(expression)
                .is_some_and(|(object, name)| self.process_member(object, name, may, depth)),
        }
    }

    /// Whether a property of an object is, or with `may` may be, Node's
    /// `process`: the `process` of an object that holds it, or the `default`
    /// of the module.
    fn process_member(
        &self,
        object: &'a Expression<'a>,
        name: &str,
        may: bool,
        depth: usize,
    ) -> bool {
        match name {
            "process" if may => !self.local_object(object, 0),
            "process" => self.global_object(object, false, 0),
            "default" => self.process_object(object, may, depth + 1),
            _ => false,
        }
    }

    /// Whether a node names what may be the `process` object.
    fn process_node(&self, node: NodeId) -> bool {
        match self.nodes.kind(node) {
            AstKind::IdentifierReference(identifier) => {
                self.process_identifier(identifier, true, 0)
            }
            AstKind::CallExpression(call) => self.process_load(call),
            kind => member_property(kind)
                .is_some_and(|(object, name)| self.process_member(object, name, true, 0)),
        }
    }

    /// Whether a key can only be a symbol, which names no string property.
    fn symbol_key(&self, key: &'a Expression<'a>) -> bool {
        let value = match inner(key) {
            Expression::Identifier(identifier) => self
                .symbol(identifier)
                .and_then(|symbol| self.alias_value(symbol))
                .map(inner),
            value => Some(value),
        };
        matches!(value, Some(Expression::CallExpression(call))
        if match inner(&call.callee) {
            Expression::Identifier(callee) => {
                callee.name.as_str() == "Symbol" && self.symbol(callee).is_none()
            }
            callee => expression_property(callee).is_some_and(|(object, name)| {
                name == "for"
                    && matches!(inner(object), Expression::Identifier(root)
                        if root.name.as_str() == "Symbol" && self.symbol(root).is_none())
            }),
        })
    }

    /// Whether a member expression is written or deleted.
    fn member_written(&self, member: NodeId) -> bool {
        let span = self.span(member);
        match self.nodes.parent_kind(member) {
            AstKind::AssignmentExpression(assignment) => assignment.left.span() == span,
            AstKind::UnaryExpression(unary) => unary.operator == UnaryOperator::Delete,
            AstKind::ForInStatement(statement) => statement.left.span() == span,
            AstKind::ForOfStatement(statement) => statement.left.span() == span,
            AstKind::UpdateExpression(_)
            | AstKind::ArrayAssignmentTarget(_)
            | AstKind::AssignmentTargetRest(_)
            | AstKind::AssignmentTargetWithDefault(_)
            | AstKind::AssignmentTargetPropertyProperty(_) => true,
            _ => false,
        }
    }

    /// What becomes of the value a node names, following it through the
    /// expressions that hand it on unchanged.
    fn object_use(&self, node: NodeId) -> ObjectUse<'a> {
        let mut current = node;
        loop {
            let span = self.span(current);
            let parent = self.nodes.parent_id(current);
            let kind = self.nodes.kind(parent);
            match kind {
                AstKind::StaticMemberExpression(_)
                | AstKind::ComputedMemberExpression(_)
                | AstKind::PrivateFieldExpression(_) => {
                    let object = match kind {
                        AstKind::StaticMemberExpression(member) => &member.object,
                        AstKind::ComputedMemberExpression(member) => &member.object,
                        AstKind::PrivateFieldExpression(member) => &member.object,
                        _ => return ObjectUse::Escapes,
                    };
                    // As a key it is only converted to a string.
                    return if object.span() == span {
                        ObjectUse::Member(parent)
                    } else {
                        ObjectUse::Read
                    };
                }
                AstKind::UnaryExpression(unary) => {
                    return if unary.operator == UnaryOperator::Delete {
                        ObjectUse::Escapes
                    } else {
                        ObjectUse::Read
                    };
                }
                AstKind::BinaryExpression(_)
                | AstKind::IfStatement(_)
                | AstKind::WhileStatement(_)
                | AstKind::DoWhileStatement(_)
                | AstKind::ForStatement(_)
                | AstKind::SwitchStatement(_)
                | AstKind::ThrowStatement(_)
                | AstKind::TemplateLiteral(_)
                | AstKind::Class(_)
                | AstKind::ExpressionStatement(_) => return ObjectUse::Read,
                AstKind::LogicalExpression(logical) => {
                    if logical.operator == LogicalOperator::And && logical.left.span() == span {
                        return ObjectUse::Read;
                    }
                }
                AstKind::ConditionalExpression(conditional) => {
                    if conditional.test.span() == span {
                        return ObjectUse::Read;
                    }
                }
                AstKind::SequenceExpression(sequence) => {
                    if sequence
                        .expressions
                        .last()
                        .is_none_or(|last| last.span() != span)
                    {
                        return ObjectUse::Read;
                    }
                }
                AstKind::ParenthesizedExpression(_)
                | AstKind::ChainExpression(_)
                | AstKind::AwaitExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSNonNullExpression(_)
                | AstKind::TSTypeAssertion(_) => {}
                AstKind::VariableDeclarator(declarator) => {
                    return match &declarator.id {
                        BindingPattern::BindingIdentifier(binding) => binding
                            .symbol_id
                            .get()
                            .map_or(ObjectUse::Escapes, ObjectUse::Bound),
                        BindingPattern::ObjectPattern(_) => ObjectUse::Destructured,
                        _ => ObjectUse::Escapes,
                    };
                }
                AstKind::AssignmentExpression(assignment) => {
                    return match &assignment.left {
                        AssignmentTarget::AssignmentTargetIdentifier(target)
                            if assignment.operator == AssignmentOperator::Assign
                                && assignment.right.span() == span =>
                        {
                            self.symbol(target)
                                .map_or(ObjectUse::Escapes, ObjectUse::Bound)
                        }
                        _ => ObjectUse::Escapes,
                    };
                }
                AstKind::CallExpression(call) => {
                    return if call.callee.span() == span {
                        ObjectUse::Called
                    } else {
                        call.arguments
                            .iter()
                            .position(|argument| argument.span() == span)
                            .map_or(ObjectUse::Escapes, |index| ObjectUse::Argument(call, index))
                    };
                }
                AstKind::NewExpression(construction) => {
                    return if construction.callee.span() == span {
                        ObjectUse::Called
                    } else {
                        ObjectUse::Escapes
                    };
                }
                AstKind::ReturnStatement(_) => {
                    return self
                        .enclosing_function(parent)
                        .map_or(ObjectUse::Escapes, ObjectUse::Returned);
                }
                AstKind::ArrowFunctionExpression(arrow)
                    if arrow
                        .body
                        .as_expression()
                        .is_some_and(|body| body.span() == span) =>
                {
                    return ObjectUse::Returned(parent);
                }
                _ => return ObjectUse::Escapes,
            }
            current = parent;
        }
    }

    /// Whether a use of the `process` object leaves its `platform` alone: a
    /// read of a property, a test, a destructuring, or a variable that only
    /// ever holds it, whose own uses are judged likewise. Anywhere else the
    /// object may be changed where this does not look.
    fn keeps_platform(&self, node: NodeId) -> bool {
        match self.object_use(node) {
            ObjectUse::Read | ObjectUse::Destructured => true,
            ObjectUse::Member(member) => match member_property(self.nodes.kind(member)) {
                Some((_, "__defineGetter__" | "__defineSetter__")) => false,
                Some((_, "platform")) | None => !self.member_written(member),
                Some(_) => true,
            },
            ObjectUse::Bound(symbol) => self
                .alias_value(symbol)
                .is_some_and(|value| self.process_object(value, true, 0)),
            _ => false,
        }
    }

    /// Whether an expression is an object this file creates, which is not
    /// the global object: a literal, a function, an instance of a class or
    /// function it declares, a variable declared once that only ever holds
    /// one of those, a declaration that is never reassigned, or `this` in a
    /// class.
    fn local_object(&self, expression: &'a Expression<'a>, depth: usize) -> bool {
        let declared = |identifier: &IdentifierReference<'a>| {
            self.symbol(identifier).filter(|symbol| {
                let flags = self.scoping.symbol_flags(*symbol);
                (flags.is_function() || flags.is_class())
                    && self.scoping.symbol_redeclarations(*symbol).is_empty()
                    && !self
                        .scoping
                        .get_resolved_references(*symbol)
                        .any(|reference| reference.is_write())
            })
        };
        match inner(expression) {
            Expression::ObjectExpression(_)
            | Expression::ArrayExpression(_)
            | Expression::ClassExpression(_)
            | Expression::FunctionExpression(_)
            | Expression::ArrowFunctionExpression(_) => true,
            Expression::NewExpression(construction) => {
                matches!(inner(&construction.callee), Expression::Identifier(class)
                    if declared(class).is_some())
            }
            Expression::Identifier(identifier) => {
                declared(identifier).is_some()
                    || depth <= MAX_LOCATION_DEPTH
                        && self
                            .symbol(identifier)
                            .and_then(|symbol| self.alias_value(symbol))
                            .is_some_and(|value| self.local_object(value, depth + 1))
            }
            Expression::ThisExpression(this) => {
                let mut ancestors = self.nodes.ancestor_ids(this.node_id.get());
                loop {
                    let Some(ancestor) = ancestors.next() else {
                        return false;
                    };
                    match self.nodes.kind(ancestor) {
                        AstKind::ClassBody(_) => return true,
                        AstKind::Function(_) => {
                            return matches!(
                                self.nodes.parent_kind(ancestor),
                                AstKind::MethodDefinition(_)
                            ) && matches!(
                                self.nodes
                                    .kind(self.nodes.parent_id(self.nodes.parent_id(ancestor))),
                                AstKind::ClassBody(_)
                            );
                        }
                        _ => {}
                    }
                }
            }
            _ => false,
        }
    }

    /// The property a variable takes from the value it destructures.
    fn destructured_key(&self, symbol: SymbolId) -> Option<&'a str> {
        let AstKind::VariableDeclarator(declarator) =
            self.nodes.kind(self.scoping.symbol_declaration(symbol))
        else {
            return None;
        };
        let BindingPattern::ObjectPattern(pattern) = &declarator.id else {
            return None;
        };
        pattern.properties.iter().find_map(|property| {
            matches!(&property.value, BindingPattern::BindingIdentifier(binding)
                if binding.symbol_id.get() == Some(symbol))
            .then(|| key_name(&property.key))
            .flatten()
        })
    }

    /// The `Object` or `Reflect` function a call runs to write its first
    /// argument, and the arguments it runs it with: called directly, through
    /// a variable or `call`, through `apply` on an array literal, or under
    /// that name on any object or as any variable.
    fn storing_call(
        &self,
        call: &'a CallExpression<'a>,
    ) -> Option<(&'a str, Vec<Option<&'a Expression<'a>>>)> {
        let named = |callee: &'a Expression<'a>| {
            let object =
                |name: &&str| matches!(*name, "assign" | "defineProperty" | "defineProperties");
            // `set` is `Reflect`'s only where a pattern takes it by that
            // name: collections have one too.
            self.stores(callee).or_else(|| match inner(callee) {
                Expression::Identifier(identifier) => {
                    match self
                        .symbol(identifier)
                        .and_then(|symbol| self.destructured_key(symbol))
                    {
                        Some(key) => Some(key).filter(|name| object(name) || *name == "set"),
                        None => Some(identifier.name.as_str()).filter(object),
                    }
                }
                callee => expression_property(callee)
                    .map(|(_, name)| name)
                    .filter(object),
            })
        };
        let arguments = |skip: usize| {
            call.arguments
                .iter()
                .skip(skip)
                .map(Argument::as_expression)
                .collect::<Vec<_>>()
        };
        if let Some(function) = named(&call.callee) {
            return Some((function, arguments(0)));
        }
        let (function, method) = expression_property(inner(&call.callee))?;
        let function = named(function)?;
        match method {
            "call" => Some((function, arguments(1))),
            "apply" => match call
                .arguments
                .get(1)
                .and_then(Argument::as_expression)
                .map(inner)
            {
                Some(Expression::ArrayExpression(array)) => Some((
                    function,
                    array
                        .elements
                        .iter()
                        .map(ArrayExpressionElement::as_expression)
                        .collect(),
                )),
                _ => Some((function, Vec::new())),
            },
            _ => None,
        }
    }

    /// Whether a call may define `process` on the global object: a storing
    /// call or an accessor definition that names it, or does not say which
    /// key it writes, on an object that may be the global one.
    fn defines_process(&self, call: &'a CallExpression<'a>) -> bool {
        let unknown_key = |target: &'a Expression<'a>, key: Option<&'a Expression<'a>>| {
            self.global_object(target, true, 0) && !key.is_some_and(|key| self.symbol_key(key))
        };
        if let Some((receiver, "__defineGetter__" | "__defineSetter__")) =
            expression_property(inner(&call.callee))
        {
            let key = call.arguments.first().and_then(Argument::as_expression);
            return !self.local_object(receiver, 0)
                && match key.and_then(literal_text) {
                    Some(key) => key == "process",
                    None => unknown_key(receiver, key),
                };
        }
        let Some((function, arguments)) = self.storing_call(call) else {
            // Any other function given the global object and the name can
            // read the object out or write another in.
            let arguments = || call.arguments.iter().filter_map(Argument::as_expression);
            return arguments().any(|argument| literal_text(argument) == Some("process"))
                && arguments().any(|argument| self.global_object(argument, true, 0));
        };
        let mut arguments = arguments.into_iter();
        let Some(target) = arguments.next().flatten() else {
            // Arguments this cannot read may be anything.
            return true;
        };
        if self.local_object(target, 0) {
            return false;
        }
        match function {
            "defineProperty" | "set" => {
                let key = arguments.next().flatten();
                match key.and_then(literal_text) {
                    Some(key) => key == "process",
                    None => unknown_key(target, key),
                }
            }
            "defineProperties" | "assign" => arguments.any(|source| match source.map(inner) {
                Some(Expression::ObjectExpression(object)) => {
                    object
                        .properties
                        .iter()
                        .any(|property| match property.key() {
                            Some(key) if !key.is_computed() => {
                                key_name(key).is_none_or(|key| key == "process")
                            }
                            _ => self.global_object(target, true, 0),
                        })
                }
                _ => self.global_object(target, true, 0),
            }),
            _ => false,
        }
    }

    /// Whether this file may replace `process.platform`, which
    /// `Analysis::windows_only_spans` takes as Node's own. It may through
    /// the `process` object: it writes, deletes or defines `platform`, or a
    /// key it does not spell out, or uses the object where `keeps_platform`
    /// cannot follow it. It may by replacing the global `process`: it writes
    /// or defines `process` on an object it did not create, or a key it does
    /// not spell out on the global object. A pattern that takes `process`
    /// out of an object binds it where this does not follow, and `with` can
    /// give any name another meaning. Replacement concealed from these
    /// checks is a documented limit of the model.
    fn replaces_platform(&self) -> bool {
        self.nodes.iter().any(|node| {
            let id = node.id();
            if self.process_node(id) {
                return !self.keeps_platform(id);
            }
            match node.kind() {
                AstKind::WithStatement(_) => true,
                AstKind::CallExpression(call) => self.defines_process(call),
                AstKind::ComputedMemberExpression(member) => {
                    literal_text(&member.expression).is_none()
                        && self.member_written(id)
                        && self.global_object(&member.object, true, 0)
                        && !self.symbol_key(&member.expression)
                }
                AstKind::BindingProperty(property) => key_name(&property.key) == Some("process"),
                AstKind::AssignmentTargetPropertyIdentifier(property) => {
                    property.binding.name.as_str() == "process"
                }
                AstKind::AssignmentTargetPropertyProperty(property) => {
                    key_name(&property.name) == Some("process")
                }
                _ => false,
            }
        })
    }

    /// Whether this file may replace a member of Node's `assert` beyond what
    /// `patches` records: it writes or deletes one, defines an accessor on
    /// the module, hands the module to code `holders` does not follow, or
    /// declares a variable holding it twice.
    fn replaces_assert(&self) -> bool {
        let held: HashSet<(u32, u32)> = self
            .holders()
            .iter()
            .filter(|(_, modules)| modules.contains(&"assert"))
            .map(|(span, _)| *span)
            .collect();
        !held.is_empty()
            && self.nodes.iter().any(|node| {
                let id = node.id();
                let span = node.kind().span();
                if !held.contains(&(span.start, span.end)) {
                    return false;
                }
                match node.kind() {
                    AstKind::IdentifierReference(identifier) => {
                        if self.symbol(identifier).is_some_and(|symbol| {
                            !self.scoping.symbol_redeclarations(symbol).is_empty()
                        }) {
                            return true;
                        }
                    }
                    AstKind::CallExpression(call) => {
                        if self.external_load(call) {
                            return false;
                        }
                    }
                    AstKind::StaticMemberExpression(_)
                    | AstKind::ComputedMemberExpression(_)
                    | AstKind::PrivateFieldExpression(_) => {}
                    _ => return false,
                }
                match self.object_use(id) {
                    ObjectUse::Read | ObjectUse::Called | ObjectUse::Destructured => false,
                    ObjectUse::Member(member) => {
                        self.member_written(member)
                            || matches!(
                                member_property(self.nodes.kind(member)),
                                Some((_, "__defineGetter__" | "__defineSetter__"))
                            )
                    }
                    ObjectUse::Bound(symbol) => {
                        !self.scoping.symbol_redeclarations(symbol).is_empty()
                    }
                    ObjectUse::Argument(call, index) => {
                        self.callee_functions(call).is_empty()
                            && !(index == 0 && self.wrapper(call))
                    }
                    ObjectUse::Returned(function) => self.calls_to(function).is_empty(),
                    ObjectUse::Escapes => true,
                }
            })
    }

    /// The built-in modules, by the root of their name, each expression may
    /// hold, keyed by its span: every module followed from where it is loaded
    /// by a literal name or imported, through members, variables bound or
    /// destructured from it, parameters of the functions it is passed to,
    /// what those functions return, and what a `wrapper` returns given it.
    fn holders(&self) -> std::cell::Ref<'_, Holders<'a>> {
        if self.holders.borrow().is_none() {
            let holders = self.follow_modules();
            *self.holders.borrow_mut() = Some(holders);
        }
        std::cell::Ref::map(self.holders.borrow(), |holders| {
            holders.as_ref().expect("computed above")
        })
    }

    fn follow_modules(&self) -> Holders<'a> {
        enum Holder {
            Node(NodeId),
            Symbol(SymbolId),
        }
        let mut pending: Vec<(Holder, &'a str)> = Vec::new();
        for node in self.nodes.iter() {
            match node.kind() {
                AstKind::CallExpression(call) if self.loads(call, 0) => {
                    if let Some(specifier) = self
                        .specifier(call)
                        .filter(|specifier| builtin_module(specifier))
                    {
                        pending.push((Holder::Node(node.id()), builtin_root(specifier)));
                    }
                }
                // The one built-in taken through a bundler's table, so that
                // `Analysis::native_assert` sees it replaced.
                AstKind::CallExpression(call) if self.bundled_builtin(call) == Some("assert") => {
                    pending.push((Holder::Node(node.id()), "assert"));
                }
                AstKind::ImportNamespaceSpecifier(specifier) => {
                    if let AstKind::ImportDeclaration(import) = self.nodes.parent_kind(node.id())
                        && let Some(source) = import.source.value.as_str()
                        && builtin_module(source)
                        && let Some(symbol) = specifier.local.symbol_id.get()
                    {
                        pending.push((Holder::Symbol(symbol), builtin_root(source)));
                    }
                }
                AstKind::ImportDefaultSpecifier(specifier) => {
                    if let AstKind::ImportDeclaration(import) = self.nodes.parent_kind(node.id())
                        && let Some(source) = import.source.value.as_str()
                        && builtin_module(source)
                        && let Some(symbol) = specifier.local.symbol_id.get()
                    {
                        pending.push((Holder::Symbol(symbol), builtin_root(source)));
                    }
                }
                _ => {}
            }
        }
        let mut holders: Holders<'a> = HashMap::new();
        let mut symbols: HashMap<SymbolId, Vec<&'a str>> = HashMap::new();
        let bind = |span: Span, pending: &mut Vec<(Holder, &'a str)>, module: &'a str| {
            for (_, _, node) in self.identifiers_within(span) {
                if let AstKind::BindingIdentifier(binding) = self.nodes.kind(node)
                    && let Some(symbol) = binding.symbol_id.get()
                {
                    pending.push((Holder::Symbol(symbol), module));
                }
            }
        };
        while let Some((holder, module)) = pending.pop() {
            let node = match holder {
                Holder::Symbol(symbol) => {
                    let modules = symbols.entry(symbol).or_default();
                    if modules.contains(&module) {
                        continue;
                    }
                    modules.push(module);
                    for reference in self.scoping.get_resolved_references(symbol) {
                        if reference.is_read() {
                            pending.push((Holder::Node(reference.node_id()), module));
                        }
                    }
                    continue;
                }
                Holder::Node(node) => node,
            };
            let span = self.span(node);
            let modules = holders.entry((span.start, span.end)).or_default();
            if modules.contains(&module) {
                continue;
            }
            modules.push(module);
            let parent = self.nodes.parent_id(node);
            match self.nodes.kind(parent) {
                AstKind::StaticMemberExpression(member) if member.object.span() == span => {
                    pending.push((Holder::Node(parent), module));
                }
                AstKind::ComputedMemberExpression(member) if member.object.span() == span => {
                    pending.push((Holder::Node(parent), module));
                }
                AstKind::ParenthesizedExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSNonNullExpression(_)
                | AstKind::TSTypeAssertion(_)
                | AstKind::LogicalExpression(_) => pending.push((Holder::Node(parent), module)),
                AstKind::ConditionalExpression(conditional) if conditional.test.span() != span => {
                    pending.push((Holder::Node(parent), module));
                }
                AstKind::SequenceExpression(sequence)
                    if sequence
                        .expressions
                        .last()
                        .is_some_and(|last| last.span() == span) =>
                {
                    pending.push((Holder::Node(parent), module));
                }
                AstKind::VariableDeclarator(declarator)
                    if declarator
                        .init
                        .as_ref()
                        .is_some_and(|init| init.span() == span) =>
                {
                    bind(declarator.id.span(), &mut pending, module);
                }
                AstKind::AssignmentExpression(assignment) if assignment.right.span() == span => {
                    if let AssignmentTarget::AssignmentTargetIdentifier(target) = &assignment.left
                        && let Some(symbol) = self.symbol(target)
                    {
                        pending.push((Holder::Symbol(symbol), module));
                    }
                }
                AstKind::CallExpression(call) => {
                    if let Some(index) = call
                        .arguments
                        .iter()
                        .position(|argument| argument.span() == span)
                    {
                        if index == 0 && self.wrapper(call) {
                            pending.push((Holder::Node(parent), module));
                        }
                        for (function, shift) in self.callee_functions(call) {
                            let Some(parameters) = self.parameters_of(function) else {
                                continue;
                            };
                            let Some(position) = index.checked_sub(shift) else {
                                continue;
                            };
                            match parameters.items.get(position) {
                                Some(parameter) => {
                                    bind(parameter.pattern.span(), &mut pending, module);
                                }
                                None => {
                                    if let Some(rest) = &parameters.rest {
                                        bind(rest.span, &mut pending, module);
                                    }
                                }
                            }
                        }
                    }
                }
                AstKind::ReturnStatement(_) => {
                    if let Some(function) = self.enclosing_function(parent) {
                        for call in self.calls_to(function) {
                            pending.push((Holder::Node(call), module));
                        }
                    }
                }
                AstKind::ArrowFunctionExpression(arrow)
                    if arrow
                        .body
                        .as_expression()
                        .is_some_and(|body| body.span() == span) =>
                {
                    for call in self.calls_to(parent) {
                        pending.push((Holder::Node(call), module));
                    }
                }
                _ => {}
            }
        }
        holders
    }

    /// The modules an expression may hold: see `holders`.
    fn modules_of(&self, expression: &Expression) -> Vec<&'a str> {
        let span = inner(expression).span();
        self.holders()
            .get(&(span.start, span.end))
            .cloned()
            .unwrap_or_default()
    }

    /// Binding and reference identifiers inside `span`, in source order.
    fn identifiers_within(&self, span: Span) -> Vec<(u32, u32, NodeId)> {
        let mut identifiers = self.identifiers.borrow_mut();
        let identifiers = identifiers.get_or_insert_with(|| {
            let mut identifiers: Vec<(u32, u32, NodeId)> = self
                .nodes
                .iter()
                .filter(|node| {
                    matches!(
                        node.kind(),
                        AstKind::BindingIdentifier(_) | AstKind::IdentifierReference(_)
                    )
                })
                .map(|node| {
                    let span = node.kind().span();
                    (span.start, span.end, node.id())
                })
                .collect();
            identifiers.sort_unstable();
            identifiers
        });
        let first = identifiers.partition_point(|(start, _, _)| *start < span.start);
        identifiers[first..]
            .iter()
            .take_while(|(start, _, _)| *start < span.end)
            .filter(|(_, end, _)| *end <= span.end)
            .copied()
            .collect()
    }

    fn parameters_of(&self, function: NodeId) -> Option<&'a FormalParameters<'a>> {
        match self.nodes.kind(function) {
            AstKind::Function(function) => Some(&function.params),
            AstKind::ArrowFunctionExpression(function) => Some(&function.params),
            _ => None,
        }
    }

    fn enclosing_function(&self, node: NodeId) -> Option<NodeId> {
        self.nodes.ancestor_ids(node).find(|ancestor| {
            matches!(
                self.nodes.kind(*ancestor),
                AstKind::Function(_) | AstKind::ArrowFunctionExpression(_)
            )
        })
    }

    /// The functions of this file a call may run, with how far `call` shifts
    /// the arguments they receive: one a variable or declaration may name,
    /// one called at once, a method of an object literal the receiver
    /// variable may hold, or one of those through `call`.
    fn callee_functions(&self, call: &'a CallExpression<'a>) -> Vec<(NodeId, usize)> {
        let mut functions = self.functions_of(&call.callee, 0);
        if let Some(function) = through_call(call) {
            functions.extend(self.functions_of(function, 1));
        }
        functions
    }

    fn functions_of(&self, callee: &'a Expression<'a>, shift: usize) -> Vec<(NodeId, usize)> {
        let function = |value: &'a Expression<'a>| match inner(value) {
            Expression::FunctionExpression(function) => Some((function.node_id.get(), shift)),
            Expression::ArrowFunctionExpression(function) => Some((function.node_id.get(), shift)),
            _ => None,
        };
        match inner(callee) {
            Expression::Identifier(identifier) => {
                let Some(symbol) = self.symbol(identifier) else {
                    return Vec::new();
                };
                self.scoping
                    .symbol_declarations(symbol)
                    .filter(|declaration| {
                        matches!(self.nodes.kind(*declaration), AstKind::Function(_))
                    })
                    .map(|declaration| (declaration, shift))
                    .chain(self.assigned(symbol).into_iter().filter_map(function))
                    .collect()
            }
            callee @ (Expression::FunctionExpression(_)
            | Expression::ArrowFunctionExpression(_)) => function(callee).into_iter().collect(),
            callee => {
                let Some((object, name)) = expression_property(callee) else {
                    return Vec::new();
                };
                let Expression::Identifier(holder) = inner(object) else {
                    return Vec::new();
                };
                let Some(symbol) = self.symbol(holder) else {
                    return Vec::new();
                };
                self.assigned(symbol)
                    .into_iter()
                    .filter_map(|value| match inner(value) {
                        Expression::ObjectExpression(literal) => Some(literal),
                        _ => None,
                    })
                    .flat_map(|literal| &literal.properties)
                    .filter_map(|property| match property {
                        ObjectPropertyKind::ObjectProperty(property)
                            if key_name(&property.key) == Some(name) =>
                        {
                            function(&property.value)
                        }
                        ObjectPropertyKind::MethodProperty(method)
                            if key_name(&method.key) == Some(name) =>
                        {
                            Some((method.value.node_id.get(), shift))
                        }
                        _ => None,
                    })
                    .collect()
            }
        }
    }

    /// Every value a variable may hold: what each declaration of it
    /// initializes it to and each assignment to it writes.
    fn assigned(&self, symbol: SymbolId) -> Vec<&'a Expression<'a>> {
        if let Some(values) = self.assigned.borrow().get(&symbol) {
            return values.clone();
        }
        let mut values = Vec::new();
        for declaration in self.scoping.symbol_declarations(symbol) {
            if let AstKind::VariableDeclarator(declarator) = self.nodes.kind(declaration)
                && let BindingPattern::BindingIdentifier(_) = declarator.id
            {
                values.extend(&declarator.init);
            }
        }
        for reference in self.scoping.get_resolved_references(symbol) {
            if reference.is_write()
                && let AstKind::AssignmentExpression(assignment) =
                    self.nodes.parent_kind(reference.node_id())
            {
                values.push(&assignment.right);
            }
        }
        self.assigned.borrow_mut().insert(symbol, values.clone());
        values
    }

    /// Whether a call hands its first argument to a `copies_only` function
    /// and passes nothing else but literals.
    fn wrapper(&self, call: &'a CallExpression<'a>) -> bool {
        let Expression::Identifier(callee) = inner(&call.callee) else {
            return false;
        };
        call.arguments.iter().skip(1).all(|argument| {
            matches!(
                argument.as_expression().map(inner),
                Some(
                    Expression::StringLiteral(_)
                        | Expression::NumericLiteral(_)
                        | Expression::BooleanLiteral(_)
                        | Expression::NullLiteral(_)
                )
            )
        }) && self
            .symbol(callee)
            .and_then(|symbol| self.defined_function(symbol))
            .is_some_and(|function| self.copies_only(function, 0))
    }

    /// The function a declaration or a variable bound once names.
    fn defined_function(&self, symbol: SymbolId) -> Option<NodeId> {
        let declaration = self.scoping.symbol_declaration(symbol);
        if let AstKind::Function(_) = self.nodes.kind(declaration) {
            return (!self
                .scoping
                .get_resolved_references(symbol)
                .any(|reference| reference.is_write()))
            .then_some(declaration);
        }
        match self.bound_value(symbol).map(inner) {
            Some(Expression::ArrowFunctionExpression(function)) => Some(function.node_id.get()),
            Some(Expression::FunctionExpression(function)) => Some(function.node_id.get()),
            _ => None,
        }
    }

    /// Whether a function can hand out no function of this file but getters
    /// that read what its own variables hold, as bundlers' interop helpers
    /// copy a module: every function inside it is such a getter, it uses no
    /// `this`, and it reads nothing from outside but `Object` and its methods
    /// held in variables, and other such functions. It may still give a
    /// module's members other names, so a copy is trusted only for a module
    /// nothing patches.
    fn copies_only(&self, function: NodeId, depth: usize) -> bool {
        if let Some(judged) = self.copiers.borrow().get(&function) {
            return *judged;
        }
        // A function that reaches itself is judged not to copy.
        self.copiers.borrow_mut().insert(function, false);
        let span = self.span(function);
        // Nodes are numbered as they are visited, so a function's own come
        // right after it.
        let judged = depth <= MAX_LOCATION_DEPTH
            && self
                .nodes
                .iter()
                .skip(function.index())
                .take_while(|node| contains(span, node.kind().span()))
                .all(|node| match node.kind() {
                    AstKind::ThisExpression(_) => false,
                    AstKind::Function(_) => node.id() == function,
                    AstKind::ArrowFunctionExpression(_) => {
                        node.id() == function || self.forwards(node.id(), span)
                    }
                    AstKind::IdentifierReference(reference) => match self.symbol(reference) {
                        None => matches!(reference.name.as_str(), "Object" | "undefined"),
                        Some(symbol) => {
                            contains(span, self.span(self.scoping.symbol_declaration(symbol)))
                                || self.bound_value(symbol).is_some_and(|value| {
                                    matches!(expression_property(inner(value)), Some((object, _))
                                        if self.global(object, "Object")
                                            || matches!(expression_property(inner(object)), Some((root, "prototype"))
                                                if self.global(root, "Object")))
                                })
                                || self
                                    .defined_function(symbol)
                                    .is_some_and(|helper| self.copies_only(helper, depth + 1))
                        }
                    },
                    _ => true,
                });
        self.copiers.borrow_mut().insert(function, judged);
        judged
    }

    fn global(&self, expression: &Expression, name: &str) -> bool {
        matches!(expression.get_inner_expression(), Expression::Identifier(identifier)
            if identifier.name.as_str() == name && self.symbol(identifier).is_none())
    }

    /// Whether a function is a getter `() => from[key]` reading what a
    /// variable inside `span` holds.
    fn forwards(&self, function: NodeId, span: Span) -> bool {
        let AstKind::ArrowFunctionExpression(arrow) = self.nodes.kind(function) else {
            return false;
        };
        arrow.params.items.is_empty()
            && arrow.params.rest.is_none()
            && arrow.body.as_expression().is_some_and(|body| {
                matches!(body.get_inner_expression(), Expression::ComputedMemberExpression(member)
                if matches!(member.object.get_inner_expression(), Expression::Identifier(object)
                    if self.symbol(object).is_some_and(|symbol| {
                        contains(span, self.span(self.scoping.symbol_declaration(symbol)))
                    })))
            })
    }

    /// The `Object` or `Reflect` function a callee is, directly or through a
    /// variable, when it writes its first argument.
    fn stores(&self, callee: &'a Expression<'a>) -> Option<&'a str> {
        let member = match inner(callee) {
            Expression::Identifier(identifier) => inner(
                self.symbol(identifier)
                    .and_then(|symbol| self.bound_value(symbol))?,
            ),
            member => member,
        };
        expression_property(member).and_then(|(object, name)| {
            (matches!(object.get_inner_expression(), Expression::Identifier(root)
                if self.symbol(root).is_none() && matches!(root.name.as_str(), "Object" | "Reflect"))
                && matches!(
                    name,
                    "assign" | "defineProperty" | "defineProperties" | "setPrototypeOf" | "set"
                ))
            .then_some(name)
        })
    }

    /// The built-in modules and member a node may replace, `None` for any
    /// member: a value that may be a function written onto a member of one,
    /// or one of `stores` given one.
    fn patches(&self, node: NodeId) -> Option<(Vec<&'a str>, Option<&'a str>)> {
        match self.nodes.kind(node) {
            AstKind::AssignmentExpression(assignment) => {
                let (object, name) = expression_target(&assignment.left)?;
                let modules = self.modules_of(object);
                (!modules.is_empty()
                    && !matches!(
                        inner(&assignment.right),
                        Expression::StringLiteral(_)
                            | Expression::NumericLiteral(_)
                            | Expression::BooleanLiteral(_)
                            | Expression::NullLiteral(_)
                            | Expression::TemplateLiteral(_)
                            | Expression::BinaryExpression(_)
                            | Expression::UnaryExpression(_)
                    ))
                .then_some((modules, name))
            }
            AstKind::CallExpression(call) => {
                let (function, shift) = match self.stores(&call.callee) {
                    Some(function) => (function, 0),
                    None => (self.stores(through_call(call)?)?, 1),
                };
                let mut arguments = call
                    .arguments
                    .iter()
                    .skip(shift)
                    .map(Argument::as_expression);
                let modules = self.modules_of(arguments.next().flatten()?);
                if modules.is_empty() {
                    return None;
                }
                Some((
                    modules,
                    match function {
                        "defineProperty" | "set" => {
                            arguments.next().flatten().and_then(literal_text)
                        }
                        _ => None,
                    },
                ))
            }
            _ => None,
        }
    }

    /// The calls that may run a function: the reverse of `callee_functions`,
    /// so what a function returns reaches every call its parameters are
    /// bound from.
    fn calls_to(&self, function: NodeId) -> Vec<NodeId> {
        let mut callers = self.callers.borrow_mut();
        let callers = callers.get_or_insert_with(|| {
            let mut callers: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
            for node in self.nodes.iter() {
                if let AstKind::CallExpression(call) = node.kind() {
                    for (function, _) in self.callee_functions(call) {
                        callers.entry(function).or_default().push(node.id());
                    }
                }
            }
            callers
        });
        callers.get(&function).cloned().unwrap_or_default()
    }

    fn specifier(&self, call: &'a CallExpression<'a>) -> Option<&'a str> {
        call.arguments
            .first()
            .and_then(Argument::as_expression)
            .and_then(literal_text)
    }

    /// A path built from a literal relative prefix, as bundlers load their
    /// own chunks: it can only name a file.
    fn relative(expression: &Expression) -> bool {
        let prefix = match expression.get_inner_expression() {
            Expression::BinaryExpression(binary) if binary.operator == BinaryOperator::Addition => {
                return Self::relative(&binary.left)
                    || literal_text(&binary.left)
                        .is_some_and(|text| text.starts_with("./") || text.starts_with("../"));
            }
            Expression::TemplateLiteral(template) => template
                .quasis
                .first()
                .and_then(|quasi| quasi.value.cooked.as_ref())
                .and_then(|cooked| cooked.as_str()),
            expression => literal_text(expression),
        };
        prefix.is_some_and(|text| text.starts_with("./") || text.starts_with("../"))
    }

    /// Whether a call to `eval` or `Function` runs code other than
    /// `INERT_CODE`.
    fn evaluates(arguments: &[Argument]) -> bool {
        !(arguments
            .last()
            .and_then(Argument::as_expression)
            .and_then(literal_text)
            .is_some_and(|code| INERT_CODE.contains(&code.trim()))
            && arguments
                .iter()
                .all(|argument| argument.as_expression().and_then(literal_text).is_some()))
    }

    /// Whether a node visibly replaces or reaches around Node's module
    /// loader: it takes more than `createRequire` from `node:module`; loads
    /// `vm`, `inspector` or `repl`, or `module` for anything but
    /// `createRequire`; loads or imports what it does not spell out, other
    /// than a path relative to itself; lets a loader, `require` or `module`
    /// escape where the cache or resolution can be changed; names a loader
    /// internal; writes through a `constructor`; or evaluates code other than
    /// `INERT_CODE`. Concealed replacement, such as reaching `Function`
    /// through a computed key, is a documented limit of the model rather than
    /// something this finds.
    fn replaces(&self, node: NodeId) -> bool {
        match self.nodes.kind(node) {
            AstKind::ImportDeclaration(import) if !import.import_kind.is_type() => {
                let Some(source) = import.source.value.as_str() else {
                    return true;
                };
                let only_create_require = import.specifiers.as_ref().is_some_and(|specifiers| {
                    specifiers.iter().all(|specifier| {
                        matches!(specifier, ImportDeclarationSpecifier::ImportSpecifier(specifier)
                            if specifier.import_kind.is_type()
                                || specifier.imported.name().as_str() == "createRequire")
                    })
                });
                source.starts_with("data:")
                    || loader_module(source)
                        && !(matches!(source, "module" | "node:module") && only_create_require)
            }
            AstKind::ExportFromDeclaration(export) => {
                export.source.value.as_str().is_none_or(loader_module)
            }
            AstKind::ExportAllDeclaration(export) => {
                export.source.value.as_str().is_none_or(loader_module)
            }
            AstKind::ImportExpression(import) => match literal_text(&import.source) {
                Some(source) => loader_module(source) || source.starts_with("data:"),
                None => !Self::relative(&import.source),
            },
            AstKind::CallExpression(call) if self.loads(call, 0) => match self.specifier(call) {
                // `module` itself only to make another loader.
                Some("module" | "node:module") => !match self.nodes.parent_kind(node) {
                    AstKind::VariableDeclarator(declarator) => match &declarator.id {
                        BindingPattern::BindingIdentifier(binding) => binding
                            .symbol_id
                            .get()
                            .is_some_and(|symbol| self.module_object(symbol, 0)),
                        _ => false,
                    },
                    _ => false,
                },
                Some(specifier) => loader_module(specifier),
                None => !call
                    .arguments
                    .first()
                    .and_then(Argument::as_expression)
                    .is_some_and(Self::relative),
            },
            // A loader not called or bound where it is made escapes.
            AstKind::CallExpression(call) if self.factory(&call.callee, 0) => {
                !match self.nodes.parent_kind(node) {
                    AstKind::CallExpression(load) => load.callee.span() == call.span,
                    AstKind::VariableDeclarator(_) | AstKind::AssignmentExpression(_) => true,
                    _ => false,
                }
            }
            AstKind::CallExpression(call) => {
                matches!(inner(&call.callee), Expression::Identifier(callee)
                if self.symbol(callee).is_none() && matches!(callee.name.as_str(), "eval" | "Function")
                    && Self::evaluates(&call.arguments))
            }
            AstKind::NewExpression(call) => {
                matches!(inner(&call.callee), Expression::Identifier(callee)
                if self.symbol(callee).is_none() && callee.name.as_str() == "Function"
                    && Self::evaluates(&call.arguments))
            }
            AstKind::IdentifierReference(reference) => match self.symbol(reference) {
                None => self.escapes_global(node, reference.name.as_str()),
                Some(symbol) if self.loader(symbol, 0) => {
                    !self.called(node)
                        && !self.compared(node)
                        && !reference.reference_id.get().is_some_and(|reference| {
                            self.scoping.get_reference(reference).is_write()
                        })
                }
                Some(symbol) if self.module_object(symbol, 0) => {
                    !(self.read_property(node) == Some("createRequire")
                        && self.called(self.nodes.parent_id(node)))
                }
                Some(_) => false,
            },
            AstKind::StaticMemberExpression(member) => match member.property.name.as_str() {
                "syncBuiltinESMExports" | "getBuiltinModule" => true,
                "createRequire" => !matches!(inner(&member.object), Expression::Identifier(module)
                    if self.symbol(module).is_some_and(|symbol| self.module_object(symbol, 0))),
                _ => false,
            },
            AstKind::StringLiteral(literal) => {
                !matches!(self.nodes.parent_kind(node), AstKind::ImportSpecifier(_))
                    && matches!(
                        literal.value.as_str(),
                        Some("syncBuiltinESMExports" | "getBuiltinModule" | "createRequire")
                    )
            }
            AstKind::AssignmentExpression(assignment) => expression_target(&assignment.left)
                .is_some_and(|(object, _)| {
                    expression_property(object.get_inner_expression())
                        .is_some_and(|(_, name)| name == "constructor")
                }),
            _ => false,
        }
    }

    /// Whether a global that reaches the loader or evaluates code is used
    /// beyond the forms bundles use it in.
    fn escapes_global(&self, node: NodeId, name: &str) -> bool {
        let property = self.read_property(node);
        match name {
            "eval" => !self.called(node),
            // Only the shims that read Function's methods without calling
            // them on Function: `Function.prototype` other than its
            // `constructor`, a detached `Function.bind`, and
            // `Function.call.bind(f)`.
            "Function" => {
                let member = self.nodes.parent_id(node);
                !self.called(node)
                    && !self.compared(node)
                    && !match property {
                        Some("prototype") => member_property(self.nodes.parent_kind(member))
                            .is_none_or(|(_, name)| name != "constructor"),
                        Some("bind") => match self.nodes.parent_kind(member) {
                            AstKind::VariableDeclarator(declarator) => declarator
                                .init
                                .as_ref()
                                .is_some_and(|init| init.span() == self.span(member)),
                            AstKind::AssignmentExpression(assignment) => {
                                assignment.right.span() == self.span(member)
                            }
                            _ => false,
                        },
                        Some("call") => {
                            self.read_property(member) == Some("bind")
                                && self.called(self.nodes.parent_id(member))
                        }
                        _ => false,
                    }
            }
            "require" => {
                !self.called(node)
                    && !self.compared(node)
                    && property != Some("resolve")
                    && !(property == Some("main") && self.compared(self.nodes.parent_id(node)))
            }
            "module" => {
                !self.compared(node)
                    && !matches!(
                        property,
                        Some("exports" | "id" | "filename" | "loaded" | "path" | "paths")
                    )
            }
            "process" => match property {
                Some("mainModule" | "dlopen" | "_linkedBinding") => true,
                Some("binding") => {
                    let member = self.nodes.parent_id(node);
                    !matches!(self.nodes.parent_kind(member), AstKind::CallExpression(call)
                        if call.callee.span() == self.span(member)
                            && call.arguments.first().and_then(Argument::as_expression).and_then(literal_text)
                                .is_some_and(|binding| INERT_BINDINGS.contains(&binding)))
                }
                _ => false,
            },
            name if GLOBAL_OBJECTS.contains(&name) => {
                matches!(property, Some("eval" | "Function" | "require" | "module"))
            }
            _ => false,
        }
    }
}

/// The object a field belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Owner<'a> {
    /// A variable, or the class whose instances a variable holds.
    Symbol(SymbolId),
    /// A class or object literal not bound to a variable.
    Node(NodeId),
    /// A global, with the property of it that holds the field, so that
    /// `process.env` and `process.versions` stay apart. The global object's
    /// own fields belong to `globalThis`.
    Global(&'a str, Option<&'a str>),
    /// A global under a key this analysis cannot name.
    AnyGlobal,
    /// What `this` refers to outside a class or object literal method: any
    /// object the function is called on.
    Receiver,
    Unknown,
}

/// What a located value reaches. A field without a name is every field of
/// its owner.
#[derive(Clone, Copy)]
enum Taint<'a> {
    Symbol(SymbolId),
    Field(Owner<'a>, Option<&'a str>),
    Node(NodeId),
    /// An expression whose object a located value was stored into.
    Holder(&'a Expression<'a>),
}

/// A write to a field: its owner, and the value of a plain assignment.
type Store<'a> = (Owner<'a>, Option<&'a Expression<'a>>);

/// What one export of a module may be.
#[derive(Clone)]
enum ExportValue<'a> {
    Expression(&'a Expression<'a>),
    Function(NodeId),
    Symbol(SymbolId),
    /// An export taken from another module.
    From(&'a str, ModuleExport),
    Opaque,
}

/// A module's exports by name, and what replaces it as a whole.
#[derive(Default)]
struct Exports<'a> {
    default: Vec<ExportValue<'a>>,
    named: HashMap<&'a str, Vec<ExportValue<'a>>>,
    /// Modules every export may also be taken from.
    everything_from: Vec<&'a str>,
    /// Whether a name may be exported in a way this analysis cannot see.
    opaque: bool,
}

impl<'a> Exports<'a> {
    fn add(&mut self, name: &'a str, value: ExportValue<'a>) {
        if name == "default" {
            self.default.push(value);
        } else {
            self.named.entry(name).or_default().push(value);
        }
    }

    /// The modules any export may be taken from.
    fn sources(&self) -> Vec<&'a str> {
        let mut sources: Vec<&'a str> = self
            .default
            .iter()
            .chain(self.named.values().flatten())
            .filter_map(|value| match value {
                ExportValue::From(specifier, _) => Some(*specifier),
                _ => None,
            })
            .chain(self.everything_from.iter().copied())
            .collect();
        sources.sort_unstable();
        sources.dedup();
        sources
    }
}

/// The functions a call into an export reaches, and the modules it is
/// passed on to.
type ResolvedExport<'a> = (Vec<NodeId>, Vec<(&'a str, ModuleExport)>);

/// What an export may hold, and the modules it is passed on to.
type ExportValues<'a> = (Vec<ExportValue<'a>>, Vec<(&'a str, ModuleExport)>);

/// Built-in error constructors a `field_only` class may extend.
const BUILTIN_ERRORS: &[&str] = &[
    "Error",
    "AggregateError",
    "EvalError",
    "RangeError",
    "ReferenceError",
    "SyntaxError",
    "TypeError",
    "URIError",
];

/// Expressions and statements `ModuleCopy` evaluates before giving up on a
/// helper.
const MODULE_COPY_STEPS: usize = 4096;

/// Variables `exports_located` follows from a module's exports before it
/// treats them as holding a location.
const EXPORT_REACH_SYMBOLS: usize = 4096;

/// What a value inside an interop helper may be while the helper is given
/// a module: see `ModuleCopy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Copied<'a> {
    Module,
    /// A primitive, told apart by the read that produced it, so that a
    /// field read and one written under the same `Key` share a name.
    Key(usize),
    /// What the module holds under a `Key`, or under any other name.
    Field(Option<usize>),
    /// The module's own property descriptor for a `Key`.
    Descriptor(usize),
    /// The module's own property names.
    Names,
    /// An object or array the helper creates, by its literal.
    Object(NodeId),
    /// A function, and the call that created it as a closure.
    Function(NodeId, usize),
    Reflection(Reflection),
    Literal(&'a str),
    Undefined,
    /// Any other primitive, or a method of one.
    Primitive,
}

/// `Object` and the reflection functions interop helpers reach through it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reflection {
    Object,
    Prototype,
    HasOwnProperty,
    /// `hasOwnProperty.call`.
    HasOwn,
    OwnNames,
    OwnDescriptor,
    DefineProperty,
    /// Any other member, which is only ever tested.
    Other,
}

impl Reflection {
    fn member(self, name: Option<&str>) -> Self {
        match (self, name) {
            (Self::Object, Some("prototype")) => Self::Prototype,
            (Self::Object, Some("getOwnPropertyNames")) => Self::OwnNames,
            (Self::Object, Some("getOwnPropertyDescriptor")) => Self::OwnDescriptor,
            (Self::Object, Some("defineProperty")) => Self::DefineProperty,
            // `Object` inherits `Object.prototype.hasOwnProperty`.
            (Self::Object | Self::Prototype, Some("hasOwnProperty")) => Self::HasOwnProperty,
            (Self::HasOwnProperty, Some("call")) => Self::HasOwn,
            _ => Self::Other,
        }
    }
}

/// A primitive, which converting to a key or number runs no code for.
fn primitive(value: &Copied) -> bool {
    matches!(
        value,
        Copied::Key(_) | Copied::Literal(_) | Copied::Undefined | Copied::Primitive
    )
}

fn maybe_undefined(value: &Copied) -> bool {
    matches!(
        value,
        Copied::Module
            | Copied::Key(_)
            | Copied::Field(_)
            | Copied::Undefined
            | Copied::Reflection(Reflection::Other)
    )
}

fn union<'a>(values: &mut Vec<Copied<'a>>, more: impl IntoIterator<Item = Copied<'a>>) {
    for value in more {
        if !values.contains(&value) {
            values.push(value);
        }
    }
}

type Locals<'a> = HashMap<SymbolId, Vec<Copied<'a>>>;

fn same_locals(left: &Locals, right: &Locals) -> bool {
    left.len() == right.len()
        && left.iter().all(|(symbol, values)| {
            right.get(symbol).is_some_and(|other| {
                values.len() == other.len() && values.iter().all(|value| other.contains(value))
            })
        })
}

/// Runs an interop helper on a module abstractly, to find whether it hands
/// back the module or an object holding only the module's own fields, each
/// under its own name, and the module as `default`, as TypeScript's
/// `__importStar` and `__importDefault` do, without passing the module or a
/// field of it anywhere else. Calls to the file's own functions run their
/// bodies with the values they are given, and `Object`'s reflection
/// functions are taken as JavaScript defines them. Anything else fails the
/// helper: calling a field, writing to the module, a key that may differ
/// from the one read, or code this does not model.
struct ModuleCopy<'s, 'a> {
    nodes: &'s AstNodes<'a>,
    scoping: &'s Scoping,
    /// The function running, the call running it, and what its parameters
    /// and variables hold there.
    frame: Option<NodeId>,
    invocation: usize,
    locals: Locals<'a>,
    /// What variables outside the running function may hold, from all their
    /// assignments; `None` while evaluating one and for one that cannot be.
    variables: HashMap<SymbolId, Option<Vec<Copied<'a>>>>,
    /// Writes to the objects the helper creates: the object, the keys and
    /// the values.
    writes: Vec<(NodeId, Vec<Copied<'a>>, Vec<Copied<'a>>)>,
    running: Vec<(NodeId, Vec<Vec<Copied<'a>>>)>,
    invocations: usize,
    keys: usize,
    steps: usize,
}

impl<'s, 'a> ModuleCopy<'s, 'a> {
    /// Whether a call to what `helper` names with a module hands back the
    /// module or a copy of it.
    fn copies(nodes: &'s AstNodes<'a>, scoping: &'s Scoping, helper: SymbolId) -> bool {
        let mut copy = Self {
            nodes,
            scoping,
            frame: None,
            invocation: 0,
            locals: HashMap::new(),
            variables: HashMap::new(),
            writes: Vec::new(),
            running: Vec::new(),
            invocations: 0,
            keys: 0,
            steps: MODULE_COPY_STEPS,
        };
        copy.copied(helper).is_some()
    }

    fn copied(&mut self, helper: SymbolId) -> Option<()> {
        let mut returned = Vec::new();
        for function in self.variable(helper)? {
            let Copied::Function(function, _) = function else {
                return None;
            };
            union(&mut returned, self.call(function, &[vec![Copied::Module]])?);
        }
        let copy = |object: NodeId| {
            self.writes
                .iter()
                .filter(|(target, _, _)| *target == object)
                .all(|(_, keys, values)| match keys.as_slice() {
                    [Copied::Key(key)] => values
                        .iter()
                        .all(|value| *value == Copied::Field(Some(*key))),
                    [Copied::Literal("default")] => {
                        values.iter().all(|value| *value == Copied::Module)
                    }
                    _ => false,
                })
        };
        (!returned.is_empty()
            && returned.iter().all(|value| match value {
                Copied::Module => true,
                Copied::Object(object) => copy(*object),
                _ => false,
            }))
        .then_some(())
    }

    fn resolved(&self, reference: &IdentifierReference) -> Option<SymbolId> {
        reference
            .reference_id
            .get()
            .and_then(|reference| self.scoping.get_reference(reference).symbol_id())
    }

    fn key(&mut self) -> Copied<'a> {
        self.keys += 1;
        Copied::Key(self.keys)
    }

    fn step(&mut self) -> Option<()> {
        self.steps = self.steps.checked_sub(1)?;
        Some(())
    }

    /// Whether a symbol is a parameter or variable of the running function.
    fn local(&self, symbol: SymbolId) -> bool {
        self.frame.is_some_and(|frame| {
            self.nodes
                .ancestor_ids(self.scoping.symbol_declaration(symbol))
                .find(|ancestor| {
                    matches!(
                        self.nodes.kind(*ancestor),
                        AstKind::Function(_) | AstKind::ArrowFunctionExpression(_)
                    )
                })
                == Some(frame)
        })
    }

    /// Whether a function reads no parameter or variable of the functions
    /// around it, so storing it carries none of their values away.
    fn closes_over_nothing(&self, function: NodeId) -> bool {
        let span = self.nodes.kind(function).span();
        self.nodes
            .iter()
            .skip(function.index())
            .take_while(|node| contains(span, node.kind().span()))
            .all(|node| match node.kind() {
                AstKind::IdentifierReference(reference) => {
                    self.resolved(reference).is_none_or(|symbol| {
                        let declaration = self.scoping.symbol_declaration(symbol);
                        contains(span, self.nodes.kind(declaration).span())
                            || !self.nodes.ancestor_ids(declaration).any(|ancestor| {
                                matches!(
                                    self.nodes.kind(ancestor),
                                    AstKind::Function(_) | AstKind::ArrowFunctionExpression(_)
                                )
                            })
                    })
                }
                _ => true,
            })
    }

    /// What a function returns when called with `arguments`.
    fn call(&mut self, function: NodeId, arguments: &[Vec<Copied<'a>>]) -> Option<Vec<Copied<'a>>> {
        // A call made again with what it was given returns nothing more.
        if self
            .running
            .iter()
            .any(|(running, given)| *running == function && given.as_slice() == arguments)
        {
            return Some(Vec::new());
        }
        if self.running.len() >= MAX_LOCATION_DEPTH {
            return None;
        }
        let (params, statements, expression) = match self.nodes.kind(function) {
            AstKind::Function(definition) if !definition.r#async && !definition.generator => (
                &definition.params,
                definition.body.as_ref()?.statements.as_slice(),
                None,
            ),
            AstKind::ArrowFunctionExpression(arrow) if !arrow.r#async => {
                match arrow.body.as_expression() {
                    Some(expression) => (&arrow.params, &[][..], Some(expression)),
                    None => (
                        &arrow.params,
                        arrow.body.as_function_body()?.statements.as_slice(),
                        None,
                    ),
                }
            }
            _ => return None,
        };
        if params.rest.is_some() {
            return None;
        }
        let mut locals = HashMap::new();
        for (index, parameter) in params.items.iter().enumerate() {
            let BindingPattern::BindingIdentifier(binding) = &parameter.pattern else {
                return None;
            };
            if parameter.initializer.is_some() {
                return None;
            }
            locals.insert(
                binding.symbol_id.get()?,
                arguments
                    .get(index)
                    .cloned()
                    .unwrap_or_else(|| vec![Copied::Undefined]),
            );
        }
        self.invocations += 1;
        let invocation = std::mem::replace(&mut self.invocation, self.invocations);
        let frame = self.frame.replace(function);
        let caller = std::mem::replace(&mut self.locals, locals);
        self.running.push((function, arguments.to_vec()));
        let mut returned = Vec::new();
        let completed = match expression {
            Some(expression) => self
                .expression(expression)
                .map(|values| union(&mut returned, values)),
            None => self.statements(statements, &mut returned).map(|continues| {
                if continues {
                    union(&mut returned, [Copied::Undefined]);
                }
            }),
        };
        self.running.pop();
        self.locals = caller;
        self.frame = frame;
        self.invocation = invocation;
        completed.map(|()| returned)
    }

    /// Every value a variable of another function, or of no function, may
    /// hold: what each of its declarations and assignments gives it.
    fn variable(&mut self, symbol: SymbolId) -> Option<Vec<Copied<'a>>> {
        if let Some(values) = self.variables.get(&symbol) {
            return values.clone();
        }
        self.variables.insert(symbol, None);
        let frame = self.frame.take();
        let invocation = std::mem::take(&mut self.invocation);
        let locals = std::mem::take(&mut self.locals);
        let values = self.variable_values(symbol);
        self.frame = frame;
        self.invocation = invocation;
        self.locals = locals;
        self.variables.insert(symbol, values.clone());
        values
    }

    fn variable_values(&mut self, symbol: SymbolId) -> Option<Vec<Copied<'a>>> {
        let (nodes, scoping) = (self.nodes, self.scoping);
        let mut values = Vec::new();
        for declaration in scoping.symbol_declarations(symbol) {
            match nodes.kind(declaration) {
                AstKind::Function(function) => {
                    union(&mut values, [Copied::Function(function.node_id.get(), 0)]);
                }
                // A loop's variable holds what the loop gives it.
                AstKind::VariableDeclarator(declarator)
                    if matches!(declarator.id, BindingPattern::BindingIdentifier(_))
                        && !matches!(
                            nodes.parent_kind(nodes.parent_id(declaration)),
                            AstKind::ForInStatement(_) | AstKind::ForOfStatement(_)
                        ) =>
                {
                    let held = match &declarator.init {
                        Some(init) => self.expression(self.unguarded(declaration, init))?,
                        None => vec![Copied::Undefined],
                    };
                    union(&mut values, held);
                }
                _ => return None,
            }
        }
        for reference in scoping.get_resolved_references(symbol) {
            if !reference.is_write() {
                continue;
            }
            let node = reference.node_id();
            let AstKind::AssignmentExpression(assignment) = nodes.parent_kind(node) else {
                return None;
            };
            if assignment.operator != AssignmentOperator::Assign
                || assignment.left.span() != nodes.kind(node).span()
            {
                return None;
            }
            let held = self.expression(&assignment.right)?;
            union(&mut values, held);
        }
        Some(values)
    }

    /// The helper a declaration guards as TypeScript emits it, with
    /// `(this && this.name) || helper`, when `this` is still the fresh
    /// `exports` of a CommonJS module or an ES module's `undefined`: the
    /// declaration is at the top level, after only declarations that run no
    /// code.
    fn unguarded(&self, declarator: NodeId, init: &'a Expression<'a>) -> &'a Expression<'a> {
        if let Expression::LogicalExpression(logical) = init.get_inner_expression()
            && logical.operator == LogicalOperator::Or
            && let Expression::LogicalExpression(guard) = logical.left.get_inner_expression()
            && guard.operator == LogicalOperator::And
            && matches!(
                guard.left.get_inner_expression(),
                Expression::ThisExpression(_)
            )
            && matches!(guard.right.get_inner_expression(), Expression::StaticMemberExpression(member)
                if matches!(member.object.get_inner_expression(), Expression::ThisExpression(_)))
            && self.runs_first(declarator)
        {
            return &logical.right;
        }
        init
    }

    fn runs_first(&self, declarator: NodeId) -> bool {
        let parent = self.nodes.parent_id(declarator);
        let (AstKind::VariableDeclaration(declaration), AstKind::Program(program)) =
            (self.nodes.kind(parent), self.nodes.parent_kind(parent))
        else {
            return false;
        };
        let span = self.nodes.kind(declarator).span();
        self.inert_declaration(declaration, Some(span), 0)
            && program
                .body
                .iter()
                .take_while(|statement| statement.span() != declaration.span)
                .all(|statement| self.inert_statement(statement, 0))
    }

    /// Whether running a statement runs no code: see `inert`.
    fn inert_statement(&self, statement: &'a Statement<'a>, depth: usize) -> bool {
        match statement {
            Statement::FunctionDeclaration(_) | Statement::EmptyStatement(_) => true,
            Statement::VariableDeclaration(declaration) => {
                self.inert_declaration(declaration, None, depth)
            }
            _ => false,
        }
    }

    /// Whether a declaration's declarators, those before `until` when it is
    /// given, bind names to `inert` values.
    fn inert_declaration(
        &self,
        declaration: &'a VariableDeclaration<'a>,
        until: Option<Span>,
        depth: usize,
    ) -> bool {
        matches!(
            declaration.kind,
            VariableDeclarationKind::Var
                | VariableDeclarationKind::Let
                | VariableDeclarationKind::Const
        ) && declaration
            .declarations
            .iter()
            .take_while(|declarator| Some(declarator.span) != until)
            .all(|declarator| {
                matches!(declarator.id, BindingPattern::BindingIdentifier(_))
                    && declarator
                        .init
                        .as_ref()
                        .is_none_or(|init| self.inert(init, depth))
            })
    }

    /// Whether evaluating an expression runs no code but reading variables,
    /// `Object`, `this` and their fields: a function or literal, a choice
    /// between such values, or a call made at once to a function that takes
    /// no arguments and only declares such values and returns one.
    fn inert(&self, expression: &'a Expression<'a>, depth: usize) -> bool {
        if depth > MAX_LOCATION_DEPTH {
            return false;
        }
        match expression.get_inner_expression() {
            Expression::FunctionExpression(_)
            | Expression::ArrowFunctionExpression(_)
            | Expression::StringLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::ThisExpression(_) => true,
            Expression::Identifier(identifier) => {
                self.resolved(identifier).is_some()
                    || matches!(identifier.name.as_str(), "Object" | "undefined")
            }
            Expression::StaticMemberExpression(member) => {
                match member.object.get_inner_expression() {
                    Expression::ThisExpression(_) => true,
                    Expression::Identifier(object) => {
                        object.name.as_str() == "Object" && self.resolved(object).is_none()
                    }
                    _ => false,
                }
            }
            Expression::LogicalExpression(logical) => {
                self.inert(&logical.left, depth + 1) && self.inert(&logical.right, depth + 1)
            }
            Expression::ConditionalExpression(conditional) => {
                self.inert(&conditional.test, depth + 1)
                    && self.inert(&conditional.consequent, depth + 1)
                    && self.inert(&conditional.alternate, depth + 1)
            }
            Expression::CallExpression(call) => {
                call.arguments.is_empty()
                    && !call.optional
                    && matches!(call.callee.get_inner_expression(), Expression::FunctionExpression(function)
                    if !function.r#async && !function.generator
                        && function.body.as_ref().is_some_and(|body| body.statements.iter().all(|statement| match statement {
                            Statement::ReturnStatement(statement) => statement
                                .argument
                                .as_ref()
                                .is_none_or(|argument| self.inert(argument, depth + 1)),
                            statement => self.inert_statement(statement, depth + 1),
                        })))
            }
            _ => false,
        }
    }

    /// Runs statements, adding what they may return to `returned`; `false`
    /// when they always return.
    fn statements(
        &mut self,
        statements: &'a [Statement<'a>],
        returned: &mut Vec<Copied<'a>>,
    ) -> Option<bool> {
        for statement in statements {
            if !self.statement(statement, returned)? {
                return Some(false);
            }
        }
        Some(true)
    }

    fn statement(
        &mut self,
        statement: &'a Statement<'a>,
        returned: &mut Vec<Copied<'a>>,
    ) -> Option<bool> {
        self.step()?;
        match statement {
            Statement::BlockStatement(block) => self.statements(&block.body, returned),
            Statement::EmptyStatement(_) | Statement::FunctionDeclaration(_) => Some(true),
            Statement::VariableDeclaration(declaration) => {
                self.declare(declaration)?;
                Some(true)
            }
            Statement::ExpressionStatement(statement) => {
                self.effect(&statement.expression)?;
                Some(true)
            }
            Statement::ReturnStatement(statement) => {
                let values = match &statement.argument {
                    Some(argument) => self.expression(argument)?,
                    None => vec![Copied::Undefined],
                };
                union(returned, values);
                Some(false)
            }
            Statement::IfStatement(statement) => {
                let decided = self.test(&statement.test)?;
                let before = self.locals.clone();
                let mut paths = Vec::new();
                if decided != Some(false) {
                    if self.statement(&statement.consequent, returned)? {
                        paths.push(self.locals.clone());
                    }
                    self.locals = before.clone();
                }
                if decided != Some(true) {
                    let continues = match &statement.alternate {
                        Some(alternate) => self.statement(alternate, returned)?,
                        None => true,
                    };
                    if continues {
                        paths.push(self.locals.clone());
                    }
                }
                let mut joined: Locals<'a> = HashMap::new();
                for path in &paths {
                    for symbol in path.keys() {
                        joined.entry(*symbol).or_default();
                    }
                }
                for (symbol, values) in &mut joined {
                    for path in &paths {
                        // A variable a path has not assigned is undefined.
                        match path.get(symbol) {
                            Some(held) => union(values, held.iter().copied()),
                            None => union(values, [Copied::Undefined]),
                        }
                    }
                }
                self.locals = joined;
                Some(!paths.is_empty())
            }
            Statement::ForInStatement(statement) => {
                let objects = self.expression(&statement.right)?;
                if !objects
                    .iter()
                    .all(|object| matches!(object, Copied::Module | Copied::Object(_)))
                {
                    return None;
                }
                let ForStatementLeft::VariableDeclaration(declaration) = &statement.left else {
                    return None;
                };
                let [declarator] = declaration.declarations.as_slice() else {
                    return None;
                };
                let (BindingPattern::BindingIdentifier(binding), None) =
                    (&declarator.id, &declarator.init)
                else {
                    return None;
                };
                let symbol = binding.symbol_id.get()?;
                let mut after = self
                    .locals
                    .get(&symbol)
                    .cloned()
                    .unwrap_or_else(|| vec![Copied::Undefined]);
                let key = self.key();
                self.locals.insert(symbol, vec![key]);
                self.repeat(&statement.body, None, returned)?;
                // After the loop it holds the last key, or what it held.
                union(&mut after, [self.key()]);
                self.locals.insert(symbol, after);
                Some(true)
            }
            Statement::ForStatement(statement) => {
                match &statement.init {
                    Some(ForStatementInit::VariableDeclaration(declaration)) => {
                        self.declare(declaration)?;
                    }
                    Some(init) => self.effect(init.as_expression()?)?,
                    None => {}
                }
                if let Some(test) = &statement.test {
                    self.test(test)?;
                }
                self.repeat(&statement.body, statement.update.as_ref(), returned)?;
                Some(true)
            }
            _ => None,
        }
    }

    /// Runs a loop's body and update once, standing for any number of
    /// iterations: they must leave the running function's variables as they
    /// found them.
    fn repeat(
        &mut self,
        body: &'a Statement<'a>,
        update: Option<&'a Expression<'a>>,
        returned: &mut Vec<Copied<'a>>,
    ) -> Option<()> {
        let before = self.locals.clone();
        if self.statement(body, returned)? {
            if let Some(update) = update {
                self.effect(update)?;
            }
            if !same_locals(&before, &self.locals) {
                return None;
            }
        }
        self.locals = before;
        Some(())
    }

    fn declare(&mut self, declaration: &'a VariableDeclaration<'a>) -> Option<()> {
        if !matches!(
            declaration.kind,
            VariableDeclarationKind::Var
                | VariableDeclarationKind::Let
                | VariableDeclarationKind::Const
        ) {
            return None;
        }
        for declarator in &declaration.declarations {
            let BindingPattern::BindingIdentifier(binding) = &declarator.id else {
                return None;
            };
            let symbol = binding.symbol_id.get()?;
            let values = match &declarator.init {
                Some(init) => self.expression(init)?,
                // Declaring a `var` again keeps its value.
                None => self
                    .locals
                    .get(&symbol)
                    .cloned()
                    .unwrap_or_else(|| vec![Copied::Undefined]),
            };
            self.locals.insert(symbol, values);
        }
        Some(())
    }

    /// Runs a test, deciding it when it compares with `undefined` a value
    /// that always or never is.
    fn test(&mut self, test: &'a Expression<'a>) -> Option<Option<bool>> {
        self.expression(test)?;
        let Expression::BinaryExpression(binary) = test.get_inner_expression() else {
            return Some(None);
        };
        let equal = match binary.operator {
            BinaryOperator::StrictEquality => true,
            BinaryOperator::StrictInequality => false,
            _ => return Some(None),
        };
        let compared = if self.undefined(&binary.right) {
            &binary.left
        } else if self.undefined(&binary.left) {
            &binary.right
        } else {
            return Some(None);
        };
        let values = self.expression(compared)?;
        Some(if values.is_empty() {
            None
        } else if values.iter().all(|value| *value == Copied::Undefined) {
            Some(equal)
        } else if !values.iter().any(maybe_undefined) {
            Some(!equal)
        } else {
            None
        })
    }

    fn undefined(&self, expression: &'a Expression<'a>) -> bool {
        match expression.get_inner_expression() {
            Expression::Identifier(identifier) => {
                identifier.name.as_str() == "undefined" && self.resolved(identifier).is_none()
            }
            Expression::UnaryExpression(unary) => {
                unary.operator == UnaryOperator::Void
                    && matches!(
                        unary.argument.get_inner_expression(),
                        Expression::NumericLiteral(_)
                    )
            }
            _ => false,
        }
    }

    /// Runs an expression for its effect: an assignment, an update of a
    /// number, or any expression `expression` evaluates.
    fn effect(&mut self, expression: &'a Expression<'a>) -> Option<()> {
        match expression.get_inner_expression() {
            Expression::AssignmentExpression(assignment)
                if assignment.operator == AssignmentOperator::Assign =>
            {
                self.assign(assignment)
            }
            Expression::UpdateExpression(update) => {
                let SimpleAssignmentTarget::AssignmentTargetIdentifier(target) = &update.argument
                else {
                    return None;
                };
                let symbol = self.resolved(target)?;
                (self.local(symbol)
                    && self.locals.get(&symbol).is_some_and(|values| {
                        values.iter().all(|value| *value == Copied::Primitive)
                    }))
                .then_some(())
            }
            expression => self.expression(expression).map(drop),
        }
    }

    fn assign(&mut self, assignment: &'a AssignmentExpression<'a>) -> Option<()> {
        let (objects, keys) = match &assignment.left {
            AssignmentTarget::AssignmentTargetIdentifier(target) => {
                let symbol = self.resolved(target)?;
                let values = self.expression(&assignment.right)?;
                if self.local(symbol) {
                    self.locals.insert(symbol, values);
                    return Some(());
                }
                // `variable` reads a variable outside the running function
                // through every assignment, but one may carry the module
                // or a copy of it out of the helper.
                return values
                    .iter()
                    .all(|value| match value {
                        Copied::Function(function, _) => self.closes_over_nothing(*function),
                        Copied::Reflection(_) => true,
                        value => primitive(value),
                    })
                    .then_some(());
            }
            AssignmentTarget::StaticMemberExpression(member) => (
                self.expression(&member.object)?,
                vec![Copied::Literal(member.property.name.as_str())],
            ),
            AssignmentTarget::ComputedMemberExpression(member) => {
                let objects = self.expression(&member.object)?;
                (objects, self.expression(&member.expression)?)
            }
            _ => return None,
        };
        let values = self.expression(&assignment.right)?;
        self.store(&objects, keys, values)
    }

    fn store(
        &mut self,
        objects: &[Copied<'a>],
        keys: Vec<Copied<'a>>,
        values: Vec<Copied<'a>>,
    ) -> Option<()> {
        if !keys.iter().all(primitive) {
            return None;
        }
        for object in objects {
            let Copied::Object(object) = object else {
                return None;
            };
            self.writes.push((*object, keys.clone(), values.clone()));
        }
        Some(())
    }

    /// What reading `keys` of `objects` may give. A primitive read from the
    /// module's names or a created object is told apart from every other.
    fn read(&mut self, objects: &[Copied<'a>], keys: &[Copied<'a>]) -> Option<Vec<Copied<'a>>> {
        if !keys.iter().all(primitive) {
            return None;
        }
        let name = match keys {
            [Copied::Literal(name)] => Some(*name),
            _ => None,
        };
        let mut values = Vec::new();
        let mut key = false;
        for object in objects {
            match object {
                Copied::Module => union(
                    &mut values,
                    keys.iter().map(|key| match key {
                        Copied::Key(key) => Copied::Field(Some(*key)),
                        _ => Copied::Field(None),
                    }),
                ),
                Copied::Field(_) | Copied::Descriptor(_) => {
                    union(&mut values, [Copied::Field(None)])
                }
                Copied::Names => key = true,
                // The primitives it holds, and the `undefined` of a field it
                // lacks, are told apart as a key.
                Copied::Object(object) => {
                    key = true;
                    union(
                        &mut values,
                        self.writes
                            .iter()
                            .filter(|(target, _, _)| target == object)
                            .flat_map(|(_, _, held)| held.iter().copied())
                            .filter(|value| !primitive(value)),
                    );
                }
                Copied::Reflection(reflection) => {
                    union(&mut values, [Copied::Reflection(reflection.member(name))]);
                }
                Copied::Key(_) | Copied::Literal(_) | Copied::Primitive => {
                    union(&mut values, [Copied::Primitive, Copied::Undefined]);
                }
                // Reading a field of `undefined` throws.
                Copied::Undefined => {}
                Copied::Function(..) => return None,
            }
        }
        if key {
            let key = self.key();
            values.push(key);
        }
        Some(values)
    }

    fn identifier(&mut self, identifier: &'a IdentifierReference<'a>) -> Option<Vec<Copied<'a>>> {
        let Some(symbol) = self.resolved(identifier) else {
            return match identifier.name.as_str() {
                "undefined" => Some(vec![Copied::Undefined]),
                "Object" => Some(vec![Copied::Reflection(Reflection::Object)]),
                _ => None,
            };
        };
        if let Some(values) = self.locals.get(&symbol) {
            return Some(values.clone());
        }
        if self.local(symbol) {
            // Declared but not yet assigned.
            let declaration = self.scoping.symbol_declaration(symbol);
            return Some(vec![match self.nodes.kind(declaration) {
                AstKind::Function(_) => Copied::Function(declaration, self.invocation),
                _ => Copied::Undefined,
            }]);
        }
        self.variable(symbol)
    }

    fn expression(&mut self, expression: &'a Expression<'a>) -> Option<Vec<Copied<'a>>> {
        self.step()?;
        Some(match expression.get_inner_expression() {
            Expression::StringLiteral(literal) => vec![Copied::Literal(literal.value.as_str()?)],
            Expression::NumericLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_) => vec![Copied::Primitive],
            Expression::Identifier(identifier) => self.identifier(identifier)?,
            Expression::FunctionExpression(function) => {
                vec![Copied::Function(function.node_id.get(), self.invocation)]
            }
            Expression::ArrowFunctionExpression(function) => {
                vec![Copied::Function(function.node_id.get(), self.invocation)]
            }
            Expression::ArrayExpression(array) if array.elements.is_empty() => {
                vec![Copied::Object(array.node_id.get())]
            }
            Expression::ObjectExpression(object) => {
                let id = object.node_id.get();
                for property in &object.properties {
                    let ObjectPropertyKind::ObjectProperty(property) = property else {
                        return None;
                    };
                    if property.key.is_computed() {
                        return None;
                    }
                    let key = key_name(&property.key)?;
                    let values = self.expression(&property.value)?;
                    self.writes.push((id, vec![Copied::Literal(key)], values));
                }
                vec![Copied::Object(id)]
            }
            Expression::StaticMemberExpression(member) => {
                let objects = self.expression(&member.object)?;
                self.read(&objects, &[Copied::Literal(member.property.name.as_str())])?
            }
            Expression::ComputedMemberExpression(member) => {
                let objects = self.expression(&member.object)?;
                let keys = self.expression(&member.expression)?;
                self.read(&objects, &keys)?
            }
            Expression::CallExpression(call) => {
                if call.optional {
                    return None;
                }
                let callees = self.expression(&call.callee)?;
                let mut arguments = Vec::new();
                for argument in &call.arguments {
                    arguments.push(self.expression(argument.as_expression()?)?);
                }
                let mut values = Vec::new();
                for callee in callees {
                    let held = match callee {
                        Copied::Function(function, _) => self.call(function, &arguments)?,
                        Copied::Reflection(reflection) => self.reflect(reflection, &arguments)?,
                        _ => return None,
                    };
                    union(&mut values, held);
                }
                values
            }
            Expression::ConditionalExpression(conditional) => {
                self.test(&conditional.test)?;
                let mut values = self.expression(&conditional.consequent)?;
                union(&mut values, self.expression(&conditional.alternate)?);
                values
            }
            Expression::LogicalExpression(logical) => {
                let mut values = self.expression(&logical.left)?;
                union(&mut values, self.expression(&logical.right)?);
                values
            }
            Expression::UnaryExpression(unary) => {
                let operand = self.expression(&unary.argument)?;
                match unary.operator {
                    UnaryOperator::LogicalNot | UnaryOperator::Typeof => vec![Copied::Primitive],
                    UnaryOperator::Void => vec![Copied::Undefined],
                    UnaryOperator::Delete => return None,
                    _ if operand.iter().all(primitive) => vec![Copied::Primitive],
                    _ => return None,
                }
            }
            Expression::BinaryExpression(binary) => {
                let left = self.expression(&binary.left)?;
                let right = self.expression(&binary.right)?;
                let nullish = |operand: &Expression| {
                    matches!(operand.get_inner_expression(), Expression::NullLiteral(_))
                        || self.undefined(operand)
                };
                // Other comparisons and arithmetic may convert an object by
                // calling its methods.
                let converts_nothing = match binary.operator {
                    BinaryOperator::StrictEquality | BinaryOperator::StrictInequality => true,
                    BinaryOperator::Equality | BinaryOperator::Inequality => {
                        nullish(&binary.left)
                            || nullish(&binary.right)
                            || left.iter().chain(&right).all(primitive)
                    }
                    BinaryOperator::In => left.iter().all(primitive),
                    BinaryOperator::Instanceof => false,
                    _ => left.iter().chain(&right).all(primitive),
                };
                if !converts_nothing {
                    return None;
                }
                vec![Copied::Primitive]
            }
            _ => return None,
        })
    }

    fn reflect(
        &mut self,
        reflection: Reflection,
        arguments: &[Vec<Copied<'a>>],
    ) -> Option<Vec<Copied<'a>>> {
        let undefined = vec![Copied::Undefined];
        let argument = |index: usize| arguments.get(index).unwrap_or(&undefined).as_slice();
        let module = |values: &[Copied]| {
            !values.is_empty() && values.iter().all(|value| *value == Copied::Module)
        };
        match reflection {
            Reflection::OwnNames if module(argument(0)) => Some(vec![Copied::Names]),
            Reflection::OwnDescriptor if module(argument(0)) => match argument(1) {
                [Copied::Key(key)] => Some(vec![Copied::Descriptor(*key), Copied::Undefined]),
                _ => None,
            },
            Reflection::HasOwn if argument(1).iter().all(primitive) => {
                Some(vec![Copied::Primitive])
            }
            Reflection::DefineProperty => {
                self.define(argument(0), argument(1), argument(2))?;
                Some(argument(0).to_vec())
            }
            _ => None,
        }
    }

    /// Records what `Object.defineProperty` defines each key as on each
    /// object: the field a descriptor of the module holds, or the value or
    /// getter result a created descriptor gives.
    fn define(
        &mut self,
        objects: &[Copied<'a>],
        keys: &[Copied<'a>],
        descriptors: &[Copied<'a>],
    ) -> Option<()> {
        let mut values = Vec::new();
        for descriptor in descriptors {
            match descriptor {
                Copied::Descriptor(key) => union(&mut values, [Copied::Field(Some(*key))]),
                // Defining with no descriptor throws.
                Copied::Undefined => {}
                Copied::Object(descriptor) => {
                    let fields: Vec<_> = self
                        .writes
                        .iter()
                        .filter(|(target, _, _)| target == descriptor)
                        .map(|(_, names, held)| (names.clone(), held.clone()))
                        .collect();
                    for (names, held) in fields {
                        match names.as_slice() {
                            [Copied::Literal("enumerable" | "configurable" | "writable")] => {}
                            [Copied::Literal("value")] => union(&mut values, held),
                            [Copied::Literal("get")] => {
                                for getter in held {
                                    let Copied::Function(getter, invocation) = getter else {
                                        return None;
                                    };
                                    if invocation != self.invocation {
                                        return None;
                                    }
                                    let value = self.getter(getter)?;
                                    union(&mut values, value);
                                }
                            }
                            _ => return None,
                        }
                    }
                }
                _ => return None,
            }
        }
        self.store(objects, keys.to_vec(), values)
    }

    /// What a getter the running call created returns: one without
    /// parameters that returns what it computes from parameters of the
    /// running function nothing reassigns, which it reads as they are now.
    fn getter(&mut self, getter: NodeId) -> Option<Vec<Copied<'a>>> {
        let returned = match self.nodes.kind(getter) {
            AstKind::Function(function)
                if !function.r#async
                    && !function.generator
                    && function.params.items.is_empty()
                    && function.params.rest.is_none() =>
            {
                match function.body.as_ref()?.statements.as_slice() {
                    [Statement::ReturnStatement(statement)] => statement.argument.as_ref()?,
                    _ => return None,
                }
            }
            AstKind::ArrowFunctionExpression(arrow)
                if !arrow.r#async
                    && arrow.params.items.is_empty()
                    && arrow.params.rest.is_none() =>
            {
                arrow.body.as_expression()?
            }
            _ => return None,
        };
        let span = self.nodes.kind(getter).span();
        let reads_parameters = self
            .nodes
            .iter()
            .skip(getter.index())
            .take_while(|node| contains(span, node.kind().span()))
            .all(|node| match node.kind() {
                AstKind::ThisExpression(_) => false,
                AstKind::IdentifierReference(reference) => {
                    self.resolved(reference).is_some_and(|symbol| {
                        self.local(symbol)
                            && matches!(
                                self.nodes.kind(self.scoping.symbol_declaration(symbol)),
                                AstKind::FormalParameter(_)
                            )
                            && !self
                                .scoping
                                .get_resolved_references(symbol)
                                .any(|reference| reference.is_write())
                    })
                }
                _ => true,
            });
        if !reads_parameters {
            return None;
        }
        self.expression(returned)
    }
}

struct Analysis<'s, 'a> {
    nodes: &'s AstNodes<'a>,
    scoping: &'s Scoping,
    context: &'s SourceContext,
    /// Identifier references and bindings by source position.
    identifiers: Vec<(u32, u32, NodeId)>,
    /// `this` expressions by source position.
    receivers: Vec<(u32, NodeId)>,
    /// Functions a call reaches through the symbol it names; a class's is
    /// its constructor.
    functions: HashMap<SymbolId, Vec<NodeId>>,
    /// Functions a method call reaches, by name and owner.
    methods: HashMap<&'a str, Vec<(Owner<'a>, NodeId)>>,
    /// Member expressions, destructured properties and undeclared names by
    /// the field they name.
    members: HashMap<&'a str, Vec<NodeId>>,
    /// Member expressions through a key this analysis cannot name.
    unnamed_members: Vec<NodeId>,
    /// Getters and setters, which the language calls without naming them.
    accessors: HashSet<NodeId>,
    /// Getters and setters by the field they define and the object they
    /// define it on.
    getters: HashMap<Option<&'a str>, Vec<(Owner<'a>, NodeId)>>,
    stores: HashMap<&'a str, Vec<Store<'a>>>,
    /// Fields that storing calls, prototype changes or computed writes may
    /// have replaced, by owner; a field without a name is any field.
    redefined: HashSet<(Owner<'a>, Option<&'a str>)>,
    /// Property names this file defines on any object.
    defined: HashSet<&'a str>,
    /// Property names object literals and classes define.
    literal_names: HashSet<&'a str>,
    /// Location names this file may rebind, which then no longer evaluate
    /// to the location: `__dirname`, `__filename` or `import.meta`.
    rebound: HashSet<&'static str>,
    /// Globals under which this file may store an existing object, so that
    /// a read through one may reach another global's fields; with a key
    /// this analysis cannot name, any global.
    inexact_globals: HashSet<&'a str>,
    every_global_inexact: bool,
    tainted_nodes: HashSet<NodeId>,
    tainted_symbols: HashSet<SymbolId>,
    tainted_fields: HashSet<(Owner<'a>, Option<&'a str>)>,
    regexp_exposed: bool,
    /// Spans of tainted nodes, sorted, for containment queries.
    tainted_spans: Vec<(u32, u32)>,
    /// Spans of code only a Windows runner reaches: see
    /// `windows_only_spans`.
    windows_only: Vec<(u32, u32)>,
    values: RefCell<HashMap<SymbolId, String>>,
    field_values: RefCell<HashMap<(Owner<'a>, &'a str), String>>,
    words: RefCell<HashMap<SymbolId, Vec<String>>>,
    arguments: RefCell<HashMap<NodeId, Option<Vec<Option<&'a Expression<'a>>>>>>,
    /// Located values the action's other files pass to parameters here,
    /// and the words of located arrays they pass.
    external: HashMap<SymbolId, Vec<String>>,
    external_words: HashMap<SymbolId, Vec<Vec<String>>>,
    /// Symbols a location reaches from within this file.
    in_file_tainted: HashSet<SymbolId>,
    /// Calls into exports this file takes from another module.
    forwarded: Vec<ModuleEntry>,
    /// Located values in this file may escape through an unresolved use.
    escaped_locations: bool,
    /// Interop helpers by the symbol naming them, and whether they copy a
    /// module: see `ModuleCopy`.
    module_copies: RefCell<HashMap<SymbolId, bool>>,
    execution_aliases: RefCell<ExecutionAliases<'a>>,
    /// Recognizes interop wrappers: see `LoaderGuard::wrapper`.
    guard: LoaderGuard<'s, 'a>,
}

/// The execution function each variable holds: see
/// `Analysis::execution_alias`.
type ExecutionAliases<'a> = HashMap<SymbolId, Option<(Option<&'a Expression<'a>>, &'a str)>>;

fn contains(outer: Span, inner: Span) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

/// The object and static property name of a member expression.
fn member_property<'a>(kind: AstKind<'a>) -> Option<(&'a Expression<'a>, &'a str)> {
    match kind {
        AstKind::StaticMemberExpression(member) => {
            Some((&member.object, member.property.name.as_str()))
        }
        AstKind::ComputedMemberExpression(member) => match &member.expression {
            Expression::StringLiteral(key) => key.value.as_str().map(|key| (&member.object, key)),
            _ => None,
        },
        AstKind::PrivateFieldExpression(member) => {
            Some((&member.object, member.field.name.as_str()))
        }
        _ => None,
    }
}

/// The function a call runs through `call`, which receives the arguments
/// after the first.
fn through_call<'a>(call: &'a CallExpression<'a>) -> Option<&'a Expression<'a>> {
    match expression_property(inner(&call.callee)) {
        Some((function, "call")) => Some(function),
        _ => None,
    }
}

pub(crate) fn expression_property<'a>(
    expression: &'a Expression<'a>,
) -> Option<(&'a Expression<'a>, &'a str)> {
    match expression {
        Expression::StaticMemberExpression(member) => {
            Some((&member.object, member.property.name.as_str()))
        }
        Expression::ComputedMemberExpression(member) => match &member.expression {
            Expression::StringLiteral(key) => key.value.as_str().map(|key| (&member.object, key)),
            _ => None,
        },
        Expression::PrivateFieldExpression(member) => {
            Some((&member.object, member.field.name.as_str()))
        }
        _ => None,
    }
}

impl ModuleLoads {
    /// Records a load by its specifier, or an unknown one.
    fn add(&mut self, specifier: Option<&str>) {
        match specifier {
            Some(specifier) if is_relative_specifier(specifier) => {
                if !self.specifiers.iter().any(|known| known == specifier) {
                    self.specifiers.push(specifier.to_string());
                }
            }
            Some(specifier)
                if !specifier.contains(':')
                    && !NODE_BUILTINS.contains(&builtin_root(specifier))
                    && !self.packages.iter().any(|known| known == specifier) =>
            {
                self.packages.push(specifier.to_string());
            }
            Some(_) => {}
            None => self.complete = false,
        }
    }

    /// Records the literal code a call to a global runs from its arguments.
    fn evaluate(&mut self, name: Option<&str>, arguments: &[Argument]) {
        let code = match name {
            Some("eval" | "setTimeout" | "setInterval") => arguments.first(),
            Some("Function") => arguments.last(),
            _ => None,
        };
        if let Some(code) = code
            .and_then(Argument::as_expression)
            .and_then(literal_text)
        {
            self.evaluated.push(code.to_string());
        }
    }
}

/// Whether a callee is spelled `require`, whatever object or scope it comes
/// from: a loader handed to a function keeps its name.
fn named_require(callee: &Expression) -> bool {
    match callee.get_inner_expression() {
        Expression::Identifier(identifier) => identifier.name.as_str() == "require",
        Expression::StaticMemberExpression(member) => member.property.name.as_str() == "require",
        _ => false,
    }
}

/// The text before and after the parameter in what a bundler's file name
/// function returns, such as `"" + id + ".index.js"`.
fn chunk_file_name(function: &Expression) -> Option<(String, String)> {
    let (parameters, returned) = match function.get_inner_expression() {
        Expression::ArrowFunctionExpression(arrow) => (
            &arrow.params,
            match arrow.body.as_expression() {
                Some(expression) => expression,
                None => only_returned(arrow.body.as_function_body()?)?,
            },
        ),
        Expression::FunctionExpression(function) => {
            (&function.params, only_returned(function.body.as_ref()?)?)
        }
        _ => return None,
    };
    let [parameter] = parameters.items.as_slice() else {
        return None;
    };
    let BindingPattern::BindingIdentifier(parameter) = &parameter.pattern else {
        return None;
    };
    let mut text = [String::new(), String::new()];
    let mut parameters = 0;
    let mut pending = vec![returned];
    while let Some(part) = pending.pop() {
        match part.get_inner_expression() {
            Expression::BinaryExpression(joined) if joined.operator == BinaryOperator::Addition => {
                pending.extend([&joined.right, &joined.left]);
            }
            Expression::Identifier(identifier) if identifier.name == parameter.name => {
                parameters += 1;
            }
            part => text.get_mut(parameters)?.push_str(literal_text(part)?),
        }
    }
    let [prefix, suffix] = text;
    (parameters == 1).then_some((prefix, suffix))
}

/// What a function returns when that is all it does.
fn only_returned<'a>(body: &'a FunctionBody<'a>) -> Option<&'a Expression<'a>> {
    match body.statements.as_slice() {
        [Statement::ReturnStatement(statement)] => statement.argument.as_ref(),
        _ => None,
    }
}

/// The name a key is written as, with or without brackets: a caller that
/// treats a computed key differently tests for one itself.
pub(crate) fn key_name<'a>(key: &'a PropertyKey<'a>) -> Option<&'a str> {
    match key {
        PropertyKey::StaticIdentifier(name) => Some(name.name.as_str()),
        PropertyKey::PrivateIdentifier(name) => Some(name.name.as_str()),
        PropertyKey::StaticStringLiteral(name) | PropertyKey::StringLiteral(name) => {
            name.value.as_str()
        }
        PropertyKey::StaticNumericLiteral(number) | PropertyKey::NumericLiteral(number) => {
            numeric_name(number)
        }
        _ => None,
    }
}

/// The property name a number literal is, when it is written as one, as
/// bundlers key their modules.
fn numeric_name<'a>(number: &NumericLiteral<'a>) -> Option<&'a str> {
    number.raw.map(|raw| raw.as_str()).filter(|raw| {
        raw.bytes().all(|byte| byte.is_ascii_digit()) && (*raw == "0" || !raw.starts_with('0'))
    })
}

/// An expression without parentheses, type assertions, `await` or `(0, f)`
/// indirection.
pub(crate) fn inner<'a>(expression: &'a Expression<'a>) -> &'a Expression<'a> {
    let mut current = expression.get_inner_expression();
    loop {
        current = match current {
            Expression::SequenceExpression(sequence) => match sequence.expressions.last() {
                Some(last) => last.get_inner_expression(),
                None => return current,
            },
            Expression::AwaitExpression(awaited) => awaited.argument.get_inner_expression(),
            _ => return current,
        };
    }
}

/// Whether an expression creates an array or object, whose contents later
/// code may change.
fn is_container(expression: &Expression) -> bool {
    matches!(
        inner(expression),
        Expression::ArrayExpression(_) | Expression::ObjectExpression(_)
    )
}

/// Whether an expression is a literal primitive or `undefined`.
fn is_primitive(expression: &Expression) -> bool {
    match inner(expression) {
        Expression::NullLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::StringLiteral(_) => true,
        Expression::UnaryExpression(unary) => unary.operator == UnaryOperator::Void,
        Expression::Identifier(identifier) => identifier.name.as_str() == "undefined",
        _ => false,
    }
}

/// Whether an expression creates a value that holds no existing object: a
/// primitive, a function or class, or a literal object or array of such
/// values.
fn is_fresh(expression: &Expression) -> bool {
    is_fresh_within(expression, 0)
}

fn is_fresh_within(expression: &Expression, depth: usize) -> bool {
    if depth > MAX_LOCATION_DEPTH {
        return false;
    }
    match expression.get_inner_expression() {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_)
        | Expression::BinaryExpression(_)
        | Expression::UnaryExpression(_)
        | Expression::UpdateExpression(_)
        | Expression::FunctionExpression(_)
        | Expression::ArrowFunctionExpression(_)
        | Expression::ClassExpression(_)
        | Expression::TemplateLiteral(_) => true,
        Expression::ObjectExpression(object) => {
            object.properties.iter().all(|property| match property {
                ObjectPropertyKind::ObjectProperty(property) => {
                    is_fresh_within(&property.value, depth + 1)
                }
                // A method is a function one level down.
                ObjectPropertyKind::MethodProperty(method) => {
                    method.kind == ObjectMethodKind::Method && depth < MAX_LOCATION_DEPTH
                }
                ObjectPropertyKind::SpreadProperty(_) => false,
            })
        }
        Expression::ArrayExpression(array) => array.elements.iter().all(|element| {
            element
                .as_expression()
                .is_some_and(|element| is_fresh_within(element, depth + 1))
        }),
        _ => false,
    }
}

impl<'s, 'a> Analysis<'s, 'a> {
    fn new(nodes: &'s AstNodes<'a>, scoping: &'s Scoping, context: &'s SourceContext) -> Self {
        let mut analysis = Self {
            nodes,
            scoping,
            context,
            identifiers: Vec::new(),
            receivers: Vec::new(),
            functions: HashMap::new(),
            methods: HashMap::new(),
            members: HashMap::new(),
            unnamed_members: Vec::new(),
            accessors: HashSet::new(),
            getters: HashMap::new(),
            stores: HashMap::new(),
            redefined: HashSet::new(),
            defined: HashSet::new(),
            literal_names: HashSet::new(),
            rebound: HashSet::new(),
            inexact_globals: HashSet::new(),
            every_global_inexact: false,
            tainted_nodes: HashSet::new(),
            tainted_symbols: HashSet::new(),
            tainted_fields: HashSet::new(),
            regexp_exposed: false,
            tainted_spans: Vec::new(),
            windows_only: Vec::new(),
            values: RefCell::default(),
            field_values: RefCell::default(),
            words: RefCell::default(),
            arguments: RefCell::default(),
            external: HashMap::new(),
            external_words: HashMap::new(),
            in_file_tainted: HashSet::new(),
            forwarded: Vec::new(),
            escaped_locations: false,
            module_copies: RefCell::default(),
            execution_aliases: RefCell::default(),
            guard: LoaderGuard::new(nodes, scoping),
        };
        analysis.index();
        analysis.windows_only = analysis.windows_only_spans();
        analysis.regexp_exposed = analysis.exposes_regexp();
        analysis.trace();
        analysis.bind_calls();
        analysis
    }

    fn span(&self, node: NodeId) -> Span {
        self.nodes.kind(node).span()
    }

    fn resolved(&self, reference: &IdentifierReference) -> Option<SymbolId> {
        reference
            .reference_id
            .get()
            .and_then(|reference| self.scoping.get_reference(reference).symbol_id())
    }

    fn is_global(&self, expression: &Expression, name: &str) -> bool {
        matches!(expression.get_inner_expression(), Expression::Identifier(identifier)
            if identifier.name.as_str() == name && self.resolved(identifier).is_none())
    }

    fn index(&mut self) {
        let mut callables = Vec::new();
        let mut stores: Vec<(&'a str, Store<'a>)> = Vec::new();
        for node in self.nodes.iter() {
            let id = node.id();
            match node.kind() {
                AstKind::IdentifierReference(reference) => {
                    self.identifiers
                        .push((reference.span.start, reference.span.end, id));
                    // An undeclared name is a field of the global object.
                    if self.resolved(reference).is_none() {
                        self.members
                            .entry(reference.name.as_str())
                            .or_default()
                            .push(id);
                        let written = reference.reference_id.get().is_some_and(|reference| {
                            self.scoping.get_reference(reference).is_write()
                        });
                        let fresh = matches!(self.nodes.parent_kind(id), AstKind::AssignmentExpression(assignment)
                            if assignment.operator == AssignmentOperator::Assign
                                && is_fresh(&assignment.right));
                        if written && !fresh {
                            self.inexact_globals.insert(reference.name.as_str());
                        }
                        if written {
                            self.rebind(reference.name.as_str());
                        }
                    }
                }
                AstKind::ImportMeta(_) => {
                    let written = matches!(self.nodes.parent_kind(id),
                        AstKind::StaticMemberExpression(_) | AstKind::ComputedMemberExpression(_)
                            if self.store_of(self.nodes.parent_id(id)).is_some());
                    if written || !self.names_further_field(id) {
                        self.rebind("import.meta");
                    }
                }
                AstKind::BindingIdentifier(binding) => {
                    self.identifiers
                        .push((binding.span.start, binding.span.end, id));
                }
                AstKind::ThisExpression(this) => self.receivers.push((this.span.start, id)),
                AstKind::Function(_) | AstKind::ArrowFunctionExpression(_) => {
                    if !matches!(self.nodes.parent_kind(id), AstKind::MethodDefinition(method)
                        if method.kind == MethodDefinitionKind::Constructor)
                    {
                        callables.push((id, id));
                    }
                    let accessor = match self.nodes.parent_kind(id) {
                        AstKind::MethodDefinition(method)
                            if matches!(
                                method.kind,
                                MethodDefinitionKind::Get | MethodDefinitionKind::Set
                            ) =>
                        {
                            Some((self.class_owner_of(id), key_name(&method.key)))
                        }
                        AstKind::ObjectMethodProperty(method)
                            if method.kind != ObjectMethodKind::Method =>
                        {
                            let literal = self.nodes.parent_id(self.nodes.parent_id(id));
                            Some((self.object_owner(literal), key_name(&method.key)))
                        }
                        _ => None,
                    };
                    if let Some((owner, name)) = accessor {
                        self.accessors.insert(id);
                        self.getters.entry(name).or_default().push((owner, id));
                    }
                    let defined = match self.nodes.parent_kind(id) {
                        AstKind::ObjectProperty(property)
                            if key_name(&property.key)
                                .is_some_and(|key| matches!(key, "get" | "set")) =>
                        {
                            self.described(self.nodes.parent_id(self.nodes.parent_id(id)))
                        }
                        AstKind::ObjectMethodProperty(method)
                            if key_name(&method.key)
                                .is_some_and(|key| matches!(key, "get" | "set")) =>
                        {
                            self.described(self.nodes.parent_id(self.nodes.parent_id(id)))
                        }
                        AstKind::CallExpression(call) => expression_property(inner(&call.callee))
                            .filter(|(_, name)| {
                                matches!(*name, "__defineGetter__" | "__defineSetter__")
                            })
                            .map(|(object, _)| {
                                (
                                    self.store_owner(object),
                                    call.arguments
                                        .first()
                                        .and_then(Argument::as_expression)
                                        .and_then(|name| self.constant_key(name)),
                                )
                            }),
                        _ => None,
                    };
                    if let Some((owner, name)) = defined {
                        self.getters.entry(name).or_default().push((owner, id));
                    }
                }
                AstKind::Class(class) => {
                    let constructor = class.body.body.iter().find_map(|element| match element {
                        ClassElement::MethodDefinition(method)
                            if method.kind == MethodDefinitionKind::Constructor =>
                        {
                            Some(method.value.node_id.get())
                        }
                        _ => None,
                    });
                    if let Some(constructor) = constructor {
                        callables.push((id, constructor));
                    }
                }
                AstKind::BindingProperty(property) => {
                    if let Some(name) = key_name(&property.key) {
                        self.members.entry(name).or_default().push(id);
                    }
                }
                AstKind::AssignmentTargetPropertyIdentifier(property) => {
                    self.members
                        .entry(property.binding.name.as_str())
                        .or_default()
                        .push(id);
                }
                AstKind::AssignmentTargetPropertyProperty(property) => {
                    if let Some(name) = key_name(&property.name) {
                        self.members.entry(name).or_default().push(id);
                    }
                }
                AstKind::PropertyDefinition(property) => {
                    if let (Some(name), Some(value)) = (key_name(&property.key), &property.value) {
                        stores.push((name, (self.class_owner_of(id), Some(value))));
                    }
                }
                kind => {
                    let parts = match kind {
                        AstKind::ComputedMemberExpression(member) => {
                            Some((&member.object, self.constant_key(&member.expression)))
                        }
                        kind => member_property(kind).map(|(object, name)| (object, Some(name))),
                    };
                    match parts {
                        Some((object, Some(name))) => {
                            self.members.entry(name).or_default().push(id);
                            if let Some(value) = self.store_of(id) {
                                stores.push((name, (self.field_owner(object), value)));
                            }
                        }
                        Some((_, None)) => self.unnamed_members.push(id),
                        None => {}
                    }
                }
            }
        }
        self.identifiers.sort_unstable();
        self.receivers.sort_unstable();
        for node in self.nodes.iter() {
            let redefinitions = self.redefinitions(node.id());
            self.defined
                .extend(redefinitions.iter().filter_map(|(_, name)| *name));
            self.redefined.extend(redefinitions);
            let literal = match node.kind() {
                AstKind::ObjectProperty(property) => key_name(&property.key),
                AstKind::ObjectMethodProperty(method) => key_name(&method.key),
                AstKind::MethodDefinition(method) => key_name(&method.key),
                AstKind::PropertyDefinition(property) => key_name(&property.key),
                AstKind::AccessorProperty(property) => key_name(&property.key),
                _ => None,
            };
            self.defined.extend(literal);
            self.literal_names.extend(literal);
            if let AstKind::CallExpression(call) = node.kind() {
                if let Some((object, name)) = expression_property(inner(&call.callee))
                    && MUTATING_METHODS.contains(&name)
                {
                    let owner = self.store_owner(object);
                    self.store_under_global(owner, None);
                }
                // Direct `eval` code shares the module's scope; code it cannot
                // see leaves coverage incomplete elsewhere.
                if self.is_global(&call.callee, "eval") {
                    for argument in &call.arguments {
                        let texts: Vec<Option<&str>> = match argument.as_expression().map(inner) {
                            Some(Expression::StringLiteral(literal)) => {
                                vec![literal.value.as_str()]
                            }
                            Some(Expression::TemplateLiteral(template)) => template
                                .quasis
                                .iter()
                                .map(|quasi| {
                                    quasi
                                        .value
                                        .cooked
                                        .as_ref()
                                        .map_or(Some(quasi.value.raw.as_str()), |cooked| {
                                            cooked.as_str()
                                        })
                                })
                                .collect(),
                            _ => continue,
                        };
                        for name in ["__dirname", "__filename"] {
                            if texts
                                .iter()
                                .any(|text| text.is_none_or(|text| text.contains(name)))
                            {
                                self.rebind(name);
                            }
                        }
                    }
                }
            }
        }
        for (owner, name) in self.redefined.clone() {
            self.store_under_global(owner, name);
        }
        let stored: Vec<&'a str> = stores.iter().map(|(name, _)| *name).collect();
        self.defined.extend(stored);
        for (name, (owner, value)) in stores {
            if !value.is_some_and(is_fresh) {
                self.store_under_global(owner, Some(name));
            }
            self.stores.entry(name).or_default().push((owner, value));
        }
        for (value, function) in callables {
            for taint in self.value_bindings(value) {
                match taint {
                    Taint::Symbol(symbol) => {
                        self.functions.entry(symbol).or_default().push(function);
                    }
                    Taint::Field(owner, Some(name)) => {
                        self.methods
                            .entry(name)
                            .or_default()
                            .push((owner, function));
                    }
                    Taint::Field(_, None) | Taint::Node(_) | Taint::Holder(_) => {}
                }
            }
        }
    }

    fn rebind(&mut self, name: &str) {
        if let Some(name) = ["__dirname", "__filename", "import.meta"]
            .into_iter()
            .find(|location| *location == name)
        {
            self.rebound.insert(name);
        }
    }

    /// Whether this file may write the environment variable `name`.
    fn environment_rebound(&self, name: &str) -> bool {
        let environment = Owner::Global("process", Some("env"));
        self.stores
            .get(name)
            .into_iter()
            .flatten()
            .any(|(owner, _)| self.holds(*owner, true, environment))
            || self.redefined.iter().any(|(owner, field)| {
                field.is_none_or(|field| field == name) && self.holds(*owner, true, environment)
            })
    }

    /// Records that this file stores what may be an existing object into
    /// `name` of `owner`, when that is under a global.
    fn store_under_global(&mut self, owner: Owner<'a>, name: Option<&'a str>) {
        match owner {
            Owner::Global("globalThis", None) => match name {
                Some(name) => {
                    self.inexact_globals.insert(name);
                }
                None => self.every_global_inexact = true,
            },
            Owner::Global(root, _) => {
                self.inexact_globals.insert(root);
            }
            Owner::AnyGlobal => self.every_global_inexact = true,
            _ => {}
        }
    }

    /// Whether a read through a global finds only that global's own fields.
    fn exact_global(&self, root: &str) -> bool {
        root == "globalThis" || !self.every_global_inexact && !self.inexact_globals.contains(root)
    }

    /// The fields a node may replace other than by a plain store: a storing
    /// or prototype-changing call, a write through a computed key, or a
    /// prototype write.
    fn redefinitions(&self, node: NodeId) -> Vec<(Owner<'a>, Option<&'a str>)> {
        let literal = |argument: Option<&'a Argument<'a>>| match argument
            .and_then(Argument::as_expression)
            .map(inner)
        {
            Some(Expression::StringLiteral(key)) => key.value.as_str(),
            _ => None,
        };
        let keys = |source: Option<&'a Argument<'a>>| -> Vec<Option<&'a str>> {
            match source
                .and_then(Argument::as_expression)
                .and_then(|source| self.object_literal(source))
            {
                Some(object) => object
                    .properties
                    .iter()
                    .map(|property| match property.key() {
                        Some(key) if !key.is_computed() => key_name(key),
                        _ => None,
                    })
                    .collect(),
                None => vec![None],
            }
        };
        match self.nodes.kind(node) {
            AstKind::CallExpression(call) => {
                let Some((receiver, name)) = self.callee_name(&call.callee) else {
                    return Vec::new();
                };
                let target = || call.arguments.first().and_then(Argument::as_expression);
                let (target, names) = match name {
                    "__defineGetter__" | "__defineSetter__" => {
                        (receiver, vec![literal(call.arguments.first())])
                    }
                    "defineProperty" | "set" => (target(), vec![literal(call.arguments.get(1))]),
                    "defineProperties" => (target(), keys(call.arguments.get(1))),
                    "assign" => (
                        target(),
                        call.arguments
                            .iter()
                            .skip(1)
                            .flat_map(|source| keys(Some(source)))
                            .collect(),
                    ),
                    "setPrototypeOf" => (target(), vec![None]),
                    _ => return Vec::new(),
                };
                let Some(target) = target else {
                    return Vec::new();
                };
                let owner = self.store_owner(target);
                names.into_iter().map(|name| (owner, name)).collect()
            }
            AstKind::ComputedMemberExpression(member)
                if self.store_of(node).is_some()
                    && !matches!(&member.expression, Expression::StringLiteral(key)
                        if key.value != "__proto__") =>
            {
                vec![(self.store_owner(&member.object), None)]
            }
            AstKind::StaticMemberExpression(member)
                if member.property.name.as_str() == "__proto__"
                    && self.store_of(node).is_some() =>
            {
                vec![(self.store_owner(&member.object), None)]
            }
            _ => Vec::new(),
        }
    }

    /// Whether this file may define a property of this name on some object,
    /// including through a computed key.
    fn defines(&self, name: &str) -> bool {
        self.defined.contains(name) || self.redefined.iter().any(|(_, name)| name.is_none())
    }

    /// Whether a member expression is written: `Some(Some(value))` for a
    /// plain assignment, `Some(None)` for any other write.
    fn store_of(&self, member: NodeId) -> Option<Option<&'a Expression<'a>>> {
        let span = self.span(member);
        match self.nodes.parent_kind(member) {
            AstKind::AssignmentExpression(assignment) if assignment.left.span() == span => Some(
                (assignment.operator == AssignmentOperator::Assign).then_some(&assignment.right),
            ),
            AstKind::UpdateExpression(_)
            | AstKind::ArrayAssignmentTarget(_)
            | AstKind::AssignmentTargetRest(_)
            | AstKind::AssignmentTargetWithDefault(_)
            | AstKind::AssignmentTargetPropertyProperty(_) => Some(None),
            AstKind::ForInStatement(statement) if statement.left.span() == span => Some(None),
            AstKind::ForOfStatement(statement) if statement.left.span() == span => Some(None),
            _ => None,
        }
    }

    /// The owner of fields read through `object`: whatever the root of its
    /// member chain names. Nested objects share their root's fields, and a
    /// root that may alias other objects, such as a parameter, is unknown.
    fn owner_of(&self, object: &'a Expression<'a>) -> Owner<'a> {
        self.root_owner(object, false)
    }

    /// The owner of fields written, or methods called, through `object`.
    /// A write through `this` outside a method may be to any object.
    fn store_owner(&self, object: &'a Expression<'a>) -> Owner<'a> {
        self.root_owner(object, true)
    }

    /// The owner of a field written through `object`. An object nested in
    /// another may be any object stored there, unless the outer one is a
    /// literal that only ever holds fresh values.
    fn field_owner(&self, object: &'a Expression<'a>) -> Owner<'a> {
        match self.store_owner(object) {
            Owner::Symbol(symbol) if self.nested(object) && !self.exact_object(symbol) => {
                Owner::Unknown
            }
            Owner::Node(_) if self.nested(object) => Owner::Unknown,
            owner => owner,
        }
    }

    /// Whether `object` is a field of another object, directly or through
    /// variables aliasing one.
    fn nested(&self, object: &'a Expression<'a>) -> bool {
        let mut current = inner(object);
        for _ in 0..=MAX_LOCATION_DEPTH {
            if self.member_parts(current).is_some() {
                return true;
            }
            match current {
                Expression::Identifier(identifier) => {
                    match self
                        .resolved(identifier)
                        .and_then(|symbol| self.alias(symbol))
                    {
                        Some(alias) => current = alias,
                        None => return false,
                    }
                }
                _ => return false,
            }
        }
        true
    }

    /// Whether a variable's object is a literal of fresh values whose
    /// nested objects never leave it and are only given fresh values.
    fn exact_object(&self, symbol: SymbolId) -> bool {
        self.initializer(symbol).is_some_and(|init| {
            matches!(
                inner(init),
                Expression::ObjectExpression(_) | Expression::ArrayExpression(_)
            ) && is_fresh(init)
        }) && self.confined(symbol, 0)
    }

    fn confined(&self, symbol: SymbolId, depth: usize) -> bool {
        if depth > MAX_LOCATION_DEPTH {
            return false;
        }
        self.scoping
            .get_resolved_references(symbol)
            .filter(|reference| reference.is_read())
            .all(|reference| {
                let mut current = reference.node_id();
                loop {
                    if let Some(alias) = self.aliased_by(current) {
                        return self.confined(alias, depth + 1);
                    }
                    let parent = self.nodes.parent_id(current);
                    if !self
                        .member_parts_of(parent)
                        .is_some_and(|(object, _)| object.span() == self.span(current))
                    {
                        return false;
                    }
                    match self.store_of(parent) {
                        Some(Some(value)) => return is_fresh(value),
                        Some(None) => return false,
                        None if self.called(parent).is_some() => return false,
                        None => current = parent,
                    }
                }
            })
    }

    fn root_owner(&self, object: &'a Expression<'a>, store: bool) -> Owner<'a> {
        let mut current = inner(object);
        // The properties from the outermost to the one on the root.
        let mut properties = Vec::new();
        let mut aliases = 0;
        loop {
            if let Some((object, name)) = self.member_parts(current) {
                properties.push(name);
                current = inner(object);
                continue;
            }
            // `g.process.env` after `const g = globalThis.globalThis` is
            // `process.env`.
            if let Expression::Identifier(identifier) = current
                && let Some(alias) = self
                    .resolved(identifier)
                    .and_then(|symbol| self.alias(symbol))
            {
                aliases += 1;
                if aliases > MAX_LOCATION_DEPTH {
                    return Owner::Unknown;
                }
                current = alias;
                continue;
            }
            return match current {
                // A receiver's nested objects are values like any other,
                // located once the field holding them is.
                Expression::ThisExpression(this) => match self.this_owner(this.node_id.get()) {
                    Owner::Receiver if store || !properties.is_empty() => Owner::Unknown,
                    owner => owner,
                },
                // A field under an unknown key of the global object may be
                // any global's.
                Expression::Identifier(identifier) if self.is_global_object(identifier) => {
                    while properties
                        .last()
                        .is_some_and(|name| name.is_some_and(|name| GLOBAL_OBJECTS.contains(&name)))
                    {
                        properties.pop();
                    }
                    match properties.pop() {
                        Some(Some(root)) => Owner::Global(root, properties.pop().flatten()),
                        Some(None) => Owner::AnyGlobal,
                        None => Owner::Global("globalThis", None),
                    }
                }
                Expression::Identifier(identifier) => match self.resolved(identifier) {
                    Some(symbol) => self.symbol_owner(symbol),
                    None => Owner::Global(identifier.name.as_str(), properties.pop().flatten()),
                },
                Expression::NewExpression(construction) => match inner(&construction.callee) {
                    Expression::Identifier(callee) => self
                        .resolved(callee)
                        .filter(|class| self.constructs(*class))
                        .map_or(Owner::Unknown, Owner::Symbol),
                    _ => Owner::Unknown,
                },
                _ => Owner::Unknown,
            };
        }
    }

    /// The expression a variable only ever aliases: another variable, a
    /// member of one, or `this`.
    fn alias(&self, symbol: SymbolId) -> Option<&'a Expression<'a>> {
        let flags = self.scoping.symbol_flags(symbol);
        if flags.is_function() || flags.is_class() || flags.intersects(SymbolFlags::Import) {
            return None;
        }
        self.initializer(symbol).map(inner).filter(|init| {
            matches!(
                init,
                Expression::Identifier(_)
                    | Expression::StaticMemberExpression(_)
                    | Expression::ComputedMemberExpression(_)
                    | Expression::PrivateFieldExpression(_)
                    | Expression::ThisExpression(_)
            )
        })
    }

    /// Whether an identifier names the global object.
    fn is_global_object(&self, identifier: &IdentifierReference) -> bool {
        self.resolved(identifier).is_none() && GLOBAL_OBJECTS.contains(&identifier.name.as_str())
    }

    /// The object and field a member expression reads, resolving a constant
    /// computed key; `None` is a field this analysis cannot name.
    fn member_parts(
        &self,
        expression: &'a Expression<'a>,
    ) -> Option<(&'a Expression<'a>, Option<&'a str>)> {
        match expression {
            Expression::ComputedMemberExpression(member) => {
                Some((&member.object, self.constant_key(&member.expression)))
            }
            expression => {
                expression_property(expression).map(|(object, name)| (object, Some(name)))
            }
        }
    }

    /// The string a computed key always is: a literal, or a variable only
    /// ever holding one.
    fn constant_key(&self, key: &'a Expression<'a>) -> Option<&'a str> {
        self.constant_key_within(key, 0)
    }

    fn constant_key_within(&self, key: &'a Expression<'a>, depth: usize) -> Option<&'a str> {
        if depth > MAX_LOCATION_DEPTH {
            return None;
        }
        match inner(key) {
            Expression::StringLiteral(key) => key.value.as_str(),
            Expression::NumericLiteral(number) => numeric_name(number),
            Expression::TemplateLiteral(template) if template.expressions.is_empty() => template
                .quasis
                .first()
                .and_then(|quasi| quasi.value.cooked.as_ref())
                .and_then(|cooked| cooked.as_str()),
            Expression::Identifier(identifier) => self.constant_key_within(
                self.resolved(identifier)
                    .and_then(|symbol| self.initializer(symbol))?,
                depth + 1,
            ),
            _ => None,
        }
    }

    fn property_key(&self, key: &'a PropertyKey<'a>) -> Option<&'a str> {
        key_name(key).or_else(|| key.as_expression().and_then(|key| self.constant_key(key)))
    }

    /// Whether a field written through `store` may be what a read through
    /// `read` finds, where `named` is whether the read names the field: the
    /// same owner, a write through an object this analysis cannot identify,
    /// a named read through a receiver, which may be any object, or a
    /// global's field written or read without knowing which of its
    /// properties holds it. A receiver's other reads find a location once
    /// a located object is bound to it. Code can reach the global object
    /// without naming it, so a global's field is found by name through any
    /// object but a global holding only its own fields, and one under an
    /// unknown key of the global object through any object this analysis
    /// cannot identify.
    fn holds(&self, store: Owner<'a>, named: bool, read: Owner<'a>) -> bool {
        store == read
            || store == Owner::Unknown
            || read == Owner::Receiver && named
            || match (store, read) {
                (Owner::Global(left, left_property), Owner::Global(right, right_property)) => {
                    left == right && (left_property.is_none() || right_property.is_none())
                        || named && !self.exact_global(right)
                }
                (Owner::AnyGlobal, Owner::Global(..) | Owner::Unknown | Owner::Receiver)
                | (Owner::Global(..), Owner::AnyGlobal)
                | (Owner::Global("globalThis", None), Owner::Unknown | Owner::Receiver) => true,
                // An object this file creates holds another global's object
                // only if that is stored into it, which makes it hold the
                // global's located fields or read a property on its path.
                (Owner::Global("globalThis", None) | Owner::AnyGlobal, _)
                | (Owner::Global(..), Owner::Unknown) => named,
                _ => false,
            }
    }

    /// The object a variable holds: its own when it creates one, or the
    /// class of an instance it creates.
    fn symbol_owner(&self, symbol: SymbolId) -> Owner<'a> {
        let flags = self.scoping.symbol_flags(symbol);
        if flags.is_function() || flags.is_class() || flags.intersects(SymbolFlags::Import) {
            return Owner::Symbol(symbol);
        }
        match self.initializer(symbol).map(inner) {
            Some(Expression::NewExpression(construction)) => match inner(&construction.callee) {
                Expression::Identifier(callee) => self
                    .resolved(callee)
                    .filter(|class| self.constructs(*class))
                    .map_or(Owner::Symbol(symbol), Owner::Symbol),
                _ => Owner::Symbol(symbol),
            },
            Some(
                Expression::ObjectExpression(_)
                | Expression::ArrayExpression(_)
                | Expression::ClassExpression(_)
                | Expression::FunctionExpression(_)
                | Expression::ArrowFunctionExpression(_),
            ) => Owner::Symbol(symbol),
            _ => Owner::Unknown,
        }
    }

    fn is_class(&self, symbol: SymbolId) -> bool {
        self.scoping.symbol_flags(symbol).is_class()
            || self
                .initializer(symbol)
                .is_some_and(|init| matches!(inner(init), Expression::ClassExpression(_)))
    }

    /// Whether `new` through a variable makes an instance of a class or
    /// function in this file, which shares that class's or function's
    /// prototype methods.
    fn constructs(&self, symbol: SymbolId) -> bool {
        self.is_class(symbol)
            || self.scoping.symbol_flags(symbol).is_function()
            || self
                .initializer(symbol)
                .is_some_and(|init| matches!(inner(init), Expression::FunctionExpression(_)))
    }

    /// What `this` refers to at `node`.
    fn this_owner(&self, node: NodeId) -> Owner<'a> {
        let mut child = node;
        for ancestor in self.nodes.ancestor_ids(node) {
            match self.nodes.kind(ancestor) {
                AstKind::Function(_) => {
                    return match self.nodes.parent_kind(ancestor) {
                        AstKind::MethodDefinition(_) => self.class_owner_of(ancestor),
                        AstKind::ObjectProperty(_) | AstKind::ObjectMethodProperty(_) => {
                            self.object_owner(self.nodes.parent_id(self.nodes.parent_id(ancestor)))
                        }
                        _ => Owner::Receiver,
                    };
                }
                AstKind::PropertyDefinition(property)
                    if property
                        .value
                        .as_ref()
                        .is_some_and(|value| value.span() == self.span(child)) =>
                {
                    return self.class_owner_of(ancestor);
                }
                AstKind::StaticBlock(_) | AstKind::AccessorProperty(_) => {
                    return self.class_owner_of(ancestor);
                }
                _ => {}
            }
            child = ancestor;
        }
        Owner::Receiver
    }

    /// The owner of the class enclosing `node`.
    fn class_owner_of(&self, node: NodeId) -> Owner<'a> {
        let Some(class) = self
            .nodes
            .ancestor_ids(node)
            .find(|ancestor| matches!(self.nodes.kind(*ancestor), AstKind::Class(_)))
        else {
            return Owner::Unknown;
        };
        self.value_owner(class)
    }

    fn object_owner(&self, object: NodeId) -> Owner<'a> {
        if matches!(self.nodes.kind(object), AstKind::ObjectExpression(_)) {
            self.value_owner(object)
        } else {
            Owner::Unknown
        }
    }

    /// The variable a class or object literal is bound to, or the value
    /// itself.
    fn value_owner(&self, value: NodeId) -> Owner<'a> {
        if let AstKind::Class(class) = self.nodes.kind(value)
            && let Some(symbol) = class.id.as_ref().and_then(|id| id.symbol_id.get())
        {
            return Owner::Symbol(symbol);
        }
        let mut child = value;
        for parent in self.nodes.ancestor_ids(value) {
            match self.nodes.kind(parent) {
                AstKind::ParenthesizedExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_) => child = parent,
                AstKind::VariableDeclarator(declarator)
                    if declarator
                        .init
                        .as_ref()
                        .is_some_and(|init| init.span() == self.span(child)) =>
                {
                    if let BindingPattern::BindingIdentifier(binding) = &declarator.id
                        && let Some(symbol) = binding.symbol_id.get()
                    {
                        return Owner::Symbol(symbol);
                    }
                    break;
                }
                _ => break,
            }
        }
        Owner::Node(value)
    }

    /// The owner a member expression or destructured property reads from.
    fn read_owner(&self, node: NodeId) -> Owner<'a> {
        match self.nodes.kind(node) {
            AstKind::IdentifierReference(_) => return Owner::Global("globalThis", None),
            AstKind::ComputedMemberExpression(member) => return self.owner_of(&member.object),
            kind => {
                if let Some((object, _)) = member_property(kind) {
                    return self.owner_of(object);
                }
            }
        }
        let pattern = self.nodes.parent_id(node);
        match self.nodes.parent_kind(pattern) {
            AstKind::VariableDeclarator(declarator)
                if declarator.id.span() == self.span(pattern) =>
            {
                declarator
                    .init
                    .as_ref()
                    .map_or(Owner::Unknown, |init| self.owner_of(init))
            }
            AstKind::AssignmentExpression(assignment)
                if assignment.left.span() == self.span(pattern) =>
            {
                self.owner_of(&assignment.right)
            }
            _ => Owner::Unknown,
        }
    }

    /// What holds a located field under a global as a whole: a read naming
    /// the global object or a property on the path to the field, unless it
    /// reads that path and only names a further field of it, and the `this`
    /// of a function stored on the path.
    fn global_holders(&self, owner: Owner<'a>) -> Vec<NodeId> {
        let global = Owner::Global("globalThis", None);
        let mut path: Vec<(&str, Owner<'a>)> =
            GLOBAL_OBJECTS.iter().map(|name| (*name, global)).collect();
        if let Owner::Global(root, property) = owner
            && root != "globalThis"
        {
            path.push((root, global));
            if let Some(property) = property {
                path.push((property, Owner::Global(root, None)));
            }
        }
        let mut reads: Vec<(NodeId, bool)> = path
            .iter()
            .flat_map(|(name, exact)| {
                self.members
                    .get(name)
                    .into_iter()
                    .flatten()
                    .map(|read| (*read, self.read_owner(*read) == *exact))
            })
            .collect();
        let mut holders = Vec::new();
        let mut seen = HashSet::new();
        while let Some((read, exact)) = reads.pop() {
            if !seen.insert(read) || exact && self.names_further_field(read) {
                continue;
            }
            if exact && let Some(alias) = self.aliased_by(read) {
                // Reads through a variable that only aliases the path are
                // resolved like the path itself.
                reads.extend(
                    self.scoping
                        .get_resolved_references(alias)
                        .filter(|reference| reference.is_read())
                        .map(|reference| (reference.node_id(), true)),
                );
                continue;
            }
            holders.push(read);
        }
        let mut receivers = Vec::new();
        for (method, function) in self.methods.values().flatten() {
            if matches!(method, Owner::AnyGlobal | Owner::Global("globalThis", None))
                || matches!(method, Owner::Global(..)) && self.holds(owner, false, *method)
            {
                self.this_references(*function, &mut receivers);
            }
        }
        holders.extend(receivers.into_iter().filter_map(|taint| match taint {
            Taint::Node(node) => Some(node),
            _ => None,
        }));
        holders
    }

    /// Whether a read is only used to read named fields of it, as in `x.y`,
    /// `x.y()` or `const { y } = x`, and not as a value.
    fn names_further_field(&self, read: NodeId) -> bool {
        if let AstKind::BindingProperty(property) = self.nodes.kind(read) {
            return matches!(&property.value, BindingPattern::ObjectPattern(pattern)
                if pattern.rest.is_none());
        }
        let span = self.span(read);
        match self.nodes.parent_kind(read) {
            AstKind::StaticMemberExpression(member) => member.object.span() == span,
            AstKind::ComputedMemberExpression(member) => member.object.span() == span,
            AstKind::PrivateFieldExpression(member) => member.object.span() == span,
            AstKind::VariableDeclarator(declarator) => {
                declarator
                    .init
                    .as_ref()
                    .is_some_and(|init| init.span() == span)
                    && matches!(&declarator.id, BindingPattern::ObjectPattern(pattern)
                        if pattern.rest.is_none())
            }
            AstKind::AssignmentExpression(assignment) => {
                assignment.right.span() == span
                    && matches!(&assignment.left, AssignmentTarget::ObjectAssignmentTarget(target)
                        if target.rest.is_none())
            }
            _ => false,
        }
    }

    /// The variable a read initializes when that variable only aliases it.
    fn aliased_by(&self, read: NodeId) -> Option<SymbolId> {
        let span = self.span(read);
        let symbol = match self.nodes.parent_kind(read) {
            AstKind::VariableDeclarator(declarator) => match &declarator.id {
                BindingPattern::BindingIdentifier(binding) => binding.symbol_id.get(),
                _ => None,
            },
            AstKind::AssignmentExpression(assignment) => match &assignment.left {
                AssignmentTarget::AssignmentTargetIdentifier(identifier) => {
                    self.resolved(identifier)
                }
                _ => None,
            },
            _ => None,
        }?;
        self.alias(symbol)
            .is_some_and(|alias| alias.span() == span)
            .then_some(symbol)
    }

    fn field_tainted(&self, owner: Owner<'a>, name: &'a str) -> bool {
        self.tainted_fields
            .iter()
            .any(|(store, field)| match field {
                Some(field) => *field == name && self.holds(*store, true, owner),
                None => self.holds(*store, false, owner),
            })
    }

    /// What a function or class value is bound to: its own name, the
    /// variable or field that holds it, or the call it is an argument of,
    /// whose result may be what it returns.
    fn value_bindings(&self, value: NodeId) -> Vec<Taint<'a>> {
        let mut taints = Vec::new();
        match self.nodes.kind(value) {
            AstKind::Function(function) => {
                if let Some(symbol) = function.id.as_ref().and_then(|id| id.symbol_id.get()) {
                    taints.push(Taint::Symbol(symbol));
                }
            }
            AstKind::Class(class) => {
                if let Some(symbol) = class.id.as_ref().and_then(|id| id.symbol_id.get()) {
                    taints.push(Taint::Symbol(symbol));
                }
            }
            _ => {}
        }
        let mut child = value;
        for parent in self.nodes.ancestor_ids(value) {
            let span = self.span(child);
            match self.nodes.kind(parent) {
                AstKind::ParenthesizedExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSNonNullExpression(_)
                | AstKind::TSTypeAssertion(_) => {
                    child = parent;
                    continue;
                }
                AstKind::VariableDeclarator(declarator) => {
                    if declarator
                        .init
                        .as_ref()
                        .is_some_and(|init| init.span() == span)
                    {
                        taints.extend(self.symbols_in(declarator.id.span()));
                    }
                }
                AstKind::AssignmentExpression(assignment) => {
                    if assignment.right.span() == span {
                        match expression_target(&assignment.left) {
                            Some((object, name)) => {
                                taints.push(Taint::Field(self.store_owner(object), name));
                            }
                            None => taints.extend(self.symbols_in(assignment.left.span())),
                        }
                    }
                }
                // A computed key, such as `Symbol.toPrimitive`, may be any
                // field.
                AstKind::ObjectProperty(property) => {
                    if property.value.span() == span {
                        let owner = self.object_owner(self.nodes.parent_id(parent));
                        taints.push(Taint::Field(owner, self.property_key(&property.key)));
                    }
                }
                AstKind::ObjectMethodProperty(method) => {
                    if method.value.span == span {
                        let owner = self.object_owner(self.nodes.parent_id(parent));
                        taints.push(Taint::Field(owner, self.property_key(&method.key)));
                    }
                }
                AstKind::MethodDefinition(method) => {
                    taints.push(Taint::Field(
                        self.class_owner_of(parent),
                        self.property_key(&method.key),
                    ));
                }
                AstKind::PropertyDefinition(property) => {
                    taints.push(Taint::Field(
                        self.class_owner_of(parent),
                        self.property_key(&property.key),
                    ));
                }
                AstKind::CallExpression(call)
                    if call
                        .arguments
                        .iter()
                        .any(|argument| argument.span() == span) =>
                {
                    taints.push(Taint::Node(parent));
                }
                AstKind::NewExpression(call)
                    if call
                        .arguments
                        .iter()
                        .any(|argument| argument.span() == span) =>
                {
                    taints.push(Taint::Node(parent));
                }
                _ => {}
            }
            break;
        }
        taints
    }

    /// What a function returning a located value reaches: whatever holds
    /// the function, and, for a function that is itself returned, whatever
    /// holds the function that returns it, since calling that one's result
    /// yields the located value.
    fn returned(&self, function: NodeId, taints: &mut Vec<Taint<'a>>) {
        if self.identity_parameter(function).is_some() {
            return;
        }
        let mut current = Some(function);
        let mut depth = 0;
        while let Some(function) = current.take()
            && depth < MAX_LOCATION_DEPTH
        {
            taints.extend(self.value_bindings(function));
            // The language runs a getter, a descriptor's `get` or an
            // implicit method whenever its object is used as a whole.
            let implicit = |key: &'a PropertyKey<'a>| {
                key_name(key).is_some_and(|key| key == "get" || IMPLICIT_METHODS.contains(&key))
            };
            let runs = match self.nodes.parent_kind(function) {
                AstKind::ObjectProperty(property) => implicit(&property.key),
                AstKind::ObjectMethodProperty(method) => {
                    method.kind != ObjectMethodKind::Method || implicit(&method.key)
                }
                _ => false,
            };
            if runs {
                taints.push(Taint::Node(
                    self.nodes.parent_id(self.nodes.parent_id(function)),
                ));
            }
            depth += 1;
            let mut child = function;
            for parent in self.nodes.ancestor_ids(function) {
                match self.nodes.kind(parent) {
                    AstKind::ParenthesizedExpression(_) => child = parent,
                    AstKind::ReturnStatement(_) => {
                        current = self.enclosing_function(parent);
                        break;
                    }
                    AstKind::ArrowFunctionExpression(arrow)
                        if arrow
                            .body
                            .as_expression()
                            .is_some_and(|body| body.span() == self.span(child)) =>
                    {
                        current = Some(parent);
                        break;
                    }
                    _ => break,
                }
            }
        }
    }

    /// A function with no work other than returning one unchanged parameter.
    /// Each call's return can then be tracked from that call's argument.
    fn identity_parameter(&self, function: NodeId) -> Option<usize> {
        let AstKind::Function(definition) = self.nodes.kind(function) else {
            return None;
        };
        if definition.r#async || definition.generator || definition.params.rest.is_some() {
            return None;
        }
        let body = definition.body.as_ref()?;
        let [Statement::ReturnStatement(statement)] = body.statements.as_slice() else {
            return None;
        };
        let Expression::Identifier(returned) = inner(statement.argument.as_ref()?) else {
            return None;
        };
        let symbol = self.resolved(returned)?;
        definition
            .params
            .items
            .iter()
            .enumerate()
            .find_map(|(index, parameter)| {
                let BindingPattern::BindingIdentifier(binding) = &parameter.pattern else {
                    return None;
                };
                (parameter.initializer.is_none()
                    && binding.symbol_id.get() == Some(symbol)
                    && !self.is_written(symbol)
                    && self.parameter_arguments(parameter.node_id.get()).is_some())
                .then_some(index)
            })
    }

    fn identity_call_argument(&self, call: &'a CallExpression<'a>) -> Option<&'a Expression<'a>> {
        if !self.is_known_function(&call.callee) {
            return None;
        }
        let functions = match inner(&call.callee) {
            Expression::Identifier(identifier) => self
                .resolved(identifier)
                .map(|symbol| self.callee_functions(symbol))
                .unwrap_or_default(),
            Expression::FunctionExpression(function) => vec![function.node_id.get()],
            _ => Vec::new(),
        };
        let [function] = functions.as_slice() else {
            return None;
        };
        call.arguments
            .get(self.identity_parameter(*function)?)?
            .as_expression()
    }

    /// Symbols bound or referenced within `span`.
    fn symbols_in(&self, span: Span) -> Vec<Taint<'a>> {
        let first = self
            .identifiers
            .partition_point(|(start, _, _)| *start < span.start);
        self.identifiers[first..]
            .iter()
            .take_while(|(start, _, _)| *start < span.end)
            .filter(|(_, end, _)| *end <= span.end)
            .filter_map(|(_, _, node)| match self.nodes.kind(*node) {
                AstKind::BindingIdentifier(binding) => binding.symbol_id.get(),
                AstKind::IdentifierReference(reference) => self.resolved(reference),
                _ => None,
            })
            .map(Taint::Symbol)
            .collect()
    }

    /// Unresolved `arguments` references inside a function.
    fn arguments_object(&self, function: NodeId) -> Vec<Taint<'a>> {
        let span = self.span(function);
        let first = self
            .identifiers
            .partition_point(|(start, _, _)| *start < span.start);
        self.identifiers[first..]
            .iter()
            .take_while(|(start, _, _)| *start < span.end)
            .filter(|(_, _, node)| {
                matches!(self.nodes.kind(*node), AstKind::IdentifierReference(reference)
                    if reference.name.as_str() == "arguments" && self.resolved(reference).is_none())
            })
            .map(|(_, _, node)| Taint::Node(*node))
            .collect()
    }

    /// What a value stored into `target` reaches: a variable, or a field and
    /// whatever holds its object.
    fn assignment_targets(&self, target: &'a AssignmentTarget<'a>, taints: &mut Vec<Taint<'a>>) {
        match target {
            AssignmentTarget::AssignmentTargetIdentifier(identifier)
                if self.resolved(identifier).is_none() =>
            {
                taints.push(Taint::Field(
                    Owner::Global("globalThis", None),
                    Some(identifier.name.as_str()),
                ));
            }
            AssignmentTarget::ComputedMemberExpression(member) => {
                taints.push(Taint::Field(
                    self.field_owner(&member.object),
                    self.constant_key(&member.expression),
                ));
                self.container(&member.object, taints);
            }
            target => match expression_target(target) {
                Some((object, name)) => {
                    taints.push(Taint::Field(self.field_owner(object), name));
                    self.container(object, taints);
                }
                None => taints.extend(self.symbols_in(target.span())),
            },
        }
    }

    /// What holds a value stored into `object`: a plain variable, or the
    /// fields an object is itself stored in. A function or class holds its
    /// fields apart from what its calls return, and a global's fields are
    /// tracked one by one.
    fn container(&self, object: &'a Expression<'a>, taints: &mut Vec<Taint<'a>>) {
        let owner = self.store_owner(object);
        if matches!(owner, Owner::Global(..) | Owner::AnyGlobal) {
            return;
        }
        let mut current = inner(object);
        let mut aliases = 0;
        loop {
            current = match current {
                Expression::Identifier(identifier) => {
                    let Some(symbol) = self.resolved(identifier) else {
                        return;
                    };
                    let flags = self.scoping.symbol_flags(symbol);
                    if !(flags.is_function() || flags.is_class()) {
                        taints.push(Taint::Symbol(symbol));
                    }
                    // A parameter's object is its callers' argument.
                    let declaration = self.scoping.symbol_declaration(symbol);
                    if matches!(self.nodes.kind(declaration), AstKind::FormalParameter(_)) {
                        taints.extend(
                            self.parameter_arguments(declaration)
                                .into_iter()
                                .flatten()
                                .flatten()
                                .map(Taint::Holder),
                        );
                    }
                    aliases += 1;
                    match self.alias(symbol) {
                        Some(alias) if aliases <= MAX_LOCATION_DEPTH => alias,
                        _ => return,
                    }
                }
                Expression::ThisExpression(this) => {
                    self.this_holders(this.node_id.get(), taints);
                    return;
                }
                Expression::ComputedMemberExpression(member)
                    if !matches!(member.expression, Expression::StringLiteral(_)) =>
                {
                    taints.push(Taint::Field(owner, None));
                    inner(&member.object)
                }
                expression => match expression_property(expression) {
                    Some((object, name)) => {
                        taints.push(Taint::Field(owner, Some(name)));
                        inner(object)
                    }
                    None => return,
                },
            };
        }
    }

    /// Whether `object` is `process.env`, through `process['env']`, an
    /// alias, a destructuring or an import.
    fn environment_object(&self, object: &'a Expression<'a>) -> bool {
        self.is_environment(object, 0)
    }

    fn is_environment(&self, object: &'a Expression<'a>, depth: usize) -> bool {
        if depth > MAX_LOCATION_DEPTH {
            return false;
        }
        match inner(object) {
            Expression::Identifier(identifier) => {
                let Some(symbol) = self.resolved(identifier) else {
                    return false;
                };
                if let Some(init) = self.initializer(symbol) {
                    return self.is_environment(init, depth + 1);
                }
                let declaration = self.scoping.symbol_declaration(symbol);
                match self.nodes.kind(declaration) {
                    AstKind::VariableDeclarator(declarator) => {
                        declarator
                            .init
                            .as_ref()
                            .is_some_and(|init| self.is_process(init, depth + 1))
                            && self.binding_key(declarator.id.span(), symbol) == Some("env")
                    }
                    AstKind::ImportSpecifier(specifier) => {
                        specifier.imported.name().as_str() == "env"
                            && self.imports_process(declaration)
                    }
                    _ => false,
                }
            }
            expression => expression_property(expression).is_some_and(|(process, name)| {
                name == "env" && self.is_process(process, depth + 1)
            }),
        }
    }

    fn is_process(&self, object: &'a Expression<'a>, depth: usize) -> bool {
        if depth > MAX_LOCATION_DEPTH {
            return false;
        }
        match inner(object) {
            Expression::Identifier(identifier) => match self.resolved(identifier) {
                None => identifier.name.as_str() == "process",
                Some(symbol) => {
                    if let Some(init) = self.initializer(symbol) {
                        return self.is_process(init, depth + 1);
                    }
                    let declaration = self.scoping.symbol_declaration(symbol);
                    matches!(
                        self.nodes.kind(declaration),
                        AstKind::ImportDefaultSpecifier(_) | AstKind::ImportNamespaceSpecifier(_)
                    ) && self.imports_process(declaration)
                }
            },
            Expression::CallExpression(call) => {
                self.is_global(&call.callee, "require")
                    && matches!(call.arguments.first().and_then(Argument::as_expression),
                        Some(Expression::StringLiteral(module))
                            if matches!(module.value.as_str(), Some("process" | "node:process")))
            }
            expression => expression_property(expression).is_some_and(|(global, name)| {
                name == "process"
                    && ["globalThis", "global", "self", "window"]
                        .iter()
                        .any(|root| self.is_global(global, root))
            }),
        }
    }

    fn imports_process(&self, specifier: NodeId) -> bool {
        matches!(self.nodes.parent_kind(specifier), AstKind::ImportDeclaration(import)
            if matches!(import.source.value.as_str(), Some("process" | "node:process")))
    }

    /// Whether a name or string draws on a location: a location name, a
    /// location placeholder, or a step environment variable that holds a
    /// location.
    fn names_location(&self, text: &str) -> bool {
        is_location_derived(text)
            || LOCATION_NAMES.iter().any(|name| text.contains(name))
            || self
                .context
                .environment
                .iter()
                .any(|(name, _)| text.contains(name.as_str()))
    }

    fn environment_value(&self, name: &str) -> Option<String> {
        if self.environment_rebound(name) {
            return None;
        }
        if name == "GITHUB_ACTION_PATH" {
            return Some(ACTION_LOCATION.to_string());
        }
        self.context
            .environment
            .iter()
            .find(|(variable, _)| variable == name)
            .map(|(_, value)| value.clone())
    }

    /// The location a member of `import.meta` or `process.env` names.
    fn static_location(&self, object: &'a Expression<'a>, property: &str) -> Option<String> {
        match object.get_inner_expression() {
            Expression::ImportMeta(_) if self.rebound.contains("import.meta") => None,
            Expression::ImportMeta(_) => match property {
                "dirname" => Some(SELF_LOCATION.to_string()),
                "url" | "filename" => Some(format!("{SELF_LOCATION}/{SELF_FILE}")),
                _ => None,
            },
            _ if self.environment_object(object) => self.environment_value(property),
            _ => None,
        }
    }

    /// Whether a node draws on a location directly. Any mention of a
    /// location name counts, whatever it is a property of or bound to, so
    /// that a form this analysis does not evaluate still fails closed.
    fn is_seed(&self, node: NodeId) -> bool {
        match self.nodes.kind(node) {
            AstKind::IdentifierReference(reference) => self.names_location(reference.name.as_str()),
            AstKind::StaticMemberExpression(member) => {
                matches!(
                    member.object.get_inner_expression(),
                    Expression::ImportMeta(_)
                ) || self.names_location(member.property.name.as_str())
            }
            AstKind::ComputedMemberExpression(member) => {
                matches!(
                    member.object.get_inner_expression(),
                    Expression::ImportMeta(_)
                )
            }
            AstKind::PrivateFieldExpression(member) => {
                self.names_location(member.field.name.as_str())
            }
            AstKind::StringLiteral(literal) => literal
                .value
                .as_str()
                .is_none_or(|text| self.names_location(text)),
            AstKind::TemplateLiteral(template) => template.quasis.iter().any(|quasi| {
                quasi
                    .value
                    .cooked
                    .as_ref()
                    .map_or(Some(quasi.value.raw.as_str()), |cooked| cooked.as_str())
                    .is_none_or(|text| self.names_location(text))
            }),
            AstKind::BindingProperty(property) => {
                key_name(&property.key).is_some_and(|name| self.names_location(name))
            }
            // A module other than a built-in may be one of the action's
            // files, and what it exports may be a location.
            AstKind::CallExpression(call) => {
                self.loads_natively(call)
                    && !matches!(call.arguments.first().and_then(Argument::as_expression).map(inner),
                        Some(Expression::StringLiteral(specifier)) if specifier.value.as_str().is_some_and(builtin_module))
            }
            _ => false,
        }
    }

    /// The variable a call to `createRequire` imported from `node:module`
    /// binds its loader to, or the call itself when it calls the loader at
    /// once, provided the loader is only ever called: its base then reaches
    /// nothing it loads. Taking the import as Node's own is a heuristic
    /// model the action withdraws by visibly replacing the loader.
    fn native_loader(&self, call: NodeId) -> Option<Option<SymbolId>> {
        let AstKind::CallExpression(factory) = self.nodes.kind(call) else {
            return None;
        };
        if !self.context.native_modules || !self.imports_create_require(&factory.callee) {
            return None;
        }
        let symbol = match self.nodes.parent_kind(call) {
            AstKind::CallExpression(load) if load.callee.span() == factory.span => {
                return Some(None);
            }
            AstKind::VariableDeclarator(declarator) => match &declarator.id {
                BindingPattern::BindingIdentifier(binding) => binding.symbol_id.get()?,
                _ => return None,
            },
            AstKind::AssignmentExpression(assignment) => match &assignment.left {
                AssignmentTarget::AssignmentTargetIdentifier(target) => self.resolved(target)?,
                _ => return None,
            },
            _ => return None,
        };
        let only_called = self
            .scoping
            .get_resolved_references(symbol)
            .all(|reference| {
                let node = reference.node_id();
                reference.is_write()
                    || match self.nodes.parent_kind(node) {
                        AstKind::CallExpression(load) => load.callee.span() == self.span(node),
                        AstKind::BinaryExpression(binary) => binary.operator.is_equality(),
                        AstKind::UnaryExpression(unary) => unary.operator == UnaryOperator::Typeof,
                        _ => false,
                    }
            });
        (only_called
            && self
                .initializer(symbol)
                .is_some_and(|init| init.span() == factory.span))
        .then_some(Some(symbol))
    }

    fn imports_create_require(&self, callee: &'a Expression<'a>) -> bool {
        let Expression::Identifier(identifier) = callee.get_inner_expression() else {
            return false;
        };
        self.resolved(identifier).is_some_and(|symbol| {
            let declaration = self.scoping.symbol_declaration(symbol);
            matches!(self.nodes.kind(declaration), AstKind::ImportSpecifier(specifier)
                if specifier.imported.name().as_str() == "createRequire")
                && matches!(self.nodes.parent_kind(declaration), AstKind::ImportDeclaration(import)
                    if matches!(import.source.value.as_str(), Some("module" | "node:module")))
        })
    }

    /// Whether a call loads a module through a loader `native_loader`
    /// accepts.
    fn loads_natively(&self, call: &'a CallExpression<'a>) -> bool {
        match call.callee.get_inner_expression() {
            Expression::CallExpression(factory) => {
                self.native_loader(factory.node_id.get()) == Some(None)
            }
            Expression::Identifier(identifier) => self
                .resolved(identifier)
                .and_then(|symbol| self.initializer(symbol))
                .is_some_and(|init| match init.get_inner_expression() {
                    Expression::CallExpression(factory) => self
                        .native_loader(factory.node_id.get())
                        .is_some_and(|loader| loader.is_some()),
                    _ => false,
                }),
            _ => false,
        }
    }

    /// The built-in module, by the root of its name, an expression is: one
    /// Node's loader returned by a literal name, a namespace or default import
    /// of one, or a copy a `LoaderGuard::wrapper` made of one, and whether it
    /// is such a copy.
    fn builtin_module(
        &self,
        expression: &'a Expression<'a>,
        depth: usize,
    ) -> Option<(&'a str, bool)> {
        if !self.context.native_modules || depth > MAX_LOCATION_DEPTH {
            return None;
        }
        match inner(expression) {
            Expression::CallExpression(call) => {
                let module = call.arguments.first().and_then(Argument::as_expression);
                if self.is_global(&call.callee, "require") || self.loads_natively(call) {
                    return module
                        .and_then(literal_text)
                        .filter(|specifier| builtin_module(specifier))
                        .map(|specifier| (builtin_root(specifier), false));
                }
                let (root, _) = self.builtin_module(module?, depth + 1)?;
                self.guard.wrapper(call).then_some((root, true))
            }
            Expression::Identifier(identifier) => {
                let symbol = self.resolved(identifier)?;
                let declaration = self.scoping.symbol_declaration(symbol);
                match (
                    self.nodes.kind(declaration),
                    self.nodes.parent_kind(declaration),
                ) {
                    (
                        AstKind::ImportNamespaceSpecifier(_) | AstKind::ImportDefaultSpecifier(_),
                        AstKind::ImportDeclaration(import),
                    ) => import
                        .source
                        .value
                        .as_str()
                        .filter(|source| builtin_module(source))
                        .map(|source| (builtin_root(source), false)),
                    _ => self.builtin_module(self.initializer(symbol)?, depth + 1),
                }
            }
            expression => {
                let (object, name) = expression_property(expression)?;
                if name != "default" {
                    return None;
                }
                self.builtin_module(object, depth + 1)
            }
        }
    }

    /// Whether a method called on `object` is Node's own, under the heuristic
    /// model: the object is a built-in module and no file in the action may
    /// replace that member of it. A wrapper may rename members, so a copy
    /// counts only for a module nothing patches.
    fn native_method(&self, object: &'a Expression<'a>, name: &str) -> bool {
        self.builtin_module(object, 0)
            .is_some_and(|(module, copy)| {
                !self.context.patched_builtins.iter().any(|patch| {
                    patch.split_once(':').is_some_and(|(patched, member)| {
                        patched == module && (copy || member == name || member == "*")
                    })
                })
            })
    }

    /// Whether an expression is true only on Windows: `process.platform`
    /// compared for equality with `'win32'`, or a variable only ever holding
    /// that comparison.
    fn windows_test(&self, expression: &'a Expression<'a>, depth: usize) -> bool {
        if depth > MAX_LOCATION_DEPTH {
            return false;
        }
        match inner(expression) {
            Expression::BinaryExpression(binary)
                if matches!(
                    binary.operator,
                    BinaryOperator::StrictEquality | BinaryOperator::Equality
                ) =>
            {
                let platform = |side: &'a Expression<'a>| {
                    expression_property(inner(side)).is_some_and(|(object, name)| {
                        name == "platform" && self.guard.process_object(object, false, 0)
                    })
                };
                let windows = |side: &'a Expression<'a>| literal_text(side) == Some("win32");
                platform(&binary.left) && windows(&binary.right)
                    || windows(&binary.left) && platform(&binary.right)
            }
            Expression::Identifier(identifier) => self
                .resolved(identifier)
                .and_then(|symbol| self.guard.alias_value(symbol))
                .is_some_and(|init| self.windows_test(init, depth + 1)),
            _ => false,
        }
    }

    /// The built-in module a variable only ever holds from a bundler's
    /// table: see `LoaderGuard::module_table`.
    fn bundled_builtin(&self, expression: &'a Expression<'a>, depth: usize) -> Option<&'a str> {
        if !self.context.native_modules || depth > MAX_LOCATION_DEPTH {
            return None;
        }
        match inner(expression) {
            Expression::CallExpression(call) => self.guard.bundled_builtin(call),
            Expression::Identifier(identifier) => self.bundled_builtin(
                self.resolved(identifier)
                    .and_then(|symbol| self.guard.alias_value(symbol))?,
                depth + 1,
            ),
            _ => None,
        }
    }

    /// Whether an expression is Node's `assert` module with every member
    /// in place, under the heuristic model of `native_method`. A replaced
    /// member may be the one the expression reaches the module through.
    fn native_assert(&self, expression: &'a Expression<'a>) -> bool {
        self.builtin_module(expression, 0)
            .map(|(module, _)| module)
            .or_else(|| self.bundled_builtin(expression, 0))
            == Some("assert")
            && !self
                .context
                .patched_builtins
                .iter()
                .any(|patch| patch.starts_with("assert:"))
    }

    /// Whether a statement declares a function, under any labels, which
    /// is hoisted above the statements before it.
    fn hoisted(mut statement: &'a Statement<'a>) -> bool {
        loop {
            match statement {
                Statement::FunctionDeclaration(_) => return true,
                Statement::LabeledStatement(labeled) => statement = &labeled.body,
                _ => return false,
            }
        }
    }

    /// Whether a statement is Node's `assert` or `assert.ok` on a
    /// `windows_test`, which throws on every other platform.
    fn asserts_windows(&self, statement: &'a Statement<'a>) -> bool {
        let Statement::ExpressionStatement(statement) = statement else {
            return false;
        };
        let Expression::CallExpression(call) = inner(&statement.expression) else {
            return false;
        };
        call.arguments
            .first()
            .and_then(Argument::as_expression)
            .is_some_and(|test| self.windows_test(test, 0))
            && (self.native_assert(&call.callee)
                || expression_property(inner(&call.callee))
                    .is_some_and(|(object, name)| name == "ok" && self.native_assert(object)))
    }

    /// The code only a Windows runner reaches, which is outside what this
    /// analysis models: the branch an `if` takes on a `windows_test`, and
    /// the statements that follow, in the same block, Node's `assert` on
    /// one. A function declared among those is hoisted above the assertion,
    /// so it stays. This rests on `process.platform` being Node's own, a
    /// heuristic model the action withdraws by visibly replacing it or the
    /// loader.
    fn windows_only_spans(&self) -> Vec<(u32, u32)> {
        if !self.context.native_modules
            || self.guard.replaces_platform()
            || self
                .context
                .patched_builtins
                .iter()
                .any(|patch| patch == PLATFORM_PATCH)
        {
            return Vec::new();
        }
        let mut spans = Vec::new();
        for node in self.nodes.iter() {
            let statements = match node.kind() {
                AstKind::IfStatement(statement) => {
                    if self.windows_test(&statement.test, 0) {
                        let span = statement.consequent.span();
                        spans.push((span.start, span.end));
                    }
                    continue;
                }
                AstKind::FunctionBody(body) => &body.statements,
                AstKind::BlockStatement(block) => &block.body,
                _ => continue,
            };
            let Some(asserted) = statements
                .iter()
                .position(|statement| self.asserts_windows(statement))
            else {
                continue;
            };
            spans.extend(
                statements[asserted + 1..]
                    .iter()
                    .filter(|statement| !Self::hoisted(statement))
                    .map(|statement| {
                        let span = statement.span();
                        (span.start, span.end)
                    }),
            );
        }
        // Syntax nests, so a span starting inside another ends inside it:
        // dropping those leaves disjoint spans a search can cover.
        spans.sort_unstable_by_key(|(start, end)| (*start, std::cmp::Reverse(*end)));
        let mut disjoint: Vec<(u32, u32)> = Vec::with_capacity(spans.len());
        for span in spans {
            if disjoint.last().is_none_or(|outer| outer.1 <= span.0) {
                disjoint.push(span);
            }
        }
        disjoint
    }

    fn windows_only(&self, span: Span) -> bool {
        let after = self
            .windows_only
            .partition_point(|(start, _)| *start <= span.start);
        after
            .checked_sub(1)
            .is_some_and(|index| span.end <= self.windows_only[index].1)
    }

    /// Propagates location provenance from every seed through the values
    /// that carry it.
    fn trace(&mut self) {
        let pending: Vec<NodeId> = self
            .nodes
            .iter()
            .map(|node| node.id())
            .filter(|node| self.is_seed(*node) && !self.windows_only(self.span(*node)))
            .collect();
        self.propagate(pending, Vec::new());
    }

    fn propagate(&mut self, mut pending: Vec<NodeId>, mut taints: Vec<Taint<'a>>) {
        let mut continued = HashSet::new();
        let mut instantiated = HashSet::new();
        let mut holders = HashSet::new();
        loop {
            while let Some(taint) = taints.pop() {
                match taint {
                    Taint::Holder(object) => {
                        let span = object.span();
                        if holders.insert((span.start, span.end)) {
                            self.container(object, &mut taints);
                        }
                    }
                    Taint::Node(node) => pending.push(node),
                    Taint::Symbol(symbol) => {
                        if self.tainted_symbols.insert(symbol) {
                            pending.extend(
                                self.scoping
                                    .get_resolved_references(symbol)
                                    .filter(|reference| reference.is_read())
                                    .map(|reference| reference.node_id()),
                            );
                        }
                    }
                    Taint::Field(owner, name) => {
                        if !self.tainted_fields.insert((owner, name)) {
                            continue;
                        }
                        let (named, unnamed): (Vec<NodeId>, &[NodeId]) = match name {
                            Some(name) => (
                                self.members.get(name).cloned().unwrap_or_default(),
                                &self.unnamed_members,
                            ),
                            // Every field of an unidentified object would be
                            // every field.
                            None if owner == Owner::Unknown => (Vec::new(), &[]),
                            None => (
                                self.members.values().flatten().copied().collect(),
                                &self.unnamed_members,
                            ),
                        };
                        pending.extend(named.into_iter().filter(|read| {
                            self.holds(owner, name.is_some(), self.read_owner(*read))
                        }));
                        pending.extend(
                            unnamed
                                .iter()
                                .copied()
                                .filter(|read| self.holds(owner, false, self.read_owner(*read))),
                        );
                        if matches!(owner, Owner::Global(..) | Owner::AnyGlobal) {
                            pending.extend(self.global_holders(owner));
                        }
                        // An instance carries its class's fields wherever it
                        // goes.
                        // A method that returns a location given one does
                        // not make its instances hold one.
                        if let Owner::Symbol(class) = owner
                            && self.is_class(class)
                            && !name.is_some_and(|name| self.plain_method(owner, name))
                            && instantiated.insert(class)
                        {
                            pending.extend(
                                self.scoping
                                    .get_resolved_references(class)
                                    .map(|reference| reference.node_id())
                                    .filter_map(|node| {
                                        let parent = self.nodes.parent_id(node);
                                        matches!(self.nodes.kind(parent), AstKind::NewExpression(construction)
                                            if construction.callee.span() == self.span(node))
                                        .then_some(parent)
                                    }),
                            );
                        }
                    }
                }
            }
            let Some(node) = pending.pop() else {
                break;
            };
            if self.windows_only(self.span(node)) {
                continue;
            }
            if self.tainted_nodes.insert(node) {
                self.flow(node, &mut continued, &mut taints);
            }
        }
        self.tainted_spans = self
            .tainted_nodes
            .iter()
            .map(|node| {
                let span = self.span(*node);
                (span.start, span.end)
            })
            .collect();
        self.tainted_spans.sort_unstable();
    }

    /// Records what a tainted node's value reaches before its statement
    /// ends. `continued` holds the nodes already followed upward: past one,
    /// every tainted child flows the same way.
    fn flow(&self, node: NodeId, continued: &mut HashSet<NodeId>, taints: &mut Vec<Taint<'a>>) {
        match self.nodes.kind(node) {
            AstKind::BindingProperty(property) => {
                taints.extend(self.symbols_in(property.value.span()));
                return;
            }
            AstKind::AssignmentTargetPropertyIdentifier(property) => {
                taints.extend(self.symbols_in(property.binding.span));
                return;
            }
            AstKind::AssignmentTargetPropertyProperty(property) => {
                taints.extend(self.symbols_in(property.binding.span()));
                return;
            }
            _ => {}
        }
        let mut child = self.span(node);
        for current in self.nodes.ancestor_ids(node) {
            let within = |outer: Span| contains(outer, child);
            let continues = match self.nodes.kind(current) {
                AstKind::VariableDeclarator(declarator) => {
                    if declarator
                        .init
                        .as_ref()
                        .is_some_and(|init| within(init.span()))
                    {
                        taints.extend(self.symbols_in(declarator.id.span()));
                    }
                    false
                }
                AstKind::AssignmentExpression(assignment) => {
                    let right = within(assignment.right.span());
                    if right {
                        self.assignment_targets(&assignment.left, taints);
                    }
                    right
                }
                AstKind::ForOfStatement(statement) => {
                    if within(statement.right.span()) {
                        taints.extend(self.symbols_in(statement.left.span()));
                    }
                    false
                }
                AstKind::ForInStatement(statement) => {
                    if within(statement.right.span()) {
                        taints.extend(self.symbols_in(statement.left.span()));
                    }
                    false
                }
                AstKind::FormalParameter(parameter) => {
                    if parameter
                        .initializer
                        .as_ref()
                        .is_some_and(|initializer| within(initializer.span()))
                    {
                        taints.extend(self.symbols_in(parameter.pattern.span()));
                    }
                    false
                }
                AstKind::AssignmentPattern(pattern) => {
                    if within(pattern.right.span()) {
                        taints.extend(self.symbols_in(pattern.left.span()));
                    }
                    false
                }
                AstKind::AssignmentTargetWithDefault(target) => {
                    if within(target.init.span()) {
                        taints.extend(self.symbols_in(target.binding.span()));
                    }
                    false
                }
                AstKind::AssignmentTargetPropertyIdentifier(property) => {
                    if property
                        .init
                        .as_ref()
                        .is_some_and(|init| within(init.span()))
                    {
                        taints.extend(self.symbols_in(property.binding.span));
                    }
                    false
                }
                // A native loader's base only sets where it resolves from;
                // what it loads draws on a location only as `is_seed` says.
                AstKind::CallExpression(call)
                    if !within(call.callee.span()) && self.native_loader(current).is_some() =>
                {
                    false
                }
                AstKind::CallExpression(call) => {
                    self.call_flow(&call.callee, &call.arguments, child, taints);
                    if self
                        .identity_call_argument(call)
                        .is_some_and(|argument| within(argument.span()))
                    {
                        taints.push(Taint::Node(current));
                    }
                    within(call.callee.span()) || !self.is_known_function(&call.callee)
                }
                // Numbers and booleans are not paths.
                AstKind::BinaryExpression(binary) => binary.operator == BinaryOperator::Addition,
                AstKind::UnaryExpression(_)
                | AstKind::UpdateExpression(_)
                | AstKind::PrivateInExpression(_) => false,
                AstKind::ConditionalExpression(conditional) => !within(conditional.test.span()),
                AstKind::StaticMemberExpression(_)
                | AstKind::ComputedMemberExpression(_)
                | AstKind::PrivateFieldExpression(_) => {
                    let known = self.calls_known_method(current);
                    // Reading a field of a located object runs a getter
                    // defining it on that object with the object as `this`,
                    // and calling a method on it runs the method so.
                    if let Some((object, name)) = self.member_parts_of(current)
                        && within(object.span())
                    {
                        if !known && self.called(current).is_some() {
                            for function in self.member_methods(object, name) {
                                self.this_references(function, taints);
                            }
                        }
                        let owner = self.owner_of(object);
                        let getters: Vec<NodeId> = match name {
                            Some(name) => self
                                .getters
                                .get(&Some(name))
                                .into_iter()
                                .chain(self.getters.get(&None))
                                .flatten()
                                .copied()
                                .collect::<Vec<_>>(),
                            None => self.getters.values().flatten().copied().collect(),
                        }
                        .into_iter()
                        .filter(|(defined, _)| {
                            *defined == Owner::Unknown
                                || *defined == owner
                                    && !matches!(owner, Owner::Unknown | Owner::Receiver)
                        })
                        .map(|(_, getter)| getter)
                        .collect();
                        for getter in getters {
                            self.this_references(getter, taints);
                        }
                    }
                    if known {
                        // The method's `this` is the located receiver.
                        taints.extend(self.receiver_references(current));
                    }
                    !known
                }
                AstKind::NewExpression(call) => {
                    self.call_flow(&call.callee, &call.arguments, child, taints);
                    true
                }
                AstKind::ReturnStatement(_) => {
                    if let Some(function) = self.enclosing_function(current) {
                        self.returned(function, taints);
                    }
                    false
                }
                AstKind::ArrowFunctionExpression(arrow) => {
                    if arrow
                        .body
                        .as_expression()
                        .is_some_and(|body| within(body.span()))
                    {
                        self.returned(current, taints);
                    }
                    false
                }
                AstKind::PropertyDefinition(property) => {
                    if property
                        .value
                        .as_ref()
                        .is_some_and(|value| within(value.span()))
                        && let Some(name) = key_name(&property.key)
                    {
                        taints.push(Taint::Field(self.class_owner_of(current), Some(name)));
                    }
                    false
                }
                AstKind::ExpressionStatement(_)
                | AstKind::IfStatement(_)
                | AstKind::WhileStatement(_)
                | AstKind::DoWhileStatement(_)
                | AstKind::ForStatement(_)
                | AstKind::SwitchStatement(_)
                | AstKind::SwitchCase(_)
                | AstKind::ThrowStatement(_)
                | AstKind::BlockStatement(_)
                | AstKind::TryStatement(_)
                | AstKind::CatchClause(_)
                | AstKind::LabeledStatement(_)
                | AstKind::WithStatement(_)
                | AstKind::VariableDeclaration(_)
                | AstKind::FunctionBody(_)
                | AstKind::Function(_)
                | AstKind::Class(_)
                | AstKind::ClassBody(_)
                | AstKind::MethodDefinition(_)
                | AstKind::StaticBlock(_)
                | AstKind::ExportDefaultDeclaration(_)
                | AstKind::ExportNamedDeclaration(_)
                | AstKind::ImportExpression(_)
                | AstKind::Program(_) => false,
                _ => true,
            };
            if !continues || !continued.insert(current) {
                break;
            }
            child = self.span(current);
        }
    }

    /// What a tainted callee, receiver or argument reaches through a call.
    fn call_flow(
        &self,
        callee: &'a Expression<'a>,
        arguments: &'a [Argument<'a>],
        child: Span,
        taints: &mut Vec<Taint<'a>>,
    ) {
        // A function this file does not define may hand what it is given,
        // or a value derived from its located receiver, to its callbacks,
        // as arguments or as what they are called on.
        if contains(callee.span(), child) || !self.is_known_function(callee) {
            for argument in arguments {
                for function in self.callback_functions(argument) {
                    if let Some(params) = self.parameters(function) {
                        taints.extend(self.symbols_in(params.span));
                    }
                    self.this_references(function, taints);
                }
            }
        }
        if contains(callee.span(), child) {
            return;
        }
        let index = arguments.partition_point(|argument| argument.span().end <= child.start);
        if !arguments
            .get(index)
            .is_some_and(|argument| contains(argument.span(), child))
        {
            return;
        }
        let mut any_parameter = matches!(arguments[index], Argument::SpreadElement(_));
        let mut functions: Vec<NodeId> = Vec::new();
        match inner(callee) {
            Expression::Identifier(identifier) => {
                if let Some(symbol) = self.resolved(identifier) {
                    functions.extend(self.callee_functions(symbol));
                    // A parameter called with a location may be the callback
                    // that settles the call its function was passed to.
                    let declaration = self.scoping.symbol_declaration(symbol);
                    if matches!(self.nodes.kind(declaration), AstKind::FormalParameter(_))
                        && let Some(function) = self.enclosing_function(declaration)
                    {
                        taints.extend(
                            self.value_bindings(function)
                                .into_iter()
                                .filter(|taint| matches!(taint, Taint::Node(_))),
                        );
                    }
                }
            }
            Expression::FunctionExpression(function) => functions.push(function.node_id.get()),
            Expression::ArrowFunctionExpression(function) => {
                functions.push(function.node_id.get());
            }
            expression => {
                if let Some((object, name)) = expression_property(expression) {
                    if matches!(name, "call" | "apply" | "bind") {
                        any_parameter = true;
                        for function in self.held_functions(object) {
                            // Its first argument is what it is called on.
                            self.this_references(function, taints);
                            functions.push(function);
                        }
                    } else if self.native_method(object, name) {
                        // Node's own methods, under the heuristic model: no
                        // function this file defines is one.
                    } else {
                        let owner = self.store_owner(object);
                        functions.extend(
                            self.methods
                                .get(name)
                                .into_iter()
                                .flatten()
                                .filter(|(method_owner, _)| {
                                    owner == Owner::Unknown
                                        || *method_owner == owner
                                        || *method_owner == Owner::Unknown
                                })
                                .map(|(_, function)| *function),
                        );
                        if MUTATING_METHODS.contains(&name) {
                            self.container(object, taints);
                        }
                        if STORING_FUNCTIONS.contains(&name)
                            && index > 0
                            && let Some(target) =
                                arguments.first().and_then(Argument::as_expression)
                        {
                            taints.push(Taint::Field(self.store_owner(target), None));
                            self.container(target, taints);
                        }
                    }
                }
            }
        }
        for function in functions {
            let Some(params) = self.parameters(function) else {
                continue;
            };
            if any_parameter {
                taints.extend(self.symbols_in(params.span));
            } else if let Some(parameter) = params.items.get(index) {
                taints.extend(self.symbols_in(parameter.pattern.span()));
            } else if let Some(rest) = &params.rest {
                taints.extend(self.symbols_in(rest.span));
            }
            taints.extend(self.arguments_object(function));
        }
    }

    /// Whether a callee is a function in this file, whose result carries a
    /// location only through what it returns.
    fn is_known_function(&self, callee: &'a Expression<'a>) -> bool {
        match inner(callee) {
            Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_) => true,
            Expression::Identifier(identifier) => self.resolved(identifier).is_some_and(|symbol| {
                !self.is_written(symbol)
                    && self
                        .functions
                        .get(&symbol)
                        .is_some_and(|functions| !functions.is_empty())
            }),
            // A method of a class or object in this file, unless something
            // else may have been stored under its name.
            callee => expression_property(callee).is_some_and(|(object, name)| {
                let owner = self.owner_of(object);
                matches!(owner, Owner::Symbol(_) | Owner::Node(_))
                    && self
                        .methods
                        .get(name)
                        .is_some_and(|methods| methods.iter().any(|(method, _)| *method == owner))
                    && [owner, Owner::Unknown].iter().all(|owner| {
                        !self.redefined.contains(&(*owner, Some(name)))
                            && !self.redefined.contains(&(*owner, None))
                    })
                    && !self
                        .stores
                        .get(name)
                        .into_iter()
                        .flatten()
                        .any(|(store, value)| {
                            (*store == owner || *store == Owner::Unknown)
                                && !value.is_some_and(|value| {
                                    matches!(
                                        inner(value),
                                        Expression::FunctionExpression(_)
                                            | Expression::ArrowFunctionExpression(_)
                                    )
                                })
                        })
            }),
        }
    }

    /// Whether a member expression is a call of a method this file defines,
    /// which returns a location only through what it returns, whatever its
    /// receiver holds.
    fn calls_known_method(&self, member: NodeId) -> bool {
        let span = self.span(member);
        let mut callee = member;
        for parent in self.nodes.ancestor_ids(member) {
            match self.nodes.kind(parent) {
                AstKind::ParenthesizedExpression(_) => callee = parent,
                AstKind::CallExpression(call) if call.callee.span() == self.span(callee) => {
                    return inner(&call.callee).span() == span
                        && self.is_known_function(&call.callee);
                }
                _ => return false,
            }
        }
        false
    }

    /// Whether a field is only ever an ordinary method, which runs only
    /// when called by name.
    fn plain_method(&self, owner: Owner<'a>, name: &str) -> bool {
        let methods: Vec<NodeId> = self
            .methods
            .get(name)
            .into_iter()
            .flatten()
            .filter(|(method, _)| *method == owner)
            .map(|(_, function)| *function)
            .collect();
        !IMPLICIT_METHODS.contains(&name)
            && !methods.is_empty()
            && methods
                .iter()
                .all(|function| !self.accessors.contains(function))
    }

    /// The `this` references of the methods a known method call reaches.
    fn receiver_references(&self, member: NodeId) -> Vec<Taint<'a>> {
        let Some((object, name)) = member_property(self.nodes.kind(member)) else {
            return Vec::new();
        };
        let owner = self.owner_of(object);
        let functions: Vec<NodeId> = self
            .methods
            .get(name)
            .into_iter()
            .flatten()
            .filter(|(method, _)| *method == owner || *method == Owner::Unknown)
            .map(|(_, function)| *function)
            .collect();
        let mut taints = Vec::new();
        for function in functions {
            self.this_references(function, &mut taints);
        }
        taints
    }

    /// The `this` references of a function's own body.
    fn this_references(&self, function: NodeId, taints: &mut Vec<Taint<'a>>) {
        if !matches!(self.nodes.kind(function), AstKind::Function(_)) {
            return;
        }
        let span = self.span(function);
        let first = self
            .receivers
            .partition_point(|(start, _)| *start < span.start);
        for (start, this) in &self.receivers[first..] {
            if *start >= span.end {
                break;
            }
            // `this` belongs to the nearest function that is not an arrow.
            if self
                .nodes
                .ancestor_ids(*this)
                .find(|ancestor| matches!(self.nodes.kind(*ancestor), AstKind::Function(_)))
                == Some(function)
            {
                taints.push(Taint::Node(*this));
            }
        }
    }

    /// The field an object literal describes, when it is a property
    /// descriptor: an argument of a `defineProperty` call, a value of an
    /// argument of a `defineProperties` or `create` call, or a variable
    /// passed as one. `Some(None)` is a descriptor of a field this analysis
    /// cannot name.
    fn described(&self, literal: NodeId) -> Option<(Owner<'a>, Option<&'a str>)> {
        let mut current = literal;
        let mut key = None;
        for _ in 0..=MAX_LOCATION_DEPTH {
            let parent = self.nodes.parent_id(current);
            match self.nodes.kind(parent) {
                AstKind::ParenthesizedExpression(_) => current = parent,
                AstKind::ObjectProperty(property) if key.is_none() => {
                    key = Some(self.property_key(&property.key));
                    current = self.nodes.parent_id(parent);
                }
                AstKind::CallExpression(call) => return self.describes(call, current, key),
                AstKind::VariableDeclarator(declarator) => {
                    let BindingPattern::BindingIdentifier(binding) = &declarator.id else {
                        return None;
                    };
                    let symbol = binding.symbol_id.get()?;
                    let fields: Vec<(Owner<'a>, Option<&'a str>)> = self
                        .scoping
                        .get_resolved_references(symbol)
                        .filter_map(|reference| {
                            let node = reference.node_id();
                            match self.nodes.parent_kind(node) {
                                AstKind::CallExpression(call) => self.describes(call, node, key),
                                _ => None,
                            }
                        })
                        .collect();
                    return match fields.as_slice() {
                        [] => None,
                        [field] => Some(*field),
                        _ => Some((Owner::Unknown, None)),
                    };
                }
                _ => return None,
            }
        }
        None
    }

    /// The object and field `call` describes with `argument`, when it is a
    /// descriptor of one, or a map of them whose value `key` names. What
    /// `create` makes has no owner this analysis can name.
    fn describes(
        &self,
        call: &'a CallExpression<'a>,
        argument: NodeId,
        key: Option<Option<&'a str>>,
    ) -> Option<(Owner<'a>, Option<&'a str>)> {
        let span = self.span(argument);
        let index = call
            .arguments
            .iter()
            .position(|argument| argument.span() == span)?;
        let target = || {
            call.arguments
                .first()
                .and_then(Argument::as_expression)
                .map_or(Owner::Unknown, |target| self.store_owner(target))
        };
        match (expression_property(inner(&call.callee))?.1, key) {
            ("defineProperty", None) if index == 2 => Some((
                target(),
                call.arguments
                    .get(1)
                    .and_then(Argument::as_expression)
                    .and_then(|name| self.constant_key(name)),
            )),
            ("defineProperties", Some(name)) if index == 1 => Some((target(), name)),
            ("create", Some(name)) if index == 1 => Some((Owner::Unknown, name)),
            _ => None,
        }
    }

    /// The call whose callee is `node`, through parentheses.
    fn called(&self, node: NodeId) -> Option<&'a CallExpression<'a>> {
        let mut callee = node;
        for parent in self.nodes.ancestor_ids(node) {
            match self.nodes.kind(parent) {
                AstKind::ParenthesizedExpression(_) => callee = parent,
                AstKind::CallExpression(call) if call.callee.span() == self.span(callee) => {
                    return Some(call);
                }
                _ => return None,
            }
        }
        None
    }

    /// The functions an expression may hold: an inline function, one bound
    /// to a variable, or a method stored under the field it names.
    fn held_functions(&self, expression: &'a Expression<'a>) -> Vec<NodeId> {
        match inner(expression) {
            Expression::FunctionExpression(function) => vec![function.node_id.get()],
            Expression::ArrowFunctionExpression(function) => vec![function.node_id.get()],
            Expression::Identifier(identifier) => self
                .resolved(identifier)
                .map(|symbol| self.callee_functions(symbol))
                .unwrap_or_default(),
            expression => match self.member_parts(expression) {
                Some((object, Some(name))) => self.member_methods(object, Some(name)),
                _ => Vec::new(),
            },
        }
    }

    /// The methods a field read from `object` may hold: those stored on
    /// that object, or through one this analysis cannot identify, under
    /// the field's name or any name.
    fn member_methods(&self, object: &'a Expression<'a>, name: Option<&str>) -> Vec<NodeId> {
        let owner = self.owner_of(object);
        let methods: Vec<&(Owner<'a>, NodeId)> = match name {
            Some(name) => self.methods.get(name).into_iter().flatten().collect(),
            None => self.methods.values().flatten().collect(),
        };
        methods
            .into_iter()
            .filter(|(method, _)| {
                *method == Owner::Unknown
                    || *method == owner && !matches!(owner, Owner::Unknown | Owner::Receiver)
            })
            .map(|(_, function)| *function)
            .collect()
    }

    /// What holds a value stored into `this` at `node`: the object literal
    /// whose method it is, and whatever its function is called on,
    /// constructed as, or bound or applied to. A class's instances carry
    /// its fields already.
    fn this_holders(&self, node: NodeId, taints: &mut Vec<Taint<'a>>) {
        match self.this_owner(node) {
            Owner::Symbol(symbol) if !self.is_class(symbol) => taints.push(Taint::Symbol(symbol)),
            Owner::Node(value)
                if matches!(self.nodes.kind(value), AstKind::ObjectExpression(_)) =>
            {
                taints.push(Taint::Node(value));
            }
            _ => {}
        }
        let Some(function) = self
            .nodes
            .ancestor_ids(node)
            .find(|ancestor| matches!(self.nodes.kind(*ancestor), AstKind::Function(_)))
        else {
            return;
        };
        for binding in self.value_bindings(function) {
            match binding {
                Taint::Symbol(symbol) => {
                    for reference in self.scoping.get_resolved_references(symbol) {
                        self.bound_receivers(reference.node_id(), taints);
                    }
                }
                Taint::Field(_, name) => {
                    let members = match name {
                        Some(name) => self.members.get(name).cloned().unwrap_or_default(),
                        None => self.unnamed_members.clone(),
                    };
                    for member in members {
                        if self.called(member).is_some()
                            && let Some((object, _)) = self.member_parts_of(member)
                        {
                            taints.push(Taint::Holder(object));
                        }
                        self.bound_receivers(member, taints);
                    }
                }
                Taint::Node(call) => self.bound_receivers_of(call, function, taints),
                Taint::Holder(_) => {}
            }
        }
    }

    /// The receivers a function at `node` is given: the instance `new`
    /// creates, or the arguments of a call it is passed to, or bound or
    /// applied through.
    fn bound_receivers(&self, node: NodeId, taints: &mut Vec<Taint<'a>>) {
        let parent = self.nodes.parent_id(node);
        match self.nodes.kind(parent) {
            AstKind::NewExpression(construction)
                if construction.callee.span() == self.span(node) =>
            {
                taints.push(Taint::Node(parent));
            }
            AstKind::CallExpression(_) => self.bound_receivers_of(parent, node, taints),
            AstKind::StaticMemberExpression(_) | AstKind::ComputedMemberExpression(_)
                if self
                    .member_parts_of(parent)
                    .is_some_and(|(object, _)| object.span() == self.span(node)) =>
            {
                if let Some(call) = self.called(parent) {
                    taints.extend(
                        call.arguments
                            .iter()
                            .filter_map(Argument::as_expression)
                            .map(Taint::Holder),
                    );
                }
            }
            _ => {}
        }
    }

    /// The other arguments of a call a function is passed to, any of which
    /// may be what it is called on.
    fn bound_receivers_of(&self, call: NodeId, function: NodeId, taints: &mut Vec<Taint<'a>>) {
        let AstKind::CallExpression(call) = self.nodes.kind(call) else {
            return;
        };
        let span = self.span(function);
        if !call
            .arguments
            .iter()
            .any(|argument| contains(argument.span(), span))
        {
            return;
        }
        taints.extend(
            call.arguments
                .iter()
                .filter(|argument| !contains(argument.span(), span))
                .filter_map(Argument::as_expression)
                .map(Taint::Holder),
        );
    }

    /// The object and field of a member expression node.
    fn member_parts_of(&self, member: NodeId) -> Option<(&'a Expression<'a>, Option<&'a str>)> {
        match self.nodes.kind(member) {
            AstKind::StaticMemberExpression(member) => {
                Some((&member.object, Some(member.property.name.as_str())))
            }
            AstKind::ComputedMemberExpression(member) => {
                Some((&member.object, self.constant_key(&member.expression)))
            }
            AstKind::PrivateFieldExpression(member) => {
                Some((&member.object, Some(member.field.name.as_str())))
            }
            _ => None,
        }
    }

    /// A callee's receiver and the name its function is known by: an
    /// imported or destructured function's original name, or its own.
    fn callee_name(
        &self,
        callee: &'a Expression<'a>,
    ) -> Option<(Option<&'a Expression<'a>>, &'a str)> {
        match inner(callee) {
            Expression::Identifier(identifier) => {
                let original = self.resolved(identifier).and_then(|symbol| {
                    let declaration = self.scoping.symbol_declaration(symbol);
                    match self.nodes.kind(declaration) {
                        AstKind::ImportSpecifier(specifier) => {
                            Some(specifier.imported.name().as_str())
                        }
                        AstKind::VariableDeclarator(declarator)
                            if !matches!(declarator.id, BindingPattern::BindingIdentifier(_)) =>
                        {
                            self.binding_key(declarator.id.span(), symbol)
                        }
                        _ => None,
                    }
                });
                Some((None, original.unwrap_or(identifier.name.as_str())))
            }
            callee => expression_property(callee).map(|(object, name)| (Some(object), name)),
        }
    }

    /// The functions a variable calls: those bound to it, or to a variable
    /// it aliases.
    fn callee_functions(&self, symbol: SymbolId) -> Vec<NodeId> {
        let mut functions = Vec::new();
        let mut current = Some(symbol);
        let mut depth = 0;
        while let Some(symbol) = current.take()
            && depth < MAX_LOCATION_DEPTH
        {
            functions.extend(self.functions.get(&symbol).into_iter().flatten());
            depth += 1;
            match self.initializer(symbol).map(inner) {
                Some(Expression::Identifier(alias)) => current = self.resolved(alias),
                Some(member) => {
                    if let Some((object, Some(name))) = self.member_parts(member) {
                        functions.extend(self.member_methods(object, Some(name)));
                    }
                }
                None => {}
            }
        }
        functions
    }

    /// The functions an argument passes as a callback: inline, by name, or
    /// as a method stored under the field it reads.
    fn callback_functions(&self, argument: &'a Argument<'a>) -> Vec<NodeId> {
        argument
            .as_expression()
            .map(|expression| self.held_functions(expression))
            .unwrap_or_default()
    }

    fn parameters(&self, function: NodeId) -> Option<&'a FormalParameters<'a>> {
        match self.nodes.kind(function) {
            AstKind::Function(function) => Some(&function.params),
            AstKind::ArrowFunctionExpression(function) => Some(&function.params),
            _ => None,
        }
    }

    fn enclosing_function(&self, node: NodeId) -> Option<NodeId> {
        self.nodes.ancestor_ids(node).find(|ancestor| {
            matches!(
                self.nodes.kind(*ancestor),
                AstKind::Function(_) | AstKind::ArrowFunctionExpression(_)
            )
        })
    }

    /// Whether any tainted node lies within `span`.
    fn is_tainted(&self, span: Span) -> bool {
        let first = self
            .tainted_spans
            .partition_point(|(start, _)| *start < span.start);
        self.tainted_spans[first..]
            .iter()
            .take_while(|(start, _)| *start < span.end)
            .any(|(_, end)| *end <= span.end)
    }

    fn opaque(&self, span: Span) -> String {
        if self.is_tainted(span) {
            UNRESOLVED_LOCATION.to_string()
        } else {
            DYNAMIC_VALUE.to_string()
        }
    }

    fn is_written(&self, symbol: SymbolId) -> bool {
        self.scoping
            .get_resolved_references(symbol)
            .any(|reference| reference.is_write())
    }

    /// Whether a value may change through a field write or a storing call,
    /// so that its initializer does not describe it.
    fn is_mutated(&self, symbol: SymbolId) -> bool {
        self.scoping.get_resolved_references(symbol).any(|reference| {
            let node = reference.node_id();
            let parent = self.nodes.parent_id(node);
            match self.nodes.kind(parent) {
                AstKind::CallExpression(call) => {
                    call.arguments
                        .first()
                        .is_some_and(|argument| argument.span() == self.span(node))
                        && expression_property(inner(&call.callee))
                            .is_some_and(|(_, name)| STORING_FUNCTIONS.contains(&name))
                }
                AstKind::StaticMemberExpression(_)
                | AstKind::ComputedMemberExpression(_)
                | AstKind::PrivateFieldExpression(_) => {
                    let name = member_property(self.nodes.kind(parent)).map(|(_, name)| name);
                    self.store_of(parent).is_some()
                        || matches!(self.nodes.parent_kind(parent), AstKind::CallExpression(call)
                            if call.callee.span() == self.span(parent)
                                && name.is_some_and(|name| MUTATING_METHODS.contains(&name)))
                }
                _ => false,
            }
        })
    }

    /// The initializer of a variable declared alone and never reassigned.
    fn initializer(&self, symbol: SymbolId) -> Option<&'a Expression<'a>> {
        let AstKind::VariableDeclarator(declarator) =
            self.nodes.kind(self.scoping.symbol_declaration(symbol))
        else {
            return None;
        };
        if !matches!(declarator.id, BindingPattern::BindingIdentifier(_)) {
            return None;
        }
        let mut writes = self
            .scoping
            .get_resolved_references(symbol)
            .filter(|reference| reference.is_write());
        match (&declarator.init, writes.next(), writes.next()) {
            (Some(init), None, _) => Some(init),
            // `var x; ... x = value;`, as bundlers initialize modules lazily.
            (None, Some(write), None) => match self.nodes.parent_kind(write.node_id()) {
                AstKind::AssignmentExpression(assignment)
                    if assignment.operator == AssignmentOperator::Assign
                        && assignment.left.span() == self.span(write.node_id()) =>
                {
                    Some(&assignment.right)
                }
                _ => None,
            },
            _ => None,
        }
    }

    /// The value of a symbol with one plain initialization; otherwise only
    /// its provenance.
    fn value_of(&self, symbol: SymbolId, depth: usize) -> String {
        if let Some(cached) = self.values.borrow().get(&symbol) {
            return cached.clone();
        }
        self.values
            .borrow_mut()
            .insert(symbol, DYNAMIC_VALUE.to_string());
        let declaration = self.scoping.symbol_declaration(symbol);
        let value = if self.bound_externally(symbol)
            && let Some(values) = self.external.get(&symbol)
        {
            merge_location_values(values.iter().cloned())
        } else if let Some(init) = self.initializer(symbol) {
            self.evaluate(init, depth + 1)
        } else if self.is_written(symbol) {
            DYNAMIC_VALUE.to_string()
        } else {
            match self.nodes.kind(declaration) {
                AstKind::VariableDeclarator(declarator) => match &declarator.init {
                    Some(init) if self.environment_object(init) => self
                        .binding_key(declarator.id.span(), symbol)
                        .and_then(|name| self.environment_value(name))
                        .unwrap_or_else(|| DYNAMIC_VALUE.to_string()),
                    // A loop variable takes each element of what it iterates.
                    None => match self.nodes.parent_kind(self.nodes.parent_id(declaration)) {
                        AstKind::ForOfStatement(statement)
                            if matches!(declarator.id, BindingPattern::BindingIdentifier(_)) =>
                        {
                            merge_location_values(self.evaluate_words(&statement.right, depth + 1))
                        }
                        _ => DYNAMIC_VALUE.to_string(),
                    },
                    _ => DYNAMIC_VALUE.to_string(),
                },
                AstKind::FormalParameter(_) => self
                    .parameter_value(declaration, depth)
                    .unwrap_or_else(|| DYNAMIC_VALUE.to_string()),
                _ => DYNAMIC_VALUE.to_string(),
            }
        };
        let value = if !is_location_derived(&value) && self.tainted_symbols.contains(&symbol) {
            UNRESOLVED_LOCATION.to_string()
        } else {
            value
        };
        self.values.borrow_mut().insert(symbol, value.clone());
        value
    }

    /// The value a parameter takes at every call of its function, when the
    /// function is only ever called directly and so has no other callers.
    fn parameter_value(&self, parameter: NodeId, depth: usize) -> Option<String> {
        let AstKind::FormalParameter(formal) = self.nodes.kind(parameter) else {
            return None;
        };
        let values: Vec<String> = self
            .parameter_arguments(parameter)?
            .into_iter()
            .map(
                |argument| match argument.or(formal.initializer.as_deref()) {
                    Some(argument) => self.evaluate(argument, depth + 1),
                    None => DYNAMIC_VALUE.to_string(),
                },
            )
            .collect();
        Some(merge_location_values(values))
    }

    /// What a parameter receives at every call of its function, when the
    /// function is only ever called directly; `None` where a call leaves
    /// the argument out.
    fn parameter_arguments(&self, parameter: NodeId) -> Option<Vec<Option<&'a Expression<'a>>>> {
        if let Some(cached) = self.arguments.borrow().get(&parameter) {
            return cached.clone();
        }
        let arguments = self.find_parameter_arguments(parameter);
        self.arguments
            .borrow_mut()
            .insert(parameter, arguments.clone());
        arguments
    }

    fn find_parameter_arguments(
        &self,
        parameter: NodeId,
    ) -> Option<Vec<Option<&'a Expression<'a>>>> {
        let AstKind::FormalParameter(formal) = self.nodes.kind(parameter) else {
            return None;
        };
        if !matches!(formal.pattern, BindingPattern::BindingIdentifier(_)) {
            return None;
        }
        let list = self.nodes.parent_id(parameter);
        let AstKind::FormalParameters(params) = self.nodes.kind(list) else {
            return None;
        };
        let index = params
            .items
            .iter()
            .position(|item| item.span == formal.span)?;
        let function = self.nodes.parent_id(list);
        // An exported function has callers outside this file.
        for kind in self.nodes.ancestor_kinds(function) {
            match kind {
                AstKind::ExportDeclaration(_) | AstKind::ExportDefaultDeclaration(_) => {
                    return None;
                }
                AstKind::VariableDeclarator(_)
                | AstKind::VariableDeclaration(_)
                | AstKind::ParenthesizedExpression(_) => {}
                _ => break,
            }
        }
        let mut calls: Vec<&'a CallExpression<'a>> = Vec::new();
        let mut callee = function;
        for parent in self.nodes.ancestor_ids(function) {
            match self.nodes.kind(parent) {
                AstKind::ParenthesizedExpression(_) => callee = parent,
                AstKind::CallExpression(call) if call.callee.span() == self.span(callee) => {
                    calls.push(call);
                    break;
                }
                _ => break,
            }
        }
        for binding in self.value_bindings(function) {
            let Taint::Symbol(symbol) = binding else {
                return None;
            };
            if self.is_written(symbol) {
                return None;
            }
            for reference in self.scoping.get_resolved_references(symbol) {
                let node = reference.node_id();
                match self.nodes.parent_kind(node) {
                    AstKind::CallExpression(call) if call.callee.span() == self.span(node) => {
                        calls.push(call);
                    }
                    _ => return None,
                }
            }
        }
        if calls.is_empty() {
            return None;
        }
        calls
            .into_iter()
            .map(|call| {
                if call.arguments[..call.arguments.len().min(index + 1)]
                    .iter()
                    .any(|argument| matches!(argument, Argument::SpreadElement(_)))
                {
                    None
                } else {
                    Some(call.arguments.get(index).and_then(Argument::as_expression))
                }
            })
            .collect()
    }

    /// The key an object pattern within `span` binds `symbol` from.
    fn binding_key(&self, span: Span, symbol: SymbolId) -> Option<&'a str> {
        let first = self
            .identifiers
            .partition_point(|(start, _, _)| *start < span.start);
        self.identifiers[first..]
            .iter()
            .take_while(|(start, _, _)| *start < span.end)
            .find_map(|(_, _, node)| match self.nodes.kind(*node) {
                AstKind::BindingIdentifier(binding) if binding.symbol_id.get() == Some(symbol) => {
                    match self.nodes.parent_kind(*node) {
                        AstKind::BindingProperty(property) => key_name(&property.key),
                        _ => None,
                    }
                }
                _ => None,
            })
    }

    /// The value every plain store into a field gives it. An object this
    /// analysis cannot identify may also be a literal defining the field.
    fn field_value(&self, owner: Owner<'a>, name: &'a str, span: Span, depth: usize) -> String {
        if matches!(owner, Owner::Unknown | Owner::Receiver) && self.literal_names.contains(name) {
            return self.opaque(span);
        }
        if let Some(cached) = self.field_values.borrow().get(&(owner, name)) {
            return cached.clone();
        }
        self.field_values
            .borrow_mut()
            .insert((owner, name), UNRESOLVED_LOCATION.to_string());
        let stores: Vec<&Store<'a>> = self
            .stores
            .get(name)
            .into_iter()
            .flatten()
            .filter(|(store_owner, _)| self.holds(*store_owner, true, owner))
            .collect();
        let value = if stores.is_empty() || stores.iter().any(|(_, value)| value.is_none()) {
            self.opaque(span)
        } else {
            merge_location_values(
                stores
                    .iter()
                    .filter_map(|(_, value)| *value)
                    .map(|value| self.evaluate(value, depth + 1))
                    .collect::<Vec<_>>(),
            )
        };
        let value = if is_location_derived(&value) {
            value
        } else {
            UNRESOLVED_LOCATION.to_string()
        };
        self.field_values
            .borrow_mut()
            .insert((owner, name), value.clone());
        value
    }

    /// The object literal an expression is, directly or through a variable
    /// that never changes.
    fn object_literal(&self, expression: &'a Expression<'a>) -> Option<&'a ObjectExpression<'a>> {
        match inner(expression) {
            Expression::ObjectExpression(object) => Some(object),
            Expression::Identifier(identifier) => {
                let symbol = self.resolved(identifier)?;
                if self.is_mutated(symbol) {
                    return None;
                }
                match inner(self.initializer(symbol)?) {
                    Expression::ObjectExpression(object) => Some(object),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn is_array(&self, expression: &'a Expression<'a>) -> bool {
        match inner(expression) {
            Expression::ArrayExpression(_) => true,
            Expression::Identifier(identifier) => self.resolved(identifier).is_some_and(|symbol| {
                self.initializer(symbol)
                    .is_some_and(|init| matches!(inner(init), Expression::ArrayExpression(_)))
                    || self.external_words(symbol).is_some()
            }),
            _ => false,
        }
    }

    fn evaluate(&self, expression: &'a Expression<'a>, depth: usize) -> String {
        let value = if depth > MAX_LOCATION_DEPTH {
            self.opaque(expression.span())
        } else {
            self.evaluate_form(expression, depth)
        };
        let located = is_location_derived(&value);
        if located && value.len() <= MAX_LOCATION_VALUE_BYTES {
            value
        } else if located || self.is_tainted(expression.span()) {
            // Whatever its form, an expression that draws on a location
            // keeps that provenance.
            UNRESOLVED_LOCATION.to_string()
        } else if value.len() > MAX_LOCATION_VALUE_BYTES {
            DYNAMIC_VALUE.to_string()
        } else {
            value
        }
    }

    fn evaluate_form(&self, expression: &'a Expression<'a>, depth: usize) -> String {
        let span = expression.span();
        match inner(expression) {
            Expression::StringLiteral(literal) => literal
                .value
                .as_str()
                .unwrap_or(UNRESOLVED_LOCATION)
                .to_string(),
            Expression::TemplateLiteral(template) => {
                let mut value = String::new();
                for (index, quasi) in template.quasis.iter().enumerate() {
                    value.push_str(
                        quasi
                            .value
                            .cooked
                            .as_ref()
                            .map_or(Some(quasi.value.raw.as_str()), |cooked| cooked.as_str())
                            .unwrap_or(UNRESOLVED_LOCATION),
                    );
                    if let Some(part) = template.expressions.get(index) {
                        value.push_str(&self.evaluate(part, depth + 1));
                    }
                    if value.len() > MAX_LOCATION_VALUE_BYTES {
                        break;
                    }
                }
                value
            }
            Expression::BinaryExpression(binary) if binary.operator == BinaryOperator::Addition => {
                let mut value = self.evaluate(&binary.left, depth + 1);
                if value.len() <= MAX_LOCATION_VALUE_BYTES {
                    value.push_str(&self.evaluate(&binary.right, depth + 1));
                }
                value
            }
            Expression::LogicalExpression(logical) => merge_location_values([
                self.evaluate(&logical.left, depth + 1),
                self.evaluate(&logical.right, depth + 1),
            ]),
            Expression::ConditionalExpression(conditional) => merge_location_values([
                self.evaluate(&conditional.consequent, depth + 1),
                self.evaluate(&conditional.alternate, depth + 1),
            ]),
            Expression::Identifier(identifier) => match self.resolved(identifier) {
                Some(symbol) => self.value_of(symbol, depth),
                None => match identifier.name.as_str() {
                    name if self.rebound.contains(name) => self.opaque(span),
                    "__dirname" => SELF_LOCATION.to_string(),
                    "__filename" => format!("{SELF_LOCATION}/{SELF_FILE}"),
                    _ => DYNAMIC_VALUE.to_string(),
                },
            },
            Expression::CallExpression(call) => self.evaluate_call(call, depth),
            Expression::NewExpression(call) if self.is_global(&call.callee, "URL") => {
                let values = self.evaluate_arguments(&call.arguments, depth);
                let relative = values.first().cloned().unwrap_or_default();
                match values.get(1) {
                    Some(base) if !relative.starts_with('/') && !is_location_derived(&relative) => {
                        let directory = if base.ends_with(SELF_FILE) {
                            dirname_location(base)
                        } else {
                            base.clone()
                        };
                        join_location([directory, relative], true)
                    }
                    _ => relative,
                }
            }
            expression => {
                let Some((object, name)) = expression_property(expression) else {
                    return self.opaque(span);
                };
                if let Some(location) = self.static_location(object, name) {
                    return location;
                }
                if name == "execPath" && self.is_global(object, "process") {
                    return "node".to_string();
                }
                if matches!(name, "href" | "pathname") {
                    return self.evaluate(object, depth + 1);
                }
                if let Some(literal) = self.object_literal(object) {
                    return match self.literal_property(literal, name) {
                        Some(value) => self.evaluate(value, depth + 1),
                        None => self.opaque(span),
                    };
                }
                let owner = self.owner_of(object);
                if self.field_tainted(owner, name) {
                    return self.field_value(owner, name, span, depth);
                }
                self.opaque(span)
            }
        }
    }

    /// The value an object literal's last definition of `name` gives it,
    /// unless a spread, computed key or accessor may be the definition.
    fn literal_property(
        &self,
        literal: &'a ObjectExpression<'a>,
        name: &str,
    ) -> Option<&'a Expression<'a>> {
        for property in literal.properties.iter().rev() {
            let key = property.key()?;
            match key_name(key) {
                Some(key) if key == name => {
                    return property.as_property().map(|property| &property.value);
                }
                Some(_) if !key.is_computed() || matches!(key, PropertyKey::StringLiteral(_)) => {}
                _ => return None,
            }
        }
        None
    }

    fn evaluate_arguments(&self, arguments: &'a [Argument<'a>], depth: usize) -> Vec<String> {
        arguments
            .iter()
            .map(|argument| match argument.as_expression() {
                Some(expression) => self.evaluate(expression, depth + 1),
                None => self.opaque(argument.span()),
            })
            .collect()
    }

    fn evaluate_call(&self, call: &'a CallExpression<'a>, depth: usize) -> String {
        if let Some(argument) = self.identity_call_argument(call) {
            return self.evaluate(argument, depth + 1);
        }
        let span = call.span;
        let Some((receiver, function)) = self.callee_name(&call.callee) else {
            return self.opaque(span);
        };
        if let Some(receiver) = receiver
            && matches!(receiver.get_inner_expression(), Expression::ImportMeta(_))
        {
            if function != "resolve" {
                return self.opaque(span);
            }
            let relative = self.evaluate_arguments(&call.arguments, depth);
            return join_location(
                std::iter::once(SELF_LOCATION.to_string()).chain(relative),
                true,
            );
        }
        let located_receiver = receiver
            .map(|receiver| self.evaluate(receiver, depth + 1))
            .filter(|value| is_location_derived(value));
        let arguments = || self.evaluate_arguments(&call.arguments, depth);
        match (function, receiver) {
            ("join", Some(receiver)) if self.is_array(receiver) => {
                let separator = arguments()
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| ",".to_string());
                if is_location_derived(&separator) {
                    return UNRESOLVED_LOCATION.to_string();
                }
                self.evaluate_words(receiver, depth + 1).join(&separator)
            }
            // Node's `path.join` appends an absolute-looking part; `resolve`
            // restarts at one.
            ("join", _) if located_receiver.is_none() => join_location(arguments(), false),
            ("resolve", _) if located_receiver.is_none() => join_location(arguments(), true),
            ("dirname", _) => dirname_location(
                &located_receiver
                    .or_else(|| arguments().into_iter().next())
                    .unwrap_or_else(|| DYNAMIC_VALUE.to_string()),
            ),
            ("normalize" | "fileURLToPath" | "realpathSync" | "String" | "toString", _) => {
                match located_receiver {
                    Some(receiver) => receiver,
                    None => join_location(arguments(), true),
                }
            }
            ("concat", _) if located_receiver.is_some() => {
                let mut value = located_receiver.unwrap_or_default();
                for argument in arguments() {
                    value.push_str(&argument);
                }
                value
            }
            ("basename" | "extname" | "relative", _) => DYNAMIC_VALUE.to_string(),
            _ => self.opaque(span),
        }
    }

    /// The words of an argument vector.
    fn evaluate_words(&self, expression: &'a Expression<'a>, depth: usize) -> Vec<String> {
        let words = if depth > MAX_LOCATION_DEPTH {
            vec![self.opaque(expression.span())]
        } else {
            self.evaluate_word_form(expression, depth)
        };
        if words.len() <= MAX_LOCATION_WORDS {
            words
        } else {
            vec![self.opaque(expression.span())]
        }
    }

    fn evaluate_word_form(&self, expression: &'a Expression<'a>, depth: usize) -> Vec<String> {
        match inner(expression) {
            Expression::ArrayExpression(array) => {
                let mut words = Vec::new();
                for element in &array.elements {
                    match element {
                        ArrayExpressionElement::SpreadElement(spread) => {
                            words.extend(self.evaluate_words(&spread.argument, depth + 1));
                        }
                        ArrayExpressionElement::Elision(_) => {}
                        element => {
                            if let Some(expression) = element.as_expression() {
                                words.push(self.evaluate(expression, depth + 1));
                            }
                        }
                    }
                    if words.len() > MAX_LOCATION_WORDS {
                        break;
                    }
                }
                words
            }
            Expression::Identifier(identifier) => {
                let Some(symbol) = self.resolved(identifier) else {
                    return vec![self.opaque(expression.span())];
                };
                if let Some(words) = self.external_words(symbol) {
                    return words;
                }
                if let Some(words) = self.words.borrow().get(&symbol) {
                    return words.clone();
                }
                self.words
                    .borrow_mut()
                    .insert(symbol, vec![self.opaque(expression.span())]);
                let words = match self.initializer(symbol) {
                    Some(init) if !self.is_mutated(symbol) => self.evaluate_words(init, depth + 1),
                    _ => vec![self.value_of(symbol, depth + 1)],
                };
                self.words.borrow_mut().insert(symbol, words.clone());
                words
            }
            _ => vec![self.evaluate(expression, depth + 1)],
        }
    }

    /// The `cwd` an options argument sets, or `None` when it sets none.
    fn options_directory(&self, argument: &'a Expression<'a>) -> Option<LocatedDirectory> {
        if self.is_array(argument) {
            return None;
        }
        let Some(object) = self.object_literal(argument) else {
            return self
                .is_tainted(argument.span())
                .then_some(LocatedDirectory::Unresolved);
        };
        for property in object.properties.iter().rev() {
            match property {
                ObjectPropertyKind::ObjectProperty(property) => match key_name(&property.key) {
                    Some("cwd") => {
                        return Some(LocatedDirectory::from_value(
                            &self.evaluate(&property.value, 0),
                        ));
                    }
                    Some(_) => {}
                    None if self.is_tainted(property.span) => {
                        return Some(LocatedDirectory::Unresolved);
                    }
                    None => {}
                },
                ObjectPropertyKind::MethodProperty(method) => match key_name(&method.key) {
                    Some("cwd") => {
                        return Some(LocatedDirectory::from_value(
                            &self.opaque(method.value.span),
                        ));
                    }
                    Some(_) => {}
                    None if self.is_tainted(method.span) => {
                        return Some(LocatedDirectory::Unresolved);
                    }
                    None => {}
                },
                ObjectPropertyKind::SpreadProperty(spread) => {
                    if self.is_tainted(spread.span) {
                        return Some(LocatedDirectory::Unresolved);
                    }
                }
            }
        }
        None
    }

    /// Whether the receiver of an `exec` method is proven to be a regular
    /// expression whose `exec` is the native method: a literal, or a
    /// variable holding only one that nothing can reach to replace the
    /// method, in a file that does not expose `RegExp` itself.
    fn is_regex(&self, receiver: &'a Expression<'a>) -> bool {
        if self.regexp_exposed {
            return false;
        }
        match inner(receiver) {
            Expression::RegExpLiteral(_) => true,
            Expression::Identifier(identifier) => self.resolved(identifier).is_some_and(|symbol| {
                self.initializer(symbol)
                    .is_some_and(|init| self.creates_regex(init))
                    && self.regex_confined(symbol)
            }),
            _ => false,
        }
    }

    fn creates_regex(&self, expression: &'a Expression<'a>) -> bool {
        match inner(expression) {
            Expression::RegExpLiteral(_) => true,
            Expression::NewExpression(call) => self.is_global(&call.callee, "RegExp"),
            Expression::CallExpression(call) => self.is_global(&call.callee, "RegExp"),
            _ => false,
        }
    }

    /// Whether every use of a variable holding a regular expression only
    /// reads it: calls its methods, reads a property other than its
    /// prototype, resets `lastIndex`, or hands it to a string method.
    fn regex_confined(&self, symbol: SymbolId) -> bool {
        self.scoping
            .get_resolved_references(symbol)
            .all(|reference| {
                if reference.is_write() {
                    // The one assignment `initializer` accepted.
                    return true;
                }
                let node = reference.node_id();
                let span = self.span(node);
                let parent = self.nodes.parent_id(node);
                match self.nodes.kind(parent) {
                    AstKind::StaticMemberExpression(_) | AstKind::ComputedMemberExpression(_) => {
                        member_property(self.nodes.kind(parent)).is_some_and(|(_, name)| {
                            REGEX_PROPERTIES.contains(&name)
                                && (self.store_of(parent).is_none() || name == "lastIndex")
                        })
                    }
                    // Only a string method, never a method this file defines
                    // under the same name.
                    AstKind::CallExpression(call) => {
                        call.callee.span() != span
                            && expression_property(inner(&call.callee)).is_some_and(|(_, name)| {
                                REGEX_CONSUMERS.contains(&name) && !self.defines(name)
                            })
                    }
                    AstKind::BinaryExpression(_) | AstKind::UnaryExpression(_) => true,
                    _ => false,
                }
            })
    }

    /// Whether the file can reach `RegExp` or a regular expression's
    /// prototype other than by constructing, calling or testing against it,
    /// so that `RegExp.prototype.exec` may have been replaced. A regular
    /// expression handed to other code is not followed there.
    fn exposes_regexp(&self) -> bool {
        self.nodes.iter().any(|node| {
            let id = node.id();
            match node.kind() {
                // Evaluated code can do anything.
                AstKind::IdentifierReference(reference)
                    if matches!(reference.name.as_str(), "eval" | "Function")
                        && self.resolved(reference).is_none() =>
                {
                    true
                }
                AstKind::IdentifierReference(reference) => {
                    reference.name.as_str() == "RegExp"
                        && self.resolved(reference).is_none()
                        && !match self.nodes.parent_kind(id) {
                            AstKind::NewExpression(call) => call.callee.span() == reference.span,
                            AstKind::CallExpression(call) => call.callee.span() == reference.span,
                            AstKind::BinaryExpression(binary) => {
                                binary.operator == BinaryOperator::Instanceof
                                    && binary.right.span() == reference.span
                            }
                            _ => false,
                        }
                }
                AstKind::StaticMemberExpression(member) => {
                    member.property.name.as_str() == "RegExp"
                        || matches!(
                            member.property.name.as_str(),
                            "__proto__" | "constructor" | "__defineGetter__" | "__defineSetter__"
                        ) && self.is_regex_value(&member.object)
                }
                AstKind::ComputedMemberExpression(member) => {
                    match self.constant_key(&member.expression) {
                        Some(key) => {
                            key == "RegExp"
                                || matches!(key, "__proto__" | "constructor")
                                    && self.is_regex_value(&member.object)
                        }
                        // An unknown global may be `RegExp`.
                        None => {
                            self.is_regex_value(&member.object)
                                || self.owner_of(&member.object) == Owner::Global("globalThis", None)
                        }
                    }
                }
                AstKind::BindingProperty(property) => {
                    self.property_key(&property.key) == Some("RegExp")
                        || property.key.is_computed() && self.unknown_global_key(id, &property.key)
                }
                AstKind::AssignmentTargetPropertyIdentifier(property) => {
                    property.binding.name.as_str() == "RegExp"
                }
                AstKind::AssignmentTargetPropertyProperty(property) => {
                    self.property_key(&property.name) == Some("RegExp")
                        || property.name.is_computed() && self.unknown_global_key(id, &property.name)
                }
                AstKind::StringLiteral(literal) => {
                    literal.value == "RegExp"
                        && matches!(self.nodes.parent_kind(id), AstKind::CallExpression(_))
                }
                AstKind::CallExpression(call) => {
                    let Some((_, name)) = expression_property(inner(&call.callee)) else {
                        return false;
                    };
                    let Some(target) = call.arguments.first().and_then(Argument::as_expression)
                    else {
                        return false;
                    };
                    match name {
                        // Adding data fields leaves `exec` alone.
                        "assign" => {
                            self.is_regex_value(target)
                                && !call.arguments.iter().skip(1).all(|source| {
                                    source
                                        .as_expression()
                                        .and_then(|source| self.object_literal(source))
                                        .is_some_and(|literal| {
                                            literal.properties.iter().all(|property| {
                                                matches!(property.key(), Some(key)
                                                    if !key.is_computed()
                                                        && key_name(key).is_some_and(|key| {
                                                            !matches!(key, "exec" | "__proto__" | "constructor")
                                                        }))
                                            })
                                        })
                                })
                        }
                        "getPrototypeOf" | "setPrototypeOf" | "defineProperty"
                        | "defineProperties" | "set" => self.is_regex_value(target),
                        _ => false,
                    }
                }
                _ => false,
            }
        })
    }

    /// Whether a destructured property reads a global under a key that may
    /// be any name, as a computed member of the global object does.
    fn unknown_global_key(&self, property: NodeId, key: &'a PropertyKey<'a>) -> bool {
        self.property_key(key).is_none()
            && matches!(
                self.read_owner(property),
                Owner::Global("globalThis", None) | Owner::AnyGlobal
            )
    }

    /// Whether an expression is a regular expression: constructed there, or
    /// held by a variable initialized with one.
    fn is_regex_value(&self, expression: &'a Expression<'a>) -> bool {
        self.creates_regex(expression)
            || matches!(inner(expression), Expression::Identifier(identifier)
                if self
                    .resolved(identifier)
                    .and_then(|symbol| self.initializer(symbol))
                    .is_some_and(|init| self.creates_regex(init)))
    }

    /// Binds the located arguments other files pass to this file's exports
    /// to the parameters that receive them. Each export resolves to its
    /// functions, or is passed on to the module it is taken from; one this
    /// analysis cannot resolve binds every parameter that may have callers
    /// outside this file instead.
    fn bind_calls(&mut self) {
        if self.context.calls.is_empty() {
            return;
        }
        self.in_file_tainted = self.tainted_symbols.clone();
        let exports = self.exports();
        self.escaped_locations = !self.tainted_spans.is_empty()
            && self.context.calls.iter().any(|call| match &call.export {
                ModuleExport::Escape(export) => self.export_located(&exports, export),
                _ => false,
            });
        let holds_locations = self.may_hold_locations();
        let mut bound = Vec::new();
        let mut nodes = Vec::new();
        for call in self.context.calls.clone() {
            if matches!(call.export, ModuleExport::Escape(_)) {
                self.forwarded
                    .extend(exports.sources().into_iter().map(|specifier| ModuleEntry {
                        specifier: specifier.to_string(),
                        call: call.clone(),
                    }));
                continue;
            }
            let arguments: Vec<_> = call
                .arguments
                .iter()
                .map(|argument| match argument {
                    Some(ModuleArgument::Export(passed)) => {
                        passed.iter().fold(None, |merged, export| {
                            match self.export_argument(&exports, export, holds_locations) {
                                Some(value) => Some(match merged {
                                    Some(previous) => ModuleArgument::merge(previous, value),
                                    None => value,
                                }),
                                None => merged,
                            }
                        })
                    }
                    argument => argument.clone(),
                })
                .collect();
            // Exports passed back that hold no location hand this module
            // nothing, however the call is resolved.
            if !call.constructs
                && call
                    .arguments
                    .iter()
                    .any(|argument| matches!(argument, Some(ModuleArgument::Export(_))))
                && arguments.iter().all(Option::is_none)
            {
                continue;
            }
            let resolved = match &call.export {
                ModuleExport::Any | ModuleExport::Escape(_) | ModuleExport::Field(_) => None,
                export if call.constructs => self.resolve_construction(&exports, export),
                export => self.resolve_export(&exports, export),
            };
            let forwards = match resolved {
                Some((functions, forwards)) => {
                    for function in functions {
                        self.bind_arguments(function, &arguments, &mut bound, &mut nodes);
                    }
                    forwards
                }
                None => {
                    self.bind_any(&mut bound, &mut nodes);
                    exports
                        .sources()
                        .into_iter()
                        .map(|specifier| (specifier, ModuleExport::Any))
                        .collect()
                }
            };
            self.forwarded
                .extend(forwards.into_iter().map(|(specifier, export)| ModuleEntry {
                    specifier: specifier.to_string(),
                    call: ModuleCall {
                        export,
                        arguments: arguments.clone(),
                        constructs: call.constructs,
                    },
                }));
        }
        let mut taints = Vec::new();
        for (symbol, argument) in bound {
            match argument {
                ModuleArgument::Value(value) => {
                    self.external.entry(symbol).or_default().push(value);
                }
                ModuleArgument::Words(words) => {
                    self.external_words.entry(symbol).or_default().push(words);
                }
                ModuleArgument::Export(_) => unreachable!("exports are evaluated before binding"),
            }
            taints.push(Taint::Symbol(symbol));
        }
        self.propagate(nodes, taints);
    }

    /// A value passed back from this module's exports. Multiple writes,
    /// getters, re-exports, and arrays or objects something else may have
    /// changed cannot establish a single value here, which matters only when
    /// the module `holds_locations`.
    fn export_argument(
        &self,
        exports: &Exports<'a>,
        export: &ModuleExport,
        holds_locations: bool,
    ) -> Option<ModuleArgument> {
        let unresolved =
            || holds_locations.then(|| ModuleArgument::Value(UNRESOLVED_LOCATION.to_string()));
        if let ModuleExport::Field(export) = export {
            return if self.export_located(exports, export) {
                unresolved()
            } else {
                None
            };
        }
        if exports.opaque {
            return unresolved();
        }
        let Some((mut values, forwards)) = self.export_values(exports, export) else {
            return unresolved();
        };
        // A primitive, such as the `void 0` TypeScript first assigns every
        // export, holds no location.
        values.retain(|value| {
            !matches!(value, ExportValue::Expression(expression) if is_primitive(expression))
        });
        if forwards.is_empty() && values.is_empty() {
            return None;
        }
        if !forwards.is_empty() || values.len() != 1 {
            return unresolved();
        }
        let (value, binding) = match &values[0] {
            ExportValue::Expression(value) => (*value, None),
            // Arrays need their individual words, not their joined value.
            ExportValue::Symbol(symbol) => match self.initializer(*symbol) {
                Some(value) if !self.is_written(*symbol) => (value, Some(*symbol)),
                _ if self.tainted_symbols.contains(symbol) => return unresolved(),
                _ => return None,
            },
            ExportValue::Function(_) => return None,
            ExportValue::From(_, _) | ExportValue::Opaque => return unresolved(),
        };
        if !self.export_unchanged(exports, export, value, binding) {
            // Whatever changed it may have given it one of this file's
            // locations.
            return if self.tainted_spans.is_empty() {
                None
            } else {
                unresolved()
            };
        }
        self.located_argument(value)
    }

    /// Whether this module's exports may hold a location: one of its own,
    /// one another file gives it, or a value from a module other than Node's
    /// built-ins.
    fn may_hold_locations(&self) -> bool {
        !self.tainted_spans.is_empty()
            || self.context.calls.iter().any(|call| {
                call.arguments
                    .iter()
                    .flatten()
                    .any(|argument| !matches!(argument, ModuleArgument::Export(_)))
            })
            || self.loads_other_modules()
    }

    /// Whether this file may load anything but Node's built-in modules.
    fn loads_other_modules(&self) -> bool {
        let other = |source: Option<&str>| !source.is_some_and(builtin_module);
        self.nodes.iter().any(|node| match node.kind() {
            AstKind::ImportDeclaration(import) => {
                !import.import_kind.is_type() && other(import.source.value.as_str())
            }
            AstKind::ExportFromDeclaration(export) => other(export.source.value.as_str()),
            AstKind::ExportAllDeclaration(export) => other(export.source.value.as_str()),
            AstKind::ImportExpression(import) => other(literal_text(&import.source)),
            AstKind::CallExpression(call) if self.guard.loads(call, 0) => {
                other(self.guard.specifier(call))
            }
            // A loader used other than by calling it may load anything,
            // unless a variable holding what uses it, such as esbuild's
            // `__require`, is only called with built-in names.
            AstKind::IdentifierReference(reference) => {
                reference.name.as_str() == "require"
                    && self.resolved(reference).is_none()
                    && !self.guard.called(node.id())
                    && !self.guard.compared(node.id())
                    && !self
                        .loader_holder(node.id())
                        .is_some_and(|symbol| self.loads_builtins_only(symbol))
            }
            AstKind::StaticMemberExpression(member) => {
                member.property.name.as_str() == "require"
                    && self.is_global(&member.object, "module")
            }
            _ => false,
        })
    }

    /// The variable whose initializer holds `node`.
    fn loader_holder(&self, node: NodeId) -> Option<SymbolId> {
        self.nodes
            .ancestor_ids(node)
            .find_map(|ancestor| match self.nodes.kind(ancestor) {
                AstKind::VariableDeclarator(declarator) => match &declarator.id {
                    BindingPattern::BindingIdentifier(binding) => binding.symbol_id.get(),
                    _ => None,
                },
                _ => None,
            })
    }

    /// Whether a variable is only ever called with a built-in module's name.
    fn loads_builtins_only(&self, symbol: SymbolId) -> bool {
        !self.is_written(symbol)
            && self
                .scoping
                .get_resolved_references(symbol)
                .all(|reference| {
                    let node = reference.node_id();
                    matches!(self.nodes.parent_kind(node), AstKind::CallExpression(call)
                        if call.callee.span() == self.span(node)
                            && call.arguments.first().and_then(Argument::as_expression)
                                .and_then(literal_text).is_some_and(builtin_module))
                })
    }

    /// Whether the arrays and objects an evaluation of an exported value
    /// reads still hold what initialized them: only this file's exports and
    /// the evaluation itself reach them, and the file reads none back out
    /// of its exports. A caller that reaches them another way escapes.
    fn export_unchanged(
        &self,
        exports: &Exports<'a>,
        export: &ModuleExport,
        value: &'a Expression<'a>,
        binding: Option<SymbolId>,
    ) -> bool {
        // Each array or object, and the variable it initializes.
        let mut holders = Vec::new();
        if is_container(value) {
            holders.push((inner(value).span(), binding));
        }
        let mut pending = self.replayed_symbols(value.span());
        // A field of what replaced `module.exports` is read from it.
        if matches!(export, ModuleExport::Name(_)) {
            for object in &exports.default {
                if let ExportValue::Expression(object) = object {
                    if is_container(object) {
                        holders.push((inner(object).span(), None));
                    } else {
                        pending.extend(self.replayed_symbols(object.span()));
                    }
                }
            }
        }
        let mut evaluated = vec![value.span()];
        let mut seen = HashSet::new();
        while let Some(symbol) = pending.pop() {
            if !seen.insert(symbol) {
                continue;
            }
            if seen.len() > MAX_LOCATION_DEPTH {
                return false;
            }
            let Some(init) = self.initializer(symbol) else {
                continue;
            };
            if is_container(init) {
                holders.push((inner(init).span(), Some(symbol)));
            }
            evaluated.push(init.span());
            pending.extend(self.replayed_symbols(init.span()));
        }
        holders.iter().all(|&(span, binding)| {
            let mut holding = Vec::from_iter(binding);
            binding.is_none_or(|binding| self.export_confined(binding, &evaluated, &mut holding, 0))
                && if holding.is_empty() {
                    !self.exports_reach(exports, span, None)
                } else {
                    holding
                        .iter()
                        .all(|symbol| !self.exports_reach(exports, span, Some(*symbol)))
                }
        })
    }

    /// The variables an evaluation of the expression at `span` reads: those
    /// it names outside the functions it defines, which it does not run.
    fn replayed_symbols(&self, span: Span) -> Vec<SymbolId> {
        let first = self
            .identifiers
            .partition_point(|(start, _, _)| *start < span.start);
        self.identifiers[first..]
            .iter()
            .take_while(|(start, _, _)| *start < span.end)
            .filter(|(_, end, _)| *end <= span.end)
            .filter_map(|(_, _, node)| match self.nodes.kind(*node) {
                AstKind::IdentifierReference(reference)
                    if !self
                        .enclosing_function(*node)
                        .is_some_and(|function| contains(span, self.span(function))) =>
                {
                    self.resolved(reference)
                }
                _ => None,
            })
            .collect()
    }

    /// Whether nothing but this file's exports, and reads within
    /// `evaluated`, can reach the array or object a variable holds: every
    /// other read initializes a variable only ever aliasing it, which is
    /// confined in turn and added to `holding`.
    fn export_confined(
        &self,
        symbol: SymbolId,
        evaluated: &[Span],
        holding: &mut Vec<SymbolId>,
        depth: usize,
    ) -> bool {
        if depth > MAX_LOCATION_DEPTH {
            return false;
        }
        self.scoping
            .get_resolved_references(symbol)
            .all(|reference| {
                let node = reference.node_id();
                if reference.is_write() {
                    return false;
                }
                if let Some(alias) = self.aliased_by(node) {
                    holding.push(alias);
                    return self.export_confined(alias, evaluated, holding, depth + 1);
                }
                let parent = self.nodes.parent_id(node);
                let exported = match self.nodes.kind(parent) {
                    // `exports_reach` follows reads of what replaces
                    // `module.exports`, not of other exported objects.
                    AstKind::ObjectProperty(_) => {
                        let object = self.nodes.parent_id(parent);
                        matches!(self.nodes.parent_kind(object),
                        AstKind::AssignmentExpression(assignment)
                            if expression_target(&assignment.left).is_some_and(|(module, name)| {
                                name == Some("exports") && self.is_global(module, "module")
                            }))
                            && self.exports_value(parent, node)
                    }
                    _ => self.exports_value(parent, node),
                };
                exported
                    || evaluated
                        .iter()
                        .any(|span| contains(*span, self.span(node)))
                        && self.reads_field(node)
            })
    }

    /// Whether a reference only reads one of its object's fields, or spreads
    /// it into a new array: neither can change the object. A call or tagged
    /// template through the field may change it as their receiver.
    fn reads_field(&self, node: NodeId) -> bool {
        let parent = self.nodes.parent_id(node);
        if matches!(self.nodes.kind(parent), AstKind::SpreadElement(_)) {
            return matches!(self.nodes.parent_kind(parent), AstKind::ArrayExpression(_));
        }
        self.member_parts_of(parent)
            .is_some_and(|(object, _)| object.span() == self.span(node))
            && self.store_of(parent).is_none()
            && self.called(parent).is_none()
            && !matches!(
                self.nodes.parent_kind(parent),
                AstKind::TaggedTemplateExpression(_)
            )
            && !matches!(self.nodes.parent_kind(parent),
                AstKind::UnaryExpression(unary) if unary.operator == UnaryOperator::Delete)
    }

    fn located_argument(&self, argument: &'a Expression<'a>) -> Option<ModuleArgument> {
        self.is_tainted(argument.span()).then(|| {
            if self.is_array(argument) {
                ModuleArgument::Words(self.evaluate_words(argument, 0))
            } else {
                ModuleArgument::Value(self.evaluate(argument, 0))
            }
        })
    }

    /// Whether only the action's other files give a parameter a location.
    fn bound_externally(&self, symbol: SymbolId) -> bool {
        (self.external.contains_key(&symbol) || self.external_words.contains_key(&symbol))
            && !self.in_file_tainted.contains(&symbol)
            && !self.is_written(symbol)
    }

    /// The words of the arrays other files pass to a parameter that holds
    /// nothing else.
    fn external_words(&self, symbol: SymbolId) -> Option<Vec<String>> {
        if !self.bound_externally(symbol)
            || self.external.contains_key(&symbol)
            || self.is_mutated(symbol)
        {
            return None;
        }
        let lists = self.external_words.get(&symbol)?;
        Some(if lists.iter().all(|words| words == &lists[0]) {
            lists[0].clone()
        } else {
            vec![UNRESOLVED_LOCATION.to_string()]
        })
    }

    fn bind_arguments(
        &self,
        function: NodeId,
        arguments: &[Option<ModuleArgument>],
        bound: &mut Vec<(SymbolId, ModuleArgument)>,
        nodes: &mut Vec<NodeId>,
    ) {
        let Some(params) = self.parameters(function) else {
            return;
        };
        for (index, value) in arguments.iter().enumerate() {
            let Some(value) = value else {
                continue;
            };
            match params.items.get(index).map(|item| &item.pattern) {
                Some(BindingPattern::BindingIdentifier(binding)) => {
                    bound.extend(
                        binding
                            .symbol_id
                            .get()
                            .map(|symbol| (symbol, value.clone())),
                    );
                }
                Some(pattern) => self.bind_unresolved(pattern.span(), bound),
                None => {
                    if let Some(rest) = &params.rest {
                        self.bind_unresolved(rest.span, bound);
                    }
                }
            }
        }
        if arguments.iter().any(Option::is_some) {
            nodes.extend(self.arguments_object(function).into_iter().filter_map(
                |taint| match taint {
                    Taint::Node(node) => Some(node),
                    _ => None,
                },
            ));
        }
    }

    /// Binds every parameter that may have callers outside this file.
    fn bind_any(&self, bound: &mut Vec<(SymbolId, ModuleArgument)>, nodes: &mut Vec<NodeId>) {
        for node in self.nodes.iter() {
            let Some(params) = self.parameters(node.id()) else {
                continue;
            };
            for item in &params.items {
                if self.parameter_arguments(item.node_id.get()).is_none() {
                    self.bind_unresolved(item.pattern.span(), bound);
                }
            }
            if let Some(rest) = &params.rest {
                self.bind_unresolved(rest.span, bound);
            }
            nodes.extend(self.arguments_object(node.id()).into_iter().filter_map(
                |taint| match taint {
                    Taint::Node(node) => Some(node),
                    _ => None,
                },
            ));
        }
    }

    fn bind_unresolved(&self, span: Span, bound: &mut Vec<(SymbolId, ModuleArgument)>) {
        bound.extend(
            self.symbols_in(span)
                .into_iter()
                .filter_map(|taint| match taint {
                    Taint::Symbol(symbol) => Some((
                        symbol,
                        ModuleArgument::Value(UNRESOLVED_LOCATION.to_string()),
                    )),
                    _ => None,
                }),
        );
    }

    /// Whether a value this file exports may hold one of its locations: a
    /// located node within the export, or a variable it names that holds
    /// one directly, in a field, or through what else it is given. Exports
    /// this analysis cannot list, and located fields of objects it cannot
    /// tie to a variable, may hold any.
    fn exports_located(&self, exports: &Exports<'a>) -> bool {
        if exports.opaque || self.fields_located_by_name(exports) {
            return true;
        }
        let values: Vec<_> = exports
            .default
            .iter()
            .chain(exports.named.values().flatten())
            .cloned()
            .collect();
        let Some(mut pending) = self.value_spans(&values) else {
            return true;
        };
        // Declarations `exports` does not list, such as classes.
        for node in self.nodes.iter() {
            match node.kind() {
                AstKind::ExportDeclaration(export) => pending.push(export.declaration.span()),
                AstKind::ExportDefaultDeclaration(export) => pending.push(export.span),
                AstKind::TSExportAssignment(export) => pending.push(export.span),
                _ => {}
            }
        }
        self.reaches_location(pending)
    }

    /// Whether what a caller takes out of this module through one export
    /// may hold one of its locations, as `exports_located` judges the whole
    /// module. An export this analysis cannot list, such as a class, may.
    fn export_located(&self, exports: &Exports<'a>, export: &ModuleExport) -> bool {
        if !matches!(export, ModuleExport::Name(_) | ModuleExport::Default) {
            return self.exports_located(exports);
        }
        if self.fields_located_by_name(exports) {
            return true;
        }
        let Some((values, forwards)) = self.export_values(exports, export) else {
            return true;
        };
        if values.is_empty() {
            // Taken from another module, which the escape reaches through
            // `exports.sources()`.
            return forwards.is_empty();
        }
        self.value_spans(&values)
            .is_none_or(|pending| self.reaches_location(pending))
    }

    /// Whether a located field is stored on an object no variable names, so
    /// that any export may reach it. An export written straight onto
    /// `exports` is listed with the others.
    fn fields_located_by_name(&self, exports: &Exports<'a>) -> bool {
        self.tainted_fields
            .iter()
            .any(|(owner, field)| match owner {
                Owner::Symbol(_) | Owner::Node(_) => false,
                Owner::Global("exports", None) | Owner::Global("module", Some("exports")) => {
                    !field.is_some_and(|name| exports.named.contains_key(name))
                }
                _ => true,
            })
    }

    /// Where exported values are defined, or `None` for one that cannot be.
    fn value_spans(&self, values: &[ExportValue<'a>]) -> Option<Vec<Span>> {
        let mut spans = Vec::new();
        for value in values {
            match value {
                ExportValue::Expression(expression) => spans.push(expression.span()),
                ExportValue::Function(function) => spans.push(self.span(*function)),
                ExportValue::Symbol(symbol) => {
                    spans.push(self.span(self.scoping.symbol_declaration(*symbol)));
                }
                // The module it is taken from is reached separately.
                ExportValue::From(_, _) => {}
                ExportValue::Opaque => return None,
            }
        }
        Some(spans)
    }

    /// Whether code at `pending` holds a location, directly or through a
    /// variable it names, a field of one, or what else that variable is
    /// given.
    fn reaches_location(&self, mut pending: Vec<Span>) -> bool {
        let mut seen = HashSet::new();
        while let Some(span) = pending.pop() {
            if self.is_tainted(span) {
                return true;
            }
            for taint in self.symbols_in(span) {
                let Taint::Symbol(symbol) = taint else {
                    continue;
                };
                if !seen.insert(symbol) {
                    continue;
                }
                if seen.len() > EXPORT_REACH_SYMBOLS
                    || self
                        .tainted_fields
                        .iter()
                        .any(|(owner, _)| *owner == Owner::Symbol(symbol))
                {
                    return true;
                }
                pending.push(self.span(self.scoping.symbol_declaration(symbol)));
                pending.extend(self.scoping.get_resolved_references(symbol).filter_map(
                    |reference| self.given_through(reference.node_id(), reference.is_write()),
                ));
            }
        }
        false
    }

    /// Where code at a reference may give its variable, or an object the
    /// variable holds, another value: an assignment to it or into one of its
    /// fields, a call it is passed to, or a call of a method that stores
    /// into it or that this file defines.
    fn given_through(&self, reference: NodeId, write: bool) -> Option<Span> {
        if write {
            return self
                .nodes
                .ancestor_ids(reference)
                .find(|ancestor| {
                    matches!(
                        self.nodes.kind(*ancestor),
                        AstKind::AssignmentExpression(_)
                            | AstKind::ForInStatement(_)
                            | AstKind::ForOfStatement(_)
                    )
                })
                .map(|ancestor| self.span(ancestor));
        }
        let mut argument = reference;
        if matches!(self.nodes.parent_kind(argument), AstKind::SpreadElement(_)) {
            argument = self.nodes.parent_id(argument);
        }
        let (span, arguments) = match self.nodes.parent_kind(argument) {
            AstKind::CallExpression(call) => (call.span, call.arguments.as_slice()),
            AstKind::NewExpression(call) => (call.span, call.arguments.as_slice()),
            _ => (Span::default(), [].as_slice()),
        };
        if arguments
            .iter()
            .any(|passed| passed.span() == self.span(argument))
        {
            return Some(span);
        }
        let mut current = reference;
        for parent in self.nodes.ancestor_ids(reference) {
            let (object, name) = self
                .member_parts_of(parent)
                .filter(|(object, _)| object.span() == self.span(current))?;
            if self.store_of(parent).is_some() {
                return Some(self.span(self.nodes.parent_id(parent)));
            }
            if let Some(call) = self.called(parent)
                && name.is_none_or(|name| {
                    MUTATING_METHODS.contains(&name)
                        || !self.member_methods(object, Some(name)).is_empty()
                })
            {
                return Some(call.span);
            }
            current = parent;
        }
        None
    }

    /// What this file exports, through `module.exports`, `exports` and
    /// `export` declarations.
    fn exports(&self) -> Exports<'a> {
        let mut exports = Exports::default();
        for node in self.nodes.iter() {
            match node.kind() {
                AstKind::AssignmentExpression(assignment) => {
                    let Some((object, name)) = expression_target(&assignment.left) else {
                        continue;
                    };
                    let value = if assignment.operator == AssignmentOperator::Assign {
                        self.export_value(&assignment.right)
                    } else {
                        ExportValue::Opaque
                    };
                    if self.is_global(object, "module") && name == Some("exports") {
                        exports.default.push(value);
                    } else if self.exports_object(object) {
                        match name {
                            Some(name) => exports.named.entry(name).or_default().push(value),
                            None => exports.opaque = true,
                        }
                    }
                }
                AstKind::IdentifierReference(reference)
                    if self.resolved(reference).is_none()
                        && matches!(reference.name.as_str(), "exports" | "module") =>
                {
                    self.export_use(node.id(), &mut exports);
                }
                AstKind::ExportDeclaration(export) => match &export.declaration {
                    Declaration::FunctionDeclaration(function) => {
                        if let Some(id) = &function.id {
                            exports
                                .named
                                .entry(id.name.as_str())
                                .or_default()
                                .push(ExportValue::Function(function.node_id.get()));
                        }
                    }
                    Declaration::VariableDeclaration(declaration) => {
                        // A name a pattern binds resolves to nothing.
                        for declarator in &declaration.declarations {
                            if let (BindingPattern::BindingIdentifier(binding), Some(init)) =
                                (&declarator.id, &declarator.init)
                            {
                                // `export_unchanged` sees the value, not
                                // the binding that may reach it.
                                let value = if binding.symbol_id.get().is_some_and(|symbol| {
                                    self.is_written(symbol)
                                        || self.is_mutated(symbol)
                                        || is_container(init)
                                            && !self.export_confined(
                                                symbol,
                                                &[init.span()],
                                                &mut Vec::new(),
                                                0,
                                            )
                                }) {
                                    ExportValue::Opaque
                                } else {
                                    self.export_value(init)
                                };
                                exports
                                    .named
                                    .entry(binding.name.as_str())
                                    .or_default()
                                    .push(value);
                            }
                        }
                    }
                    _ => {}
                },
                AstKind::ExportNamedDeclaration(export) => {
                    for specifier in &export.specifiers {
                        if let ModuleExportName::IdentifierReference(local) = &specifier.local
                            && let Some(symbol) = self.resolved(local)
                        {
                            exports.add(
                                specifier.exported.name().as_str(),
                                ExportValue::Symbol(symbol),
                            );
                        }
                    }
                }
                AstKind::ExportFromDeclaration(export) => {
                    let Some(source) = export.source.value.as_str() else {
                        exports.opaque = true;
                        continue;
                    };
                    for specifier in &export.specifiers {
                        let export_name = match specifier.local.name().as_str() {
                            "default" => ModuleExport::Default,
                            name => ModuleExport::Name(name.to_string()),
                        };
                        exports.add(
                            specifier.exported.name().as_str(),
                            ExportValue::From(source, export_name),
                        );
                    }
                }
                AstKind::ExportAllDeclaration(export) => {
                    let Some(source) = export.source.value.as_str() else {
                        exports.opaque = true;
                        continue;
                    };
                    match &export.exported {
                        Some(name) => exports.add(
                            name.name().as_str(),
                            ExportValue::From(source, ModuleExport::Any),
                        ),
                        None => exports.everything_from.push(source),
                    }
                }
                AstKind::ExportDefaultDeclaration(export) => {
                    exports.default.push(match &export.declaration {
                        ExportDefaultDeclarationKind::FunctionDeclaration(function) => {
                            ExportValue::Function(function.node_id.get())
                        }
                        declaration => declaration
                            .as_expression()
                            .map_or(ExportValue::Opaque, |value| self.export_value(value)),
                    });
                }
                _ => {}
            }
        }
        exports
    }

    /// An exported value, as the module it is taken from when it is
    /// another of the action's files or a field of one.
    fn export_value(&self, mut value: &'a Expression<'a>) -> ExportValue<'a> {
        // An assignment evaluates to what it assigns, as in TypeScript's
        // `exports.a = exports.b = void 0`.
        while let Expression::AssignmentExpression(assignment) = inner(value)
            && assignment.operator == AssignmentOperator::Assign
        {
            value = &assignment.right;
        }
        if let Some(specifier) = self.local_module(value, 0) {
            return ExportValue::From(specifier, ModuleExport::Default);
        }
        if let Some((object, name)) = self.member_parts(inner(value))
            && let Some(specifier) = self.local_module(object, 0)
        {
            return ExportValue::From(
                specifier,
                match name {
                    Some("default") => ModuleExport::Default,
                    Some(name) => ModuleExport::Name(name.to_string()),
                    None => ModuleExport::Any,
                },
            );
        }
        ExportValue::Expression(value)
    }

    /// Whether an expression is the module's `exports` object: the
    /// `exports` free variable or `module.exports`.
    fn exports_object(&self, object: &'a Expression<'a>) -> bool {
        self.is_global(object, "exports")
            || expression_property(inner(object))
                .is_some_and(|(module, name)| name == "exports" && self.is_global(module, "module"))
    }

    /// Records how a mention of `exports` or `module` uses the exports
    /// object: through a named field, as the target `module.exports =`
    /// replaces, or in `Object.defineProperty` with a literal key. Anything
    /// else may define exports this analysis cannot name.
    fn export_use(&self, reference: NodeId, exports: &mut Exports<'a>) {
        let AstKind::IdentifierReference(identifier) = self.nodes.kind(reference) else {
            return;
        };
        // Comparing the object reaches none of its fields.
        if matches!(self.nodes.parent_kind(reference), AstKind::BinaryExpression(binary)
            if binary.operator.is_equality())
        {
            return;
        }
        let mut object = reference;
        if identifier.name.as_str() == "module" {
            let member = self.nodes.parent_id(reference);
            match self.member_parts_of(member) {
                Some((_, Some("exports"))) => object = member,
                // Other fields of `module` do not hold its exports.
                Some((_, Some(_))) => return,
                _ => {
                    exports.opaque = true;
                    return;
                }
            }
        }
        let parent = self.nodes.parent_id(object);
        if self
            .member_parts_of(parent)
            .is_some_and(|(owner, _)| owner.span() == self.span(object))
        {
            return;
        }
        if matches!(self.nodes.kind(parent), AstKind::AssignmentExpression(assignment)
            if assignment.left.span() == self.span(object))
        {
            return;
        }
        if let AstKind::CallExpression(call) = self.nodes.kind(parent)
            && expression_property(inner(&call.callee)).is_some_and(|(object, name)| {
                name == "defineProperty" && self.is_global(object, "Object")
            })
            && call
                .arguments
                .first()
                .is_some_and(|target| target.span() == self.span(object))
            && let Some(key) = call
                .arguments
                .get(1)
                .and_then(Argument::as_expression)
                .and_then(literal_text)
            && let Some(descriptor) = call
                .arguments
                .get(2)
                .and_then(Argument::as_expression)
                .and_then(|descriptor| self.object_literal(descriptor))
        {
            let value = match self.literal_property(descriptor, "value") {
                Some(value) if descriptor.properties.len() == 1 => ExportValue::Expression(value),
                _ => ExportValue::Opaque,
            };
            exports.named.entry(key).or_default().push(value);
            return;
        }
        exports.opaque = true;
    }

    /// What `export` may hold, and the modules it is passed on to; `None`
    /// when it may hold something this analysis cannot see.
    fn export_values(
        &self,
        exports: &Exports<'a>,
        export: &ModuleExport,
    ) -> Option<ExportValues<'a>> {
        let mut values: Vec<ExportValue<'a>> = Vec::new();
        let mut forwards = Vec::new();
        match export {
            ModuleExport::Any | ModuleExport::Escape(_) | ModuleExport::Field(_) => return None,
            ModuleExport::Default => values.extend(exports.default.iter().cloned()),
            ModuleExport::Name(name) => {
                if exports.opaque {
                    return None;
                }
                values.extend(
                    exports
                        .named
                        .get(name.as_str())
                        .into_iter()
                        .flatten()
                        .cloned(),
                );
                // A field of what replaced `module.exports`.
                for value in &exports.default {
                    let object = match value {
                        ExportValue::Expression(object) => object,
                        // Its fields are exported through `module.exports.name`.
                        ExportValue::Function(_) | ExportValue::Symbol(_) => continue,
                        ExportValue::From(specifier, _) => {
                            forwards.push((*specifier, export.clone()));
                            continue;
                        }
                        ExportValue::Opaque => return None,
                    };
                    if let Some(object) = self.object_literal(object) {
                        if !object.properties.iter().all(|property| {
                            matches!(property, ObjectPropertyKind::ObjectProperty(property)
                                if key_name(&property.key).is_some())
                        }) {
                            return None;
                        }
                        values.extend(
                            self.literal_property(object, name)
                                .map(ExportValue::Expression),
                        );
                    } else if !matches!(
                        inner(object),
                        Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
                    ) && !matches!(inner(object), Expression::Identifier(identifier)
                        if self.resolved(identifier).is_some_and(|symbol| !self.callee_functions(symbol).is_empty()))
                    {
                        return None;
                    }
                }
                forwards.extend(
                    exports
                        .everything_from
                        .iter()
                        .map(|specifier| (*specifier, export.clone())),
                );
            }
        }
        if values.is_empty() && forwards.is_empty() {
            return None;
        }
        Some((values, forwards))
    }

    /// The functions a call into `export` reaches, and the modules it is
    /// passed on to; `None` when the export may hold something else.
    fn resolve_export(
        &self,
        exports: &Exports<'a>,
        export: &ModuleExport,
    ) -> Option<ResolvedExport<'a>> {
        let (values, mut forwards) = self.export_values(exports, export)?;
        let mut functions = Vec::new();
        for value in values {
            match value {
                ExportValue::Function(function) => functions.push(function),
                ExportValue::Symbol(symbol) => {
                    let held = self.callee_functions(symbol);
                    if held.is_empty() {
                        return None;
                    }
                    functions.extend(held);
                }
                ExportValue::Expression(expression) => match inner(expression) {
                    Expression::FunctionExpression(function) => {
                        functions.push(function.node_id.get());
                    }
                    Expression::ArrowFunctionExpression(function) => {
                        functions.push(function.node_id.get());
                    }
                    Expression::Identifier(identifier) if self.resolved(identifier).is_some() => {
                        let held = self.callee_functions(self.resolved(identifier)?);
                        if held.is_empty() {
                            return None;
                        }
                        functions.extend(held);
                    }
                    // Calling a primitive throws.
                    Expression::NullLiteral(_)
                    | Expression::BooleanLiteral(_)
                    | Expression::NumericLiteral(_)
                    | Expression::StringLiteral(_) => {}
                    Expression::UnaryExpression(unary) if unary.operator == UnaryOperator::Void => {
                    }
                    Expression::Identifier(identifier)
                        if identifier.name.as_str() == "undefined" => {}
                    _ => return None,
                },
                ExportValue::From(specifier, export) => forwards.push((specifier, export)),
                ExportValue::Opaque => return None,
            }
        }
        Some((functions, forwards))
    }

    /// The constructors a construction of `export` runs, and the modules it
    /// is passed on to, when it may only be a `field_only` class. An
    /// instance of anything else may reach this file's functions however
    /// it is used later.
    fn resolve_construction(
        &self,
        exports: &Exports<'a>,
        export: &ModuleExport,
    ) -> Option<ResolvedExport<'a>> {
        let (values, mut forwards) = self.export_values(exports, export)?;
        let mut constructors = Vec::new();
        for value in values {
            let (class, binding) = match value {
                ExportValue::Symbol(symbol) => (self.declared_class(symbol)?, Some(symbol)),
                ExportValue::Expression(expression) => match inner(expression) {
                    Expression::ClassExpression(class) => (&**class, None),
                    Expression::Identifier(identifier) if self.resolved(identifier).is_some() => {
                        let symbol = self.resolved(identifier)?;
                        (self.declared_class(symbol)?, Some(symbol))
                    }
                    // Constructing a primitive throws.
                    Expression::NullLiteral(_)
                    | Expression::BooleanLiteral(_)
                    | Expression::NumericLiteral(_)
                    | Expression::StringLiteral(_) => continue,
                    Expression::UnaryExpression(unary) if unary.operator == UnaryOperator::Void => {
                        continue;
                    }
                    Expression::Identifier(identifier)
                        if identifier.name.as_str() == "undefined" =>
                    {
                        continue;
                    }
                    _ => return None,
                },
                ExportValue::From(specifier, export) => {
                    forwards.push((specifier, export));
                    continue;
                }
                ExportValue::Function(_) | ExportValue::Opaque => return None,
            };
            if !self.field_only(exports, class, binding, 0) {
                return None;
            }
            constructors.extend(class.body.body.iter().find_map(|element| match element {
                ClassElement::MethodDefinition(method)
                    if method.kind == MethodDefinitionKind::Constructor =>
                {
                    Some(method.value.node_id.get())
                }
                _ => None,
            }));
        }
        Some((constructors, forwards))
    }

    /// The class a binding always holds: a class declaration, or a variable
    /// only ever holding a class expression.
    fn declared_class(&self, symbol: SymbolId) -> Option<&'a Class<'a>> {
        match self.nodes.kind(self.scoping.symbol_declaration(symbol)) {
            AstKind::Class(class) => Some(class),
            _ => match self.initializer(symbol).map(inner) {
                Some(Expression::ClassExpression(class)) => Some(class),
                _ => None,
            },
        }
    }

    /// Whether constructing a class gives the instance nothing of this file
    /// but its constructor's arguments and literals, however it is used
    /// later: the class extends nothing, `null`, a built-in error or
    /// another such class; its body holds only instance fields with literal
    /// values and a constructor that only passes parameters and literals to
    /// `super` and stores them in fields of `this`; and this file only
    /// exports, constructs, tests or extends it, so nothing adds a method
    /// or static to it.
    fn field_only(
        &self,
        exports: &Exports<'a>,
        class: &'a Class<'a>,
        binding: Option<SymbolId>,
        depth: usize,
    ) -> bool {
        if depth > MAX_LOCATION_DEPTH || !class.decorators.is_empty() {
            return false;
        }
        let extends = match class
            .heritage
            .as_ref()
            .map(|heritage| heritage.expression.get_inner_expression())
        {
            None | Some(Expression::NullLiteral(_)) => true,
            Some(Expression::Identifier(identifier)) => match self.resolved(identifier) {
                None => BUILTIN_ERRORS.contains(&identifier.name.as_str()),
                Some(symbol) => self
                    .declared_class(symbol)
                    .is_some_and(|base| self.field_only(exports, base, Some(symbol), depth + 1)),
            },
            Some(_) => false,
        };
        extends
            && class.body.body.iter().all(|element| match element {
                ClassElement::MethodDefinition(method) => {
                    method.kind == MethodDefinitionKind::Constructor
                        && !method.r#static
                        && !method.key.is_computed()
                        && method.decorators.is_empty()
                        && self.field_only_constructor(&method.value)
                }
                ClassElement::PropertyDefinition(property) => {
                    !property.r#static
                        && !property.key.is_computed()
                        && property.decorators.is_empty()
                        && property.value.as_ref().is_none_or(|value| {
                            matches!(
                                value.get_inner_expression(),
                                Expression::StringLiteral(_)
                                    | Expression::NumericLiteral(_)
                                    | Expression::BooleanLiteral(_)
                                    | Expression::NullLiteral(_)
                            )
                        })
                }
                _ => false,
            })
            && binding.is_none_or(|binding| self.only_exported(binding, class))
            && !self.exports_reach(exports, class.span, binding)
    }

    fn field_only_constructor(&self, constructor: &'a Function<'a>) -> bool {
        let Some(body) = &constructor.body else {
            return false;
        };
        let parameters = constructor.params.span;
        let plain = |value: &'a Expression<'a>| match value.get_inner_expression() {
            Expression::StringLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_) => true,
            Expression::Identifier(identifier) => self.resolved(identifier).is_some_and(|symbol| {
                let declaration = self.scoping.symbol_declaration(symbol);
                matches!(self.nodes.kind(declaration), AstKind::FormalParameter(_))
                    && contains(parameters, self.span(declaration))
            }),
            _ => false,
        };
        constructor.params.rest.is_none()
            && constructor.params.items.iter().all(|parameter| {
                parameter.initializer.is_none()
                    && matches!(parameter.pattern, BindingPattern::BindingIdentifier(_))
            })
            && body.statements.iter().all(|statement| {
                let Statement::ExpressionStatement(statement) = statement else {
                    return false;
                };
                match statement.expression.get_inner_expression() {
                    Expression::CallExpression(call) => {
                        matches!(call.callee, Expression::Super(_))
                            && call
                                .arguments
                                .iter()
                                .all(|argument| argument.as_expression().is_some_and(plain))
                    }
                    Expression::AssignmentExpression(assignment) => {
                        assignment.operator == AssignmentOperator::Assign
                            && plain(&assignment.right)
                            && matches!(expression_target(&assignment.left), Some((object, Some(_)))
                                if matches!(object.get_inner_expression(), Expression::ThisExpression(_)))
                    }
                    _ => false,
                }
            })
    }

    /// Whether this file uses a class's binding only to export, construct,
    /// test or extend it.
    fn only_exported(&self, binding: SymbolId, class: &'a Class<'a>) -> bool {
        self.scoping
            .get_resolved_references(binding)
            .all(|reference| {
                let node = reference.node_id();
                if reference.is_write() || contains(class.span, self.span(node)) {
                    return false;
                }
                let mut current = node;
                for parent in self.nodes.ancestor_ids(node) {
                    match self.nodes.kind(parent) {
                        AstKind::ParenthesizedExpression(_) => current = parent,
                        AstKind::NewExpression(call) => {
                            return call.callee.span() == self.span(current);
                        }
                        AstKind::BinaryExpression(binary) => {
                            return binary.operator == BinaryOperator::Instanceof
                                && binary.right.span() == self.span(current);
                        }
                        AstKind::Class(subclass) => {
                            return subclass.heritage.as_ref().is_some_and(|heritage| {
                                heritage.expression.span() == self.span(current)
                            });
                        }
                        AstKind::ExportSpecifier(_)
                        | AstKind::AssignmentExpression(_)
                        | AstKind::ObjectProperty(_) => {
                            return self.exports_value(parent, current);
                        }
                        _ => return false,
                    }
                }
                false
            })
    }

    /// Whether `parent` exports the value at `value` and passes it nowhere
    /// else: an `export` of it, an assignment into this file's exports, or
    /// a field of an object literal one assigns.
    fn exports_value(&self, parent: NodeId, value: NodeId) -> bool {
        let span = self.span(value);
        match self.nodes.kind(parent) {
            AstKind::ExportSpecifier(_) => true,
            AstKind::AssignmentExpression(assignment) => {
                assignment.right.span() == span && self.exported_by(parent)
            }
            // A field of what replaces `module.exports`.
            AstKind::ObjectProperty(property) if property.value.span() == span => {
                let object = self.nodes.parent_id(parent);
                matches!(self.nodes.parent_kind(object),
                    AstKind::AssignmentExpression(assignment)
                        if assignment.right.span() == self.span(object))
                    && self.exported_by(self.nodes.parent_id(object))
            }
            _ => false,
        }
    }

    /// Whether an assignment, and each assignment it is the value of, store
    /// into this file's exports, with nothing else taking the value.
    fn exported_by(&self, assignment: NodeId) -> bool {
        let mut current = assignment;
        loop {
            let AstKind::AssignmentExpression(assigned) = self.nodes.kind(current) else {
                return false;
            };
            if assigned.operator != AssignmentOperator::Assign
                || !expression_target(&assigned.left).is_some_and(|(object, name)| {
                    self.exports_object(object) && name.is_some()
                        || self.is_global(object, "module") && name == Some("exports")
                })
            {
                return false;
            }
            let mut value = current;
            let mut parent = self.nodes.parent_id(current);
            while matches!(self.nodes.kind(parent), AstKind::ParenthesizedExpression(_)) {
                value = parent;
                parent = self.nodes.parent_id(parent);
            }
            match self.nodes.kind(parent) {
                AstKind::AssignmentExpression(outer) if outer.right.span() == self.span(value) => {
                    current = parent;
                }
                AstKind::ExpressionStatement(_) => return true,
                _ => return false,
            }
        }
    }

    /// Whether this file may read the value at `span`, or that `binding`
    /// holds, back out of its own exports, or add to it there: a read of a
    /// field of `exports`, `module.exports` or top-level `this` that may
    /// hold it, or any field of `module.exports` when that is the value.
    fn exports_reach(&self, exports: &Exports<'a>, span: Span, binding: Option<SymbolId>) -> bool {
        let holds = |value: &'a Expression<'a>| match inner(value) {
            Expression::Identifier(identifier) => {
                binding.is_some() && self.resolved(identifier) == binding
            }
            value => value.span() == span,
        };
        let held = |value: &ExportValue<'a>| match value {
            ExportValue::Symbol(symbol) => Some(*symbol) == binding,
            ExportValue::Expression(expression) => holds(expression),
            _ => false,
        };
        let mut names: Vec<&'a str> = exports
            .named
            .iter()
            .filter(|(_, values)| values.iter().any(held))
            .map(|(name, _)| *name)
            .collect();
        let mut replaced = false;
        for value in &exports.default {
            replaced |= held(value);
            if let ExportValue::Expression(object) = value
                && let Some(object) = self.object_literal(object)
            {
                names.extend(
                    object
                        .properties
                        .iter()
                        .filter_map(|property| match property {
                            ObjectPropertyKind::ObjectProperty(property)
                                if holds(&property.value) =>
                            {
                                key_name(&property.key)
                            }
                            _ => None,
                        }),
                );
            }
        }
        exports.opaque
            || self.nodes.iter().any(|node| {
                let Some((object, name)) = self.member_parts_of(node.id()) else {
                    return false;
                };
                if replaced
                    && expression_property(inner(object)).is_some_and(|(module, field)| {
                        field == "exports" && self.is_global(module, "module")
                    })
                {
                    return true;
                }
                let target = matches!(self.nodes.parent_kind(node.id()),
                    AstKind::AssignmentExpression(assignment)
                        if assignment.left.span() == self.span(node.id()));
                !target
                    && (self.exports_object(object) || self.top_level_this(object))
                    && name.is_none_or(|name| names.contains(&name))
            })
    }

    /// Whether an expression is `this` where it is the module's exports: at
    /// the top level, or in an arrow function there.
    fn top_level_this(&self, expression: &'a Expression<'a>) -> bool {
        let Expression::ThisExpression(this) = expression.get_inner_expression() else {
            return false;
        };
        !self.nodes.ancestor_ids(this.node_id.get()).any(|ancestor| {
            matches!(
                self.nodes.kind(ancestor),
                AstKind::Function(_) | AstKind::Class(_)
            )
        })
    }

    /// Calls this file makes into the action's other JavaScript files with
    /// located arguments, every construction of one of their exports, and
    /// the calls its exports pass on. A module whose object or functions
    /// this file uses other than by calling or constructing them is reached
    /// through an export it does not name.
    fn module_entries(&self) -> Vec<ModuleEntry> {
        let mut entries = self.forwarded.clone();
        // Modules whose functions may be called unresolved, and the exports
        // of modules used outside a proven call.
        let mut any: Vec<&'a str> = Vec::new();
        let mut escaped: Vec<(&'a str, ModuleExport)> = Vec::new();
        let mut bindings: HashMap<SymbolId, Option<&'a str>> = HashMap::new();
        for node in self.nodes.iter() {
            let (callee, arguments) = match node.kind() {
                AstKind::CallExpression(call) => (&call.callee, &call.arguments),
                AstKind::NewExpression(call) => (&call.callee, &call.arguments),
                AstKind::IdentifierReference(reference) => {
                    if let Some(symbol) = self.resolved(reference)
                        && reference.reference_id.get().is_some_and(|reference| {
                            self.scoping.get_reference(reference).is_read()
                        })
                        && let Some(specifier) = *bindings
                            .entry(symbol)
                            .or_insert_with(|| self.module_binding(symbol))
                        && !self.module_use(node.id())
                        && !self.returned_to_module(node.id())
                    {
                        let export = self
                            .symbol_export(symbol)
                            .unwrap_or_else(|| self.field_read(node.id()));
                        escaped.push((specifier, export));
                    }
                    continue;
                }
                AstKind::ImportExpression(import) => {
                    if let Some(specifier) = self.imported(import)
                        && !(matches!(
                            self.nodes.parent_kind(node.id()),
                            AstKind::AwaitExpression(_)
                        ) && self.module_use(node.id()))
                    {
                        escaped.push((specifier, ModuleExport::Any));
                    }
                    continue;
                }
                _ => continue,
            };
            if let AstKind::CallExpression(call) = node.kind()
                && let Some(specifier) = self.required(call)
                && !self.module_use(node.id())
                && !self.returned_to_module(node.id())
            {
                escaped.push((specifier, self.field_read(node.id())));
            }
            let located = arguments
                .iter()
                .any(|argument| self.is_tainted(argument.span()));
            if located || self.is_tainted(callee.span()) {
                // A call given a location may hand it to a module's function
                // it is also given.
                any.extend(arguments.iter().filter_map(|argument| {
                    let argument = argument.as_expression()?;
                    self.local_module(argument, 0)
                        .or_else(|| Some(self.module_function(argument, 0)?.0))
                }));
            }
            // An instance outlives its construction, so what its class lets
            // it reach matters whatever it is given, once this file has a
            // location to give it later.
            let constructs = matches!(node.kind(), AstKind::NewExpression(_));
            let lasting = constructs && !self.tainted_spans.is_empty();
            let Some((specifier, export)) = self.module_function(callee, 0) else {
                // A variable declared from a module that may since hold
                // something else, such as one reassigned later, may still
                // call one of its exports.
                if let Expression::Identifier(identifier) = inner(callee)
                    && let Some(symbol) = self.resolved(identifier)
                    && let Some(specifier) = self.module_binding(symbol)
                {
                    any.push(specifier);
                }
                continue;
            };
            if specifier == "@actions/exec" && self.runs_toolkit(callee) {
                continue;
            }
            let passed: Vec<_> = arguments
                .iter()
                .map(|argument| {
                    let argument = argument.as_expression()?;
                    self.located_argument(argument).or_else(|| {
                        // What a module's function returns is not one of its
                        // exports.
                        if self.module_return(argument, 0) {
                            return None;
                        }
                        let (source, export) = self.passed_export(argument)?;
                        (source == specifier).then(|| ModuleArgument::Export(vec![export]))
                    })
                })
                .collect();
            if !located && !lasting && passed.iter().all(Option::is_none) {
                continue;
            }
            if arguments
                .iter()
                .any(|argument| matches!(argument, Argument::SpreadElement(_)))
            {
                any.push(specifier);
                continue;
            }
            entries.push(ModuleEntry {
                specifier: specifier.to_string(),
                call: ModuleCall {
                    export,
                    arguments: passed,
                    constructs,
                },
            });
        }
        // A caller with locations may pass them to whatever it takes from a
        // module; one without them can only take the module's out.
        if self.tainted_spans.is_empty() {
            escaped.extend(
                any.drain(..)
                    .map(|specifier| (specifier, ModuleExport::Any)),
            );
        } else {
            any.extend(escaped.iter().map(|(specifier, _)| *specifier));
        }
        any.sort_unstable();
        any.dedup();
        escaped.sort_unstable();
        escaped.dedup();
        let entry = |specifier: &str, export| ModuleEntry {
            specifier: specifier.to_string(),
            call: ModuleCall {
                export,
                arguments: Vec::new(),
                constructs: false,
            },
        };
        entries.extend(
            any.into_iter()
                .map(|specifier| entry(specifier, ModuleExport::Any)),
        );
        entries.extend(
            escaped.into_iter().map(|(specifier, export)| {
                entry(specifier, ModuleExport::Escape(Box::new(export)))
            }),
        );
        entries
    }

    /// Whether `executions` follows a call into the toolkit's exec package.
    /// The package runs what its fields hold, which no analysis of its own
    /// source can resolve.
    fn runs_toolkit(&self, callee: &'a Expression<'a>) -> bool {
        self.execution_alias(callee)
            .or_else(|| self.callee_name(callee))
            .is_some_and(|(_, name)| matches!(name, "exec" | "getExecOutput"))
    }

    /// The export a variable bound to a module holds, or `None` for the
    /// module itself.
    fn symbol_export(&self, symbol: SymbolId) -> Option<ModuleExport> {
        let declaration = self.scoping.symbol_declaration(symbol);
        match self.nodes.kind(declaration) {
            AstKind::ImportSpecifier(specifier) => Some(match specifier.imported.name().as_str() {
                "default" => ModuleExport::Default,
                name => ModuleExport::Name(name.to_string()),
            }),
            AstKind::ImportDefaultSpecifier(_) => Some(ModuleExport::Default),
            AstKind::ImportNamespaceSpecifier(_) => None,
            AstKind::VariableDeclarator(declarator) => match &declarator.id {
                BindingPattern::BindingIdentifier(_) => {
                    let init = declarator.init.as_ref()?;
                    if self.local_module(init, 0).is_some() {
                        return None;
                    }
                    Some(
                        self.module_function(init, 0)
                            .map_or(ModuleExport::Any, |(_, export)| export),
                    )
                }
                pattern => Some(
                    self.pattern_key(pattern.span(), symbol)
                        .map_or(ModuleExport::Any, |key| ModuleExport::Name(key.to_string())),
                ),
            },
            _ => Some(ModuleExport::Any),
        }
    }

    /// The export a field read straight off the module at `node` takes, or
    /// `Any` when the module itself is used.
    fn field_read(&self, node: NodeId) -> ModuleExport {
        match self.member_parts_of(self.nodes.parent_id(node)) {
            Some((object, Some(name))) if object.span() == self.span(node) => match name {
                "default" => ModuleExport::Default,
                name => ModuleExport::Name(name.to_string()),
            },
            _ => ModuleExport::Any,
        }
    }

    /// The export an argument passes back into its module. A field read off
    /// an export, such as a TypeScript enum member, holds what that export
    /// does.
    fn passed_export(&self, argument: &'a Expression<'a>) -> Option<(&'a str, ModuleExport)> {
        let (source, export) = self.module_function(argument, 0)?;
        if export != ModuleExport::Any {
            return Some((source, export));
        }
        let mut current = argument;
        for _ in 0..=MAX_LOCATION_DEPTH {
            let Some((object, _)) = self.member_parts(inner(current)) else {
                break;
            };
            match self.module_function(object, 0) {
                Some((root, export @ (ModuleExport::Name(_) | ModuleExport::Default)))
                    if root == source =>
                {
                    return Some((source, ModuleExport::Field(Box::new(export))));
                }
                Some((root, ModuleExport::Any)) if root == source => current = object,
                _ => break,
            }
        }
        Some((source, ModuleExport::Any))
    }

    /// A module value used as an argument to the same module is recorded
    /// by `module_entries`; the field read is not a separate escape.
    fn returned_to_module(&self, node: NodeId) -> bool {
        for parent in self.nodes.ancestor_ids(node) {
            let (callee, arguments) = match self.nodes.kind(parent) {
                AstKind::CallExpression(call) => (&call.callee, &call.arguments),
                AstKind::NewExpression(call) => (&call.callee, &call.arguments),
                _ => continue,
            };
            let Some((target, _)) = self.module_function(callee, 0) else {
                return false;
            };
            return arguments
                .iter()
                .filter_map(Argument::as_expression)
                .any(|argument| {
                    contains(argument.span(), self.span(node))
                        && self
                            .module_function(argument, 0)
                            .is_some_and(|(source, _)| source == target)
                });
        }
        false
    }

    /// Whether a module object or function at `node` is only called or
    /// constructed, has a field called or constructed, or initializes a
    /// variable this analysis follows, as it is or as an interop helper
    /// copies it.
    fn module_use(&self, node: NodeId) -> bool {
        let mut current = node;
        for parent in self.nodes.ancestor_ids(node) {
            match self.nodes.kind(parent) {
                AstKind::ParenthesizedExpression(_) | AstKind::AwaitExpression(_) => {
                    current = parent;
                }
                AstKind::CallExpression(call) if call.callee.span() == self.span(current) => {
                    return true;
                }
                // `module_entries` passes every construction on.
                AstKind::NewExpression(call) if call.callee.span() == self.span(current) => {
                    return true;
                }
                AstKind::CallExpression(call)
                    if call
                        .arguments
                        .first()
                        .is_some_and(|argument| argument.span() == self.span(current))
                        && self.copies_module(call) =>
                {
                    current = parent;
                }
                // Loading a module for its effects passes it nothing.
                AstKind::ExpressionStatement(_) => return true,
                AstKind::VariableDeclarator(declarator) => {
                    // An alias is followed only while its module origin can
                    // still be resolved within the analysis bound.
                    return declarator.init.as_ref().is_some_and(|init| {
                        init.span() == self.span(current) && self.module_function(init, 0).is_some()
                    }) && match &declarator.id {
                        BindingPattern::BindingIdentifier(_) => true,
                        BindingPattern::ObjectPattern(pattern) => {
                            pattern.rest.is_none()
                                && pattern.properties.iter().all(|property| {
                                    key_name(&property.key).is_some()
                                        && match &property.value {
                                            BindingPattern::BindingIdentifier(_) => true,
                                            BindingPattern::AssignmentPattern(pattern) => {
                                                matches!(
                                                    pattern.left,
                                                    BindingPattern::BindingIdentifier(_)
                                                )
                                            }
                                            _ => false,
                                        }
                                })
                        }
                        _ => false,
                    };
                }
                AstKind::AssignmentExpression(assignment)
                    if assignment.right.span() == self.span(current) =>
                {
                    // Re-exporting a module passes its calls on.
                    return expression_target(&assignment.left).is_some_and(|(object, name)| {
                        self.is_global(object, "module") && name == Some("exports")
                    });
                }
                kind => {
                    return member_property(kind)
                        .is_some_and(|(object, _)| object.span() == self.span(current))
                        && (self.invoked(parent)
                            // A variable only holding the field is followed.
                            || matches!(self.nodes.parent_kind(parent), AstKind::VariableDeclarator(declarator)
                                if matches!(&declarator.id, BindingPattern::BindingIdentifier(binding)
                                    if binding.symbol_id.get().and_then(|symbol| self.module_binding(symbol)).is_some())
                                    && declarator.init.as_ref().is_some_and(|init| init.span() == self.span(parent))));
                }
            }
        }
        false
    }

    /// Whether `node` is what a call calls or a construction constructs,
    /// through parentheses or `(0, f)`.
    fn invoked(&self, node: NodeId) -> bool {
        let mut callee = node;
        for parent in self.nodes.ancestor_ids(node) {
            match self.nodes.kind(parent) {
                AstKind::ParenthesizedExpression(_) => callee = parent,
                AstKind::SequenceExpression(sequence)
                    if sequence
                        .expressions
                        .last()
                        .is_some_and(|last| last.span() == self.span(callee)) =>
                {
                    callee = parent;
                }
                AstKind::CallExpression(call) => return call.callee.span() == self.span(callee),
                AstKind::NewExpression(call) => return call.callee.span() == self.span(callee),
                _ => return false,
            }
        }
        false
    }

    /// The local specifier of a module a symbol holds, or holds a
    /// function or field of, when it is bound to one.
    fn module_binding(&self, symbol: SymbolId) -> Option<&'a str> {
        let declaration = self.scoping.symbol_declaration(symbol);
        match self.nodes.kind(declaration) {
            AstKind::ImportSpecifier(_)
            | AstKind::ImportDefaultSpecifier(_)
            | AstKind::ImportNamespaceSpecifier(_) => self.import_source(declaration),
            AstKind::VariableDeclarator(declarator) => {
                let init = declarator.init.as_ref()?;
                if self.module_return(init, 0) {
                    return None;
                }
                self.module_function(init, 0)
                    .map(|(specifier, _)| specifier)
            }
            _ => None,
        }
    }

    /// Whether an expression holds what a call returned, or a field of it,
    /// rather than a module or one of its exports. A module's functions
    /// return values the caller uses like any other.
    fn module_return(&self, expression: &'a Expression<'a>, depth: usize) -> bool {
        if depth > MAX_LOCATION_DEPTH || self.local_module(expression, 0).is_some() {
            return false;
        }
        match inner(expression) {
            Expression::CallExpression(_) => true,
            Expression::Identifier(identifier) => self
                .resolved(identifier)
                .and_then(|symbol| self.initializer(symbol))
                .is_some_and(|init| self.module_return(init, depth + 1)),
            expression => self
                .member_parts(expression)
                .is_some_and(|(object, _)| self.module_return(object, depth + 1)),
        }
    }

    fn import_source(&self, specifier: NodeId) -> Option<&'a str> {
        match self.nodes.parent_kind(specifier) {
            AstKind::ImportDeclaration(import) => {
                self.local_specifier(import.source.value.as_str()?)
            }
            _ => None,
        }
    }

    /// Whether a call hands back the module its only argument is, or a copy
    /// of it: a call to an interop helper `ModuleCopy` judges to.
    fn copies_module(&self, call: &'a CallExpression<'a>) -> bool {
        let (Expression::Identifier(callee), [argument]) = (
            call.callee.get_inner_expression(),
            call.arguments.as_slice(),
        ) else {
            return false;
        };
        !call.optional
            && argument.as_expression().is_some()
            && self.resolved(callee).is_some_and(|helper| {
                *self
                    .module_copies
                    .borrow_mut()
                    .entry(helper)
                    .or_insert_with(|| ModuleCopy::copies(self.nodes, self.scoping, helper))
            })
    }

    /// The local specifier of a module an expression is the object of:
    /// `require` or an awaited dynamic `import` of one, a namespace or
    /// default import of one, an interop helper's copy of one, or a
    /// variable only ever holding one.
    fn local_module(&self, expression: &'a Expression<'a>, depth: usize) -> Option<&'a str> {
        if depth > MAX_LOCATION_DEPTH {
            return None;
        }
        // A dynamic import is the module only once awaited.
        if let Expression::AwaitExpression(awaited) = expression.get_inner_expression()
            && let Expression::ImportExpression(import) = awaited.argument.get_inner_expression()
        {
            return self.imported(import);
        }
        match inner(expression) {
            Expression::CallExpression(call) => self.required(call).or_else(|| {
                let module =
                    self.local_module(call.arguments.first()?.as_expression()?, depth + 1)?;
                self.copies_module(call).then_some(module)
            }),
            Expression::Identifier(identifier) => {
                let symbol = self.resolved(identifier)?;
                let declaration = self.scoping.symbol_declaration(symbol);
                match self.nodes.kind(declaration) {
                    AstKind::ImportDefaultSpecifier(_) | AstKind::ImportNamespaceSpecifier(_) => {
                        self.import_source(declaration)
                    }
                    _ => self.local_module(self.initializer(symbol)?, depth + 1),
                }
            }
            _ => None,
        }
    }

    /// The key an object pattern within `span` binds `symbol` from, with
    /// or without a default.
    fn pattern_key(&self, span: Span, symbol: SymbolId) -> Option<&'a str> {
        let first = self
            .identifiers
            .partition_point(|(start, _, _)| *start < span.start);
        self.identifiers[first..]
            .iter()
            .take_while(|(start, _, _)| *start < span.end)
            .find_map(|(_, _, node)| {
                let AstKind::BindingIdentifier(binding) = self.nodes.kind(*node) else {
                    return None;
                };
                if binding.symbol_id.get() != Some(symbol) {
                    return None;
                }
                let mut property = self.nodes.parent_id(*node);
                if matches!(self.nodes.kind(property), AstKind::AssignmentPattern(_)) {
                    property = self.nodes.parent_id(property);
                }
                match self.nodes.kind(property) {
                    AstKind::BindingProperty(property) => key_name(&property.key),
                    _ => None,
                }
            })
    }

    /// A specifier that loads one of the action's own files, or a package the
    /// repository vendors.
    fn local_specifier(&self, specifier: &'a str) -> Option<&'a str> {
        (is_relative_specifier(specifier)
            || self.context.packages.iter().any(|known| known == specifier))
        .then_some(specifier)
    }

    /// The local specifier a dynamic `import` loads.
    fn imported(&self, import: &'a ImportExpression<'a>) -> Option<&'a str> {
        match &import.source {
            Expression::StringLiteral(literal) => self.local_specifier(literal.value.as_str()?),
            _ => None,
        }
    }

    /// The local specifier a `require` call loads.
    fn required(&self, call: &'a CallExpression<'a>) -> Option<&'a str> {
        if !self.is_global(&call.callee, "require") {
            return None;
        }
        match call.arguments.first().and_then(Argument::as_expression) {
            Some(Expression::StringLiteral(literal)) => {
                self.local_specifier(literal.value.as_str()?)
            }
            _ => None,
        }
    }

    /// The module export a callee calls, when it is one of the action's
    /// other files: a module or its field, a function imported or
    /// destructured from one, or a variable only ever holding such a value.
    fn module_function(
        &self,
        callee: &'a Expression<'a>,
        depth: usize,
    ) -> Option<(&'a str, ModuleExport)> {
        if depth > MAX_LOCATION_DEPTH {
            return None;
        }
        if let Some(specifier) = self.local_module(callee, 0) {
            return Some((specifier, ModuleExport::Default));
        }
        match inner(callee) {
            // What a module's function returns may be another of its
            // functions.
            Expression::CallExpression(call) => {
                let (specifier, _) = self.module_function(&call.callee, depth + 1)?;
                Some((specifier, ModuleExport::Any))
            }
            Expression::Identifier(identifier) => {
                let symbol = self.resolved(identifier)?;
                let declaration = self.scoping.symbol_declaration(symbol);
                match self.nodes.kind(declaration) {
                    AstKind::ImportSpecifier(specifier) => Some((
                        self.import_source(declaration)?,
                        match specifier.imported.name().as_str() {
                            "default" => ModuleExport::Default,
                            name => ModuleExport::Name(name.to_string()),
                        },
                    )),
                    AstKind::VariableDeclarator(declarator)
                        if !matches!(declarator.id, BindingPattern::BindingIdentifier(_)) =>
                    {
                        if self.is_written(symbol) {
                            return None;
                        }
                        let specifier = self.local_module(declarator.init.as_ref()?, 0)?;
                        Some((
                            specifier,
                            self.pattern_key(declarator.id.span(), symbol)
                                .map_or(ModuleExport::Any, |key| {
                                    ModuleExport::Name(key.to_string())
                                }),
                        ))
                    }
                    _ => self.module_function(self.initializer(symbol)?, depth + 1),
                }
            }
            expression => {
                let (object, name) = self.member_parts(expression)?;
                if let Some(specifier) = self.local_module(object, 0) {
                    return Some((
                        specifier,
                        match name {
                            Some("default") => ModuleExport::Default,
                            Some(name) => ModuleExport::Name(name.to_string()),
                            None => ModuleExport::Any,
                        },
                    ));
                }
                let (specifier, _) = self.module_function(object, depth + 1)?;
                Some((specifier, ModuleExport::Any))
            }
        }
    }

    fn executions(&self) -> Vec<LocatedExecution> {
        let mut directories: Vec<(u32, LocatedDirectory)> = Vec::new();
        for node in self.nodes.iter() {
            if let AstKind::CallExpression(call) = node.kind()
                && let Some((object, "chdir")) = expression_property(inner(&call.callee))
                && self.is_global(object, "process")
                && !self.windows_only(call.span)
            {
                let directory = match call.arguments.first().and_then(Argument::as_expression) {
                    Some(argument) => LocatedDirectory::from_value(&self.evaluate(argument, 0)),
                    None => LocatedDirectory::Unresolved,
                };
                directories.push((call.span.start, directory));
            }
        }
        directories.sort_by_key(|(start, _)| *start);
        let mut executions = Vec::new();
        if self.escaped_locations {
            // The caller may execute an exported location or hand it back
            // through a helper whose argument binding is not proven.
            executions.push(LocatedExecution::unresolved(SourceFileKind::JavaScript));
        }
        if self.extends_search_path() {
            executions.push(LocatedExecution::unresolved(SourceFileKind::Shell));
        }
        for node in self.nodes.iter() {
            let (span, callee, arguments, constructor) = match node.kind() {
                AstKind::CallExpression(call) => (call.span, &call.callee, &call.arguments, false),
                AstKind::NewExpression(call) => (call.span, &call.callee, &call.arguments, true),
                _ => continue,
            };
            if self.windows_only(span) {
                continue;
            }
            let Some((receiver, name)) = self.callee_name(callee) else {
                continue;
            };
            if !constructor && self.copy_callee(callee) {
                self.record_copy(arguments, &mut executions);
            }
            if !constructor
                && name == "writeFileSync"
                && let Some(Expression::CallExpression(read)) = arguments
                    .get(1)
                    .and_then(Argument::as_expression)
                    .map(inner)
                && self
                    .callee_name(&read.callee)
                    .is_some_and(|(_, name)| name == "readFileSync")
            {
                self.record_copy(&read.arguments, &mut executions);
            }
            if !constructor && name == "pipe"
                && let Some(Expression::CallExpression(read)) = receiver.map(inner)
                && self
                    .callee_name(&read.callee)
                    .is_some_and(|(_, name)| name == "createReadStream")
                && arguments.first().and_then(Argument::as_expression).is_some_and(|argument| {
                    matches!(inner(argument), Expression::CallExpression(write)
                        if self.callee_name(&write.callee).is_some_and(|(_, name)| name == "createWriteStream"))
                })
            {
                self.record_copy(&read.arguments, &mut executions);
            }
            let (receiver, name) = match self.execution_alias(callee) {
                Some(named) if !constructor => named,
                _ => (receiver, name),
            };
            let runs = if constructor {
                name == "Worker"
            } else {
                EXECUTION_CALLS.contains(&name)
            };
            if !runs || name == "exec" && receiver.is_some_and(|receiver| self.is_regex(receiver)) {
                continue;
            }
            let default_directory = directories
                .iter()
                .rev()
                .find(|(start, _)| *start < span.start)
                .map_or_else(
                    || self.context.directory.clone(),
                    |(_, directory)| directory.clone(),
                );
            if default_directory == LocatedDirectory::Caller
                && !arguments
                    .iter()
                    .any(|argument| self.is_tainted(argument.span()))
            {
                continue;
            }
            self.record_execution(name, arguments, default_directory, &mut executions);
        }
        executions
    }

    /// Whether a known location is added to the search path, so that a bare
    /// command name may later run one of its files. Values that are only
    /// derived from a location do not count: `@actions/tool-cache` adds the
    /// directories it downloads to.
    fn extends_search_path(&self) -> bool {
        self.nodes.iter().any(|node| {
            let added = match node.kind() {
                AstKind::CallExpression(call) if !self.windows_only(call.span) => {
                    let argument =
                        |index: usize| call.arguments.get(index).and_then(Argument::as_expression);
                    match self.callee_name(&call.callee) {
                        Some((_, "addPath")) => argument(0),
                        Some((
                            _,
                            "appendFile" | "appendFileSync" | "writeFile" | "writeFileSync",
                        )) if argument(0)
                            .map(inner)
                            .and_then(expression_property)
                            .is_some_and(|(object, name)| {
                                name == "GITHUB_PATH" && self.environment_object(object)
                            }) =>
                        {
                            argument(1)
                        }
                        _ => None,
                    }
                }
                AstKind::AssignmentExpression(assignment)
                    if !self.windows_only(assignment.span)
                        && assignment
                            .left
                            .as_member_expression()
                            .is_some_and(|member| {
                                member
                                    .static_property_name()
                                    .is_some_and(|name| name.as_str() == Some("PATH"))
                                    && self.environment_object(member.object())
                            }) =>
                {
                    Some(&assignment.right)
                }
                _ => None,
            };
            added.is_some_and(|added| {
                let value = self.evaluate(added, 0);
                [SELF_LOCATION, ACTION_LOCATION]
                    .iter()
                    .any(|location| value.contains(location))
            })
        })
    }

    /// The execution function a variable holds, itself or as `promisify` or
    /// `bind` wraps it, with the object it belongs to.
    fn execution_alias(
        &self,
        callee: &'a Expression<'a>,
    ) -> Option<(Option<&'a Expression<'a>>, &'a str)> {
        let Expression::Identifier(identifier) = inner(callee) else {
            return None;
        };
        let symbol = self.resolved(identifier)?;
        if let Some(known) = self.execution_aliases.borrow().get(&symbol) {
            return *known;
        }
        let mut current = self.initializer(symbol);
        let mut alias = None;
        for _ in 0..MAX_LOCATION_DEPTH {
            let Some(value) = current.take() else {
                break;
            };
            if let Expression::CallExpression(call) = inner(value) {
                current = match self.callee_name(&call.callee) {
                    Some((_, "promisify")) => {
                        call.arguments.first().and_then(Argument::as_expression)
                    }
                    Some((Some(function), "bind")) => Some(function),
                    _ => None,
                };
                continue;
            }
            alias = self
                .callee_name(value)
                .filter(|(_, name)| EXECUTION_CALLS.contains(name));
            if alias.is_none()
                && let Expression::Identifier(identifier) = inner(value)
            {
                current = self
                    .resolved(identifier)
                    .and_then(|symbol| self.initializer(symbol));
            }
        }
        self.execution_aliases.borrow_mut().insert(symbol, alias);
        alias
    }

    fn copy_callee(&self, callee: &'a Expression<'a>) -> bool {
        let mut current = Some(callee);
        let mut seen = HashSet::new();
        for _ in 0..MAX_LOCATION_DEPTH {
            let Some(expression) = current.take() else {
                break;
            };
            if self
                .callee_name(expression)
                .is_some_and(|(receiver, name)| {
                    COPY_CALLS.contains(&name)
                        || MODULE_COPY_CALLS.contains(&name)
                            && self.module_copy_callee(expression, receiver)
                })
            {
                return true;
            }
            let Expression::Identifier(identifier) = inner(expression) else {
                break;
            };
            let Some(symbol) = self.resolved(identifier) else {
                break;
            };
            if !seen.insert(symbol) {
                break;
            }
            current = self.initializer(symbol);
        }
        false
    }

    fn module_copy_callee(
        &self,
        callee: &'a Expression<'a>,
        receiver: Option<&'a Expression<'a>>,
    ) -> bool {
        if let Some(receiver) = receiver {
            return self.module_value(receiver, 0);
        }
        let Expression::Identifier(identifier) = inner(callee) else {
            return false;
        };
        let Some(symbol) = self.resolved(identifier) else {
            return false;
        };
        let declaration = self.scoping.symbol_declaration(symbol);
        match self.nodes.kind(declaration) {
            AstKind::ImportSpecifier(_) => true,
            AstKind::VariableDeclarator(declarator)
                if !matches!(declarator.id, BindingPattern::BindingIdentifier(_)) =>
            {
                declarator
                    .init
                    .as_ref()
                    .is_some_and(|init| self.module_value(init, 0))
            }
            _ => false,
        }
    }

    fn module_value(&self, expression: &'a Expression<'a>, depth: usize) -> bool {
        if depth >= MAX_LOCATION_DEPTH {
            return false;
        }
        match inner(expression) {
            Expression::CallExpression(call) => {
                self.is_global(&call.callee, "require")
                    || self.loads_natively(call)
                    || matches!(inner(&call.callee), Expression::Identifier(loader)
                        if matches!(loader.name.as_str(), "__nccwpck_require__" | "__webpack_require__")
                            && matches!(call.arguments.first().and_then(Argument::as_expression).map(inner),
                                Some(Expression::NumericLiteral(_) | Expression::StringLiteral(_))))
                    || self.guard.wrapper(call)
                        && call
                            .arguments
                            .first()
                            .and_then(Argument::as_expression)
                            .is_some_and(|value| self.module_value(value, depth + 1))
            }
            Expression::Identifier(identifier) => {
                let Some(symbol) = self.resolved(identifier) else {
                    return false;
                };
                let declaration = self.scoping.symbol_declaration(symbol);
                matches!(
                    self.nodes.kind(declaration),
                    AstKind::ImportDefaultSpecifier(_) | AstKind::ImportNamespaceSpecifier(_)
                ) || self
                    .initializer(symbol)
                    .is_some_and(|init| self.module_value(init, depth + 1))
            }
            expression => expression_property(expression).is_some_and(|(object, name)| {
                name == "default" && self.module_value(object, depth + 1)
            }),
        }
    }

    fn record_copy(&self, arguments: &'a [Argument<'a>], executions: &mut Vec<LocatedExecution>) {
        let Some(first) = arguments.first() else {
            return;
        };
        let Some(source) = first.as_expression() else {
            if self.is_tainted(first.span()) {
                executions.push(LocatedExecution::unresolved(SourceFileKind::JavaScript));
            }
            return;
        };
        let value = self.evaluate(source, 0);
        if !is_location_derived(&value) {
            return;
        }
        if value.contains(UNRESOLVED_LOCATION)
            && let Expression::BinaryExpression(binary) = inner(source)
            && binary.operator == BinaryOperator::Addition
            && let Some(suffix) = literal_text(&binary.right)
            && let Some(kind) = executable_source_kind(suffix)
        {
            executions.push(LocatedExecution::copied(
                &format!("{SELF_LOCATION}/{}", suffix.trim_start_matches("./")),
                kind,
            ));
        }
        match executable_source_kind(&value) {
            Some(kind) => {
                executions.push(LocatedExecution::copied(&value, kind));
            }
            None if !is_copied_data_path(&value) => {
                executions.push(LocatedExecution::unresolved(SourceFileKind::JavaScript));
            }
            None => {}
        }
    }

    /// Whether an options argument may choose a located program, shell,
    /// interpreter, environment or input: any located option other than
    /// those that cannot.
    fn selects_program(&self, argument: &'a Expression<'a>) -> bool {
        if matches!(
            inner(argument),
            Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
        ) {
            return false;
        }
        let Some(object) = self.object_literal(argument) else {
            return self.is_tainted(argument.span());
        };
        object.properties.iter().any(|property| match property {
            ObjectPropertyKind::ObjectProperty(property) => {
                !key_name(&property.key).is_some_and(|key| INERT_OPTIONS.contains(&key))
                    && self.is_tainted(property.span)
            }
            ObjectPropertyKind::MethodProperty(method) => {
                !key_name(&method.key).is_some_and(|key| INERT_OPTIONS.contains(&key))
                    && self.is_tainted(method.span)
            }
            ObjectPropertyKind::SpreadProperty(spread) => self.is_tainted(spread.span),
        })
    }

    fn record_execution(
        &self,
        name: &str,
        arguments: &'a [Argument<'a>],
        default_directory: LocatedDirectory,
        executions: &mut Vec<LocatedExecution>,
    ) {
        let Some(first) = arguments.first().and_then(Argument::as_expression) else {
            executions.push(LocatedExecution::unresolved(SourceFileKind::Shell));
            return;
        };
        let mut rest = Vec::new();
        for argument in arguments.iter().skip(1) {
            match argument.as_expression() {
                Some(expression) => rest.push(expression),
                None if self.is_tainted(argument.span()) => {
                    executions.push(LocatedExecution::unresolved(SourceFileKind::Shell));
                    return;
                }
                None => {}
            }
        }
        let extra = rest.first().copied().filter(|argument| {
            matches!(inner(argument), Expression::ArrayExpression(_))
                || matches!(inner(argument), Expression::Identifier(_))
                    && self.object_literal(argument).is_none()
        });
        // A variable in the arguments' place may hold options instead, as
        // Node accepts either there; only an array is certainly arguments.
        let options: Vec<&'a Expression<'a>> = rest
            .iter()
            .copied()
            .filter(|argument| !self.is_array(argument))
            .collect();
        if options
            .iter()
            .any(|argument| self.selects_program(argument))
        {
            executions.push(LocatedExecution::unresolved(SourceFileKind::Shell));
        }
        let directory = options
            .iter()
            .find_map(|argument| self.options_directory(argument))
            .unwrap_or(default_directory);
        let program = self.evaluate(first, 0);
        let extra = extra.map(|argument| self.evaluate_words(argument, 0));
        let command_string = matches!(
            name,
            "exec" | "execSync" | "getExecOutput" | "execaCommand" | "execaCommandSync"
        ) || program.contains(char::is_whitespace);
        let scan = ShellScan {
            depth: 0,
            composite: false,
        };
        match (name, extra) {
            ("fork" | "Worker" | "execaNode", _) => command_located_executions(
                &["node".to_string(), program],
                &directory,
                scan,
                executions,
            ),
            (_, None) if command_string => shell_script_executions(
                &program,
                false,
                scan,
                ShellLocationState::starting_in(directory),
                executions,
            ),
            (_, extra) => {
                let mut words = if command_string {
                    shell_words(&program)
                } else {
                    vec![program]
                };
                words.extend(extra.unwrap_or_default());
                command_located_executions(&words, &directory, scan, executions);
            }
        }
    }
}

/// The object and field an assignment target writes, when it is a member;
/// a computed key without a static name writes any field.
fn expression_target<'a>(
    target: &'a AssignmentTarget<'a>,
) -> Option<(&'a Expression<'a>, Option<&'a str>)> {
    match target {
        AssignmentTarget::StaticMemberExpression(member) => {
            Some((&member.object, Some(member.property.name.as_str())))
        }
        AssignmentTarget::PrivateFieldExpression(member) => {
            Some((&member.object, Some(member.field.name.as_str())))
        }
        AssignmentTarget::ComputedMemberExpression(member) => Some((
            &member.object,
            match &member.expression {
                Expression::StringLiteral(key) => key.value.as_str(),
                _ => None,
            },
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lone_surrogates_withdraw_native_modules_and_retain_patches() {
        for source in [
            r"const value = '\uD800';",
            r"const value = `\uDC00`;",
            r"import './\uD800.js';",
            r"require('node:fs\uD800');",
            r"const object = {'\uD800': 1};",
        ] {
            let usage = parsed_builtin_use(
                "index.js",
                &format!("{source}\nrequire('path').join = replacement;"),
            );
            assert!(usage.replaces_loader, "{source}");
            assert!(usage.other_loader_replacement, "{source}");
            assert!(
                usage.patched.iter().any(|patch| patch == "path:join"),
                "{source}"
            );
        }
        for source in [
            r"const value = '\uD83D\uDE80';",
            r"const value = '\\ud800';",
            "import { createRequire } from 'node:module'; const load = createRequire(import.meta.url); load('fs');",
            "require(`fs`);",
        ] {
            assert!(
                !parsed_builtin_use("index.js", source).replaces_loader,
                "{source}"
            );
        }
    }

    #[test]
    fn replacing_the_platform_is_recorded_for_the_action() {
        let replaces = |source: &str| {
            parsed_builtin_use("index.js", source)
                .patched
                .iter()
                .any(|patch| patch == PLATFORM_PATCH)
        };
        for source in [
            "Object.defineProperty(process, 'platform', { value: 'win32' });",
            "process.platform = 'win32';",
            "process[key] = 'win32';",
            "delete process.platform;",
            "process.__defineGetter__('platform', () => 'win32');",
            "const p = process; p.platform = 'win32';",
            "let p = process; p = other;",
            "patch(process);",
            "exports.process = process;",
            "process = other;",
            "globalThis.process = other;",
            "const g = globalThis; g.process = other;",
            "global[key] = other;",
            "Object.defineProperty(globalThis, key, { value: other });",
            "Object.assign(globalThis, other);",
            "require('node:process').platform = 'win32';",
            "import process from 'node:process'; patch(process);",
            "var p = process; var p = other; p.platform;",
            "const p = flag ? process : other; patch(p);",
            "globalThis.__defineGetter__('process', () => other);",
            "const define = Object.defineProperty; define(globalThis, 'process', other);",
            "Object.defineProperty.call(Object, globalThis, 'process', other);",
            "Object.defineProperty.apply(Object, [globalThis, 'process', other]);",
            "const { defineProperty: define } = Object; define(globalThis, 'process', other);",
            "const { set } = Reflect; set(globalThis, 'process', other);",
            "const root = flag ? globalThis : global; root.process = other;",
            "(function () { this.process = other; })();",
            "Function('return this')()[key] = other;",
            "function patch(root) { const p = root.process; define(p); }",
            "const { process: p } = globalThis;",
            "function patch({ process }) {}",
            "Reflect.get(globalThis, 'process');",
            "with (other) { run(); }",
            "import * as module from 'node:process'; patch(module.default);",
        ] {
            assert!(replaces(source), "{source}");
        }
        for source in [
            "const windows = process.platform === 'win32';",
            "const { platform, env } = process;",
            "const p = process; p.env.NAME = p.argv[2];",
            "if (typeof process !== 'undefined' && process.versions) { process.exitCode = 1; }",
            "const node = typeof process === 'object' && process ? process.version : '';",
            "process.env[name] = value; delete process.env.DEBUG;",
            "const key = Symbol.for('dispatcher'); Object.defineProperty(globalThis, key, { value: 1 });",
            "Object.assign(globalThis, { fetch });",
            "Object.assign(globalThis, { fetch() {} });",
            "function run(process) { process.platform = 'win32'; }",
            "const browser = typeof window !== 'undefined' && window.process && window.process.type;",
            "class Permissions { constructor() { this.process = false; } static parse(like) { const made = new Permissions(); if (like.process) { made.process = true; } return made; } }",
            "function each(callback, thisArg = globalThis) { mark(globalThis); return global[name]; }",
            "exports.platform = os.platform(); class Glob { constructor(options) { this.platform = options.platform; } }",
            "var __webpack_modules__ = ({ 1708: ((module) => { module.exports = require('node:process'); }) });\nvar __webpack_module_cache__ = {};\nfunction __nccwpck_require__(moduleId) {\n  var cachedModule = __webpack_module_cache__[moduleId];\n  if (cachedModule !== undefined) { return cachedModule.exports; }\n  var module = __webpack_module_cache__[moduleId] = { exports: {} };\n  __webpack_modules__[moduleId].call(module.exports, module, module.exports, __nccwpck_require__);\n  return module.exports;\n}\nconst process_1 = __nccwpck_require__(1708);\nprocess_1.stdout.write(process_1.platform);",
            "var __webpack_modules__ = ({ 1708(module) { module.exports = require('node:process'); } });\nvar __webpack_module_cache__ = {};\nfunction __nccwpck_require__(moduleId) {\n  var cachedModule = __webpack_module_cache__[moduleId];\n  if (cachedModule !== undefined) { return cachedModule.exports; }\n  var module = __webpack_module_cache__[moduleId] = { exports: {} };\n  __webpack_modules__[moduleId].call(module.exports, module, module.exports, __nccwpck_require__);\n  return module.exports;\n}\nconst process_1 = __nccwpck_require__(1708);\nprocess_1.stdout.write(process_1.platform);",
        ] {
            assert!(!replaces(source), "{source}");
        }
        assert!(replaces(
            "var __webpack_modules__ = ({ 1708: ((module) => { module.exports = require('node:process'); }) });\nvar __webpack_module_cache__ = {};\nfunction __nccwpck_require__(moduleId) {\n  var module = __webpack_module_cache__[moduleId] = { exports: {} };\n  __webpack_modules__[moduleId].call(module.exports, module, module.exports, __nccwpck_require__);\n  return module.exports;\n}\npatch(__nccwpck_require__(1708));"
        ));
    }

    #[test]
    fn replacing_assert_is_recorded_for_the_action() {
        let replaces = |source: &str| {
            parsed_builtin_use(
                "index.js",
                &format!("const assert = require('assert');\n{source}"),
            )
            .patched
            .iter()
            .any(|patch| patch == "assert:*")
        };
        for source in [
            "assert.__defineGetter__('ok', () => other);",
            "delete assert.ok;",
            "({ ok: assert.ok } = other);",
            "assert[key] = other;",
            "const held = [assert];",
            "exports.assert = assert;",
            "other.patch(assert);",
            "var again = assert; var again = other;",
            "module.exports = () => assert;",
        ] {
            assert!(replaces(source), "{source}");
        }
        for source in [
            "assert(value); assert.ok(value); (0, assert.strictEqual)(1, 1);",
            "const { AssertionError } = assert; throw new assert.AssertionError({});",
            "const check = assert; check.ok(value instanceof assert.AssertionError);",
            "function use(module) { module.ok(value); } use(assert);",
            "if (assert && typeof assert.ok === 'function') { assert.ok(value); }",
        ] {
            assert!(!replaces(source), "{source}");
        }
    }

    #[test]
    fn surrogate_keys_and_literals_do_not_alias_escape_text() {
        let allocator = Allocator::default();
        let parsed = Parser::new(
            &allocator,
            r"const object = {'\uD800': 1, '\\ud800': 2, '�': 3, '\uD83D\uDE80': 4}; object['\uD800']; object['\\ud800'];",
            SourceType::unambiguous(),
        ).parse();
        assert!(parsed.diagnostics.is_empty());
        let semantic = SemanticBuilder::new()
            .with_build_nodes(true)
            .build(&parsed.program)
            .semantic;
        let keys: Vec<_> = semantic
            .nodes()
            .iter()
            .filter_map(|node| match node.kind() {
                AstKind::ObjectProperty(property) => Some(key_name(&property.key)),
                _ => None,
            })
            .collect();
        assert_eq!(keys, [None, Some(r"\ud800"), Some("�"), Some("🚀")]);
        let members: Vec<_> = semantic
            .nodes()
            .iter()
            .filter_map(|node| match node.kind() {
                AstKind::ComputedMemberExpression(member) => Some(literal_text(&member.expression)),
                _ => None,
            })
            .collect();
        assert_eq!(members, [None, Some(r"\ud800")]);
    }
}
