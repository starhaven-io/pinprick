//! Finds the calls in a Python source that fetch at runtime, by the function
//! they reach: through an import's new name, a session, or arguments on
//! later lines.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_ast::{
    Arguments, Expr, ExprCall, ExprDict, FStringPartRef, InterpolatedStringElement, Operator, Stmt,
};
use ruff_text_size::Ranged;

use crate::audit_fetches::{
    DYNAMIC, FetchCall, FetchKind, MAX_STEPS, Reading, SourceFetches, bounded, combine,
    script_downloads, words_download,
};
use crate::audit_shell::shell_words;

/// Bounds alias chains and expression nesting.
const MAX_DEPTH: usize = 32;

const REQUEST_METHODS: &[&str] = &["get", "post", "put", "patch", "head", "delete"];

/// Functions that run their first argument as a script or an argument vector.
const EXECUTION_FUNCTIONS: &[&str] = &[
    "os.system",
    "os.popen",
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.Popen",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell",
];

/// Functions that run the program their first argument names.
const PROGRAM_FUNCTIONS: &[&str] = &[
    "asyncio.create_subprocess_exec",
    "os.execv",
    "os.execve",
    "os.execvp",
    "os.execvpe",
    "os.execl",
    "os.execle",
    "os.execlp",
    "os.execlpe",
];

#[derive(Clone)]
enum Binding<'a> {
    /// An expression, and the scope whose names it uses.
    Value(usize, &'a Expr),
    Import(String),
    Unknown,
}

#[derive(Default)]
struct Scope<'a> {
    parent: usize,
    names: HashMap<String, Vec<Binding<'a>>>,
}

/// What names lead to, by the scope that binds each.
type Followed = RefCell<HashMap<(usize, String), Vec<String>>>;

struct Calls<'a> {
    scopes: Vec<Scope<'a>>,
    stack: Vec<usize>,
    /// What code puts in a table after creating it, by where it does so.
    added: Vec<(usize, &'a str, Binding<'a>)>,
    /// The same, by the scope that binds the table's name.
    additions: HashMap<(usize, &'a str), Vec<Binding<'a>>>,
    calls: Vec<(usize, &'a ExprCall)>,
    steps: Cell<usize>,
    known_names: Followed,
    known_texts: Followed,
    known_words: Followed,
    known_tables: Followed,
}

pub(crate) fn parsed_fetches(code: &str) -> Reading {
    let Ok(parsed) = ruff_python_parser::parse_module(code) else {
        return Reading::Invalid;
    };
    let mut calls = Calls {
        scopes: vec![Scope::default()],
        stack: vec![0],
        added: Vec::new(),
        additions: HashMap::new(),
        calls: Vec::new(),
        steps: Cell::new(0),
        known_names: Followed::default(),
        known_texts: Followed::default(),
        known_words: Followed::default(),
        known_tables: Followed::default(),
    };
    for statement in &parsed.syntax().body {
        calls.visit_stmt(statement);
    }
    for (scope, name, value) in std::mem::take(&mut calls.added) {
        if let Some(scope) = calls.scope_of(scope, name) {
            calls
                .additions
                .entry((scope, name))
                .or_default()
                .push(value);
        }
    }
    let found = calls
        .calls
        .iter()
        .filter_map(|(scope, call)| {
            Some(FetchCall {
                start: call.range().start().into(),
                end: call.range().end().into(),
                callee_end: call.func.range().end().into(),
                kind: calls.fetch(*scope, call)?,
            })
        })
        .collect();
    Reading::Read(SourceFetches {
        calls: found,
        opaque: Vec::new(),
        complete: calls.steps.get() <= MAX_STEPS,
    })
}

fn argument<'a>(arguments: &'a Arguments, position: usize, names: &[&str]) -> Option<&'a Expr> {
    arguments.args.get(position).or_else(|| {
        arguments
            .keywords
            .iter()
            .find(|keyword| {
                keyword
                    .arg
                    .as_ref()
                    .is_some_and(|name| names.contains(&name.as_str()))
            })
            .map(|keyword| &keyword.value)
    })
}

/// `text` with each placeholder `next` finds, by its length, unknown.
fn substituted(text: &str, next: impl Fn(&str) -> Option<(usize, usize)>) -> String {
    let mut output = String::new();
    let mut rest = text;
    while let Some((start, length)) = next(rest) {
        output.push_str(&rest[..start]);
        output.push_str(DYNAMIC);
        rest = &rest[start + length..];
    }
    output.push_str(rest);
    output
}

fn format_placeholder(text: &str) -> Option<(usize, usize)> {
    let start = text.find('{')?;
    let length = text[start..].find('}')? + 1;
    Some((start, length))
}

fn percent_placeholder(text: &str) -> Option<(usize, usize)> {
    let start = text.find('%')?;
    let rest = &text[start + 1..];
    let named = match rest.starts_with('(') {
        true => rest.find(')')? + 1,
        false => 0,
    };
    let length = rest[named..].find(|character: char| character.is_ascii_alphabetic())?;
    Some((start, 1 + named + length + 1))
}

/// What `follow` finds, worked out once. If that leads back to the same name,
/// it finds `meanwhile` there.
fn once(
    known: &Followed,
    scope: usize,
    name: &str,
    meanwhile: Vec<String>,
    follow: impl FnOnce() -> Vec<String>,
) -> Vec<String> {
    let key = (scope, name.to_string());
    if let Some(found) = known.borrow().get(&key) {
        return found.clone();
    }
    known.borrow_mut().insert(key.clone(), meanwhile);
    let found = follow();
    known.borrow_mut().insert(key, found.clone());
    found
}

impl<'a> Calls<'a> {
    fn bind(&mut self, name: &str, binding: Binding<'a>) {
        let scope = *self.stack.last().unwrap_or(&0);
        self.scopes[scope]
            .names
            .entry(name.to_string())
            .or_default()
            .push(binding);
    }

    fn value(&self, value: Option<&'a Expr>) -> Binding<'a> {
        let scope = *self.stack.last().unwrap_or(&0);
        value.map_or(Binding::Unknown, |value| Binding::Value(scope, value))
    }

    fn bind_target(&mut self, target: &'a Expr, value: Option<&'a Expr>) {
        match target {
            Expr::Name(name) => self.bind(&name.id, self.value(value)),
            // An instance's field is known by name wherever the file reads it.
            Expr::Attribute(attribute) => {
                if let (Expr::Name(object), Some(_)) = (&*attribute.value, value) {
                    let value = self.value(value);
                    self.scopes[0]
                        .names
                        .entry(format!("{}.{}", object.id, attribute.attr))
                        .or_default()
                        .push(value);
                }
            }
            Expr::Subscript(subscript) => self.add(&subscript.value, self.value(value)),
            Expr::Tuple(tuple) => tuple
                .elts
                .iter()
                .for_each(|element| self.bind_target(element, None)),
            Expr::List(list) => list
                .elts
                .iter()
                .for_each(|element| self.bind_target(element, None)),
            Expr::Starred(starred) => self.bind_target(&starred.value, None),
            _ => {}
        }
    }

    fn add(&mut self, table: &'a Expr, value: Binding<'a>) {
        if let Expr::Name(name) = table {
            let scope = *self.stack.last().unwrap_or(&0);
            self.added.push((scope, &name.id, value));
        }
    }

    /// The scope whose binding of `name` one sees.
    fn scope_of(&self, mut scope: usize, name: &str) -> Option<usize> {
        while !self.scopes[scope].names.contains_key(name) {
            if scope == 0 {
                return None;
            }
            scope = self.scopes[scope].parent;
        }
        Some(scope)
    }

    fn bindings(&self, scope: usize, name: &str) -> &[Binding<'a>] {
        self.scope_of(scope, name)
            .and_then(|scope| self.scopes[scope].names.get(name))
            .map_or(&[], Vec::as_slice)
    }

    /// Whether to follow one more expression.
    fn step(&self, depth: usize) -> bool {
        self.steps.set(self.steps.get() + 1);
        depth <= MAX_DEPTH && self.steps.get() <= MAX_STEPS
    }

    fn fetch(&self, scope: usize, call: &'a ExprCall) -> Option<FetchKind> {
        let functions = self.names(scope, &call.func, 0);
        if functions
            .iter()
            .any(|function| self.runs_download(scope, function, &call.arguments))
        {
            return Some(FetchKind::Command);
        }
        functions.iter().find_map(|function| {
            let (library, method) = function.rsplit_once('.')?;
            let (client, position) = match (library, method) {
                ("urllib.request" | "urllib2" | "urllib", "urlopen" | "urlretrieve") => {
                    ("urllib fetching", 0)
                }
                ("requests", method) if REQUEST_METHODS.contains(&method) => {
                    ("requests library fetching", 0)
                }
                ("httpx", method) if REQUEST_METHODS.contains(&method) => ("httpx fetching", 0),
                ("requests", "request") => ("requests library fetching", 1),
                ("httpx", "request" | "stream") => ("httpx fetching", 1),
                _ => return None,
            };
            let url = argument(&call.arguments, position, &["url"])?;
            Some(FetchKind::Request {
                client: client.to_string(),
                urls: self.texts(scope, url, 0),
                known: true,
            })
        })
    }

    fn runs_download(&self, scope: usize, function: &str, arguments: &'a Arguments) -> bool {
        if PROGRAM_FUNCTIONS.contains(&function) {
            return arguments.args.first().is_some_and(|program| {
                self.texts(scope, program, 0)
                    .into_iter()
                    .any(|program| words_download(&[program]))
            });
        }
        if !EXECUTION_FUNCTIONS.contains(&function) {
            return false;
        }
        let Some(command) = argument(arguments, 0, &["args", "cmd", "command"]) else {
            return false;
        };
        words_download(&self.words(scope, command, 0))
            || self
                .texts(scope, command, 0)
                .iter()
                .any(|script| script_downloads(script))
    }

    /// The dotted names of the function or object an expression may be.
    fn names(&self, scope: usize, expression: &'a Expr, depth: usize) -> Vec<String> {
        if !self.step(depth) {
            return Vec::new();
        }
        match expression {
            Expr::Name(name) => self.bound_names(scope, &name.id, depth),
            Expr::Attribute(attribute) => {
                let mut names: Vec<String> = self
                    .names(scope, &attribute.value, depth + 1)
                    .into_iter()
                    .map(|object| format!("{object}.{}", attribute.attr))
                    .collect();
                if let Expr::Name(object) = &*attribute.value {
                    names.extend(self.bound_names(
                        0,
                        &format!("{}.{}", object.id, attribute.attr),
                        depth,
                    ));
                }
                names
            }
            Expr::Await(awaited) => self.names(scope, &awaited.value, depth + 1),
            // An instance of a client makes the client's requests.
            Expr::Call(call) => self
                .names(scope, &call.func, depth + 1)
                .into_iter()
                .filter_map(|function| match function.as_str() {
                    "requests.Session" | "requests.session" | "requests.sessions.Session" => {
                        Some("requests".to_string())
                    }
                    "httpx.Client" | "httpx.AsyncClient" => Some("httpx".to_string()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    fn bound_names(&self, scope: usize, name: &str, depth: usize) -> Vec<String> {
        self.followed(
            &self.known_names,
            scope,
            name,
            Vec::new(),
            |binding| match binding {
                Binding::Import(name) => vec![name.clone()],
                Binding::Value(scope, value) => self.names(*scope, value, depth + 1),
                Binding::Unknown => Vec::new(),
            },
        )
    }

    /// What a name's values lead to. A value that uses the name itself, as in
    /// `url = url + "/tool"`, sees what the ones before it led to.
    fn followed(
        &self,
        known: &Followed,
        scope: usize,
        name: &str,
        unbound: Vec<String>,
        follow: impl Fn(&Binding<'a>) -> Vec<String>,
    ) -> Vec<String> {
        let Some(scope) = self.scope_of(scope, name) else {
            return unbound;
        };
        once(known, scope, name, unbound, || {
            let mut found = Vec::new();
            for binding in self.bindings(scope, name).iter().take(8) {
                found.extend(follow(binding));
                if !found.is_empty() {
                    found = bounded(found);
                    known
                        .borrow_mut()
                        .insert((scope, name.to_string()), found.clone());
                }
            }
            found
        })
    }

    /// The texts an expression may be, with `DYNAMIC` for what is not known.
    fn texts(&self, scope: usize, expression: &'a Expr, depth: usize) -> Vec<String> {
        let dynamic = || vec![DYNAMIC.to_string()];
        if !self.step(depth) {
            return dynamic();
        }
        let next = depth + 1;
        bounded(match expression {
            Expr::StringLiteral(literal) => vec![literal.value.to_str().to_string()],
            Expr::FString(string) => {
                let mut texts = vec![String::new()];
                for part in &string.value {
                    match part {
                        FStringPartRef::Literal(literal) => {
                            texts = combine(&texts, &[literal.to_string()]);
                        }
                        FStringPartRef::FString(string) => {
                            for element in &string.elements {
                                texts = match element {
                                    InterpolatedStringElement::Literal(literal) => {
                                        combine(&texts, &[literal.value.to_string()])
                                    }
                                    InterpolatedStringElement::Interpolation(part) => {
                                        combine(&texts, &self.texts(scope, &part.expression, next))
                                    }
                                };
                            }
                        }
                    }
                }
                texts
            }
            Expr::BinOp(operation) if operation.op == Operator::Add => combine(
                &self.texts(scope, &operation.left, next),
                &self.texts(scope, &operation.right, next),
            ),
            Expr::BinOp(operation) if operation.op == Operator::Mod => self
                .texts(scope, &operation.left, next)
                .iter()
                .map(|text| substituted(text, percent_placeholder))
                .collect(),
            Expr::BoolOp(operation) => operation
                .values
                .iter()
                .flat_map(|value| self.texts(scope, value, next))
                .collect(),
            Expr::If(conditional) => {
                let mut texts = self.texts(scope, &conditional.body, next);
                texts.extend(self.texts(scope, &conditional.orelse, next));
                texts
            }
            Expr::Name(name) => self.followed(
                &self.known_texts,
                scope,
                &name.id,
                dynamic(),
                |binding| match binding {
                    Binding::Value(scope, value) => self.texts(*scope, value, next),
                    _ => dynamic(),
                },
            ),
            Expr::Subscript(subscript) => self.table_texts(scope, &subscript.value, next),
            Expr::Call(call) => self.call_texts(scope, call, next),
            _ => dynamic(),
        })
    }

    fn call_texts(&self, scope: usize, call: &'a ExprCall, depth: usize) -> Vec<String> {
        let dynamic = || vec![DYNAMIC.to_string()];
        let first = call.arguments.args.first();
        if let Expr::Attribute(method) = &*call.func {
            let receiver = &method.value;
            match method.attr.as_str() {
                "format" => {
                    return self
                        .texts(scope, receiver, depth)
                        .iter()
                        .map(|text| substituted(text, format_placeholder))
                        .collect();
                }
                "strip" | "rstrip" | "lstrip" => return self.texts(scope, receiver, depth),
                "join" if matches!(**receiver, Expr::StringLiteral(_)) => {
                    let separator = self.texts(scope, receiver, depth).swap_remove(0);
                    return first.map_or_else(dynamic, |words| {
                        vec![self.words(scope, words, depth).join(&separator)]
                    });
                }
                // A lookup with a default, as in `os.environ.get`.
                "get" if call.arguments.args.len() == 2 => {
                    let mut texts = dynamic();
                    texts.extend(self.texts(scope, &call.arguments.args[1], depth));
                    return texts;
                }
                _ => {}
            }
        }
        for function in self.names(scope, &call.func, depth) {
            match function.as_str() {
                "urllib.request.Request" | "urllib2.Request" | "httpx.URL" => {
                    return argument(&call.arguments, 0, &["url"])
                        .map_or_else(dynamic, |url| self.texts(scope, url, depth));
                }
                // The path of a program is as good as its name.
                "shutil.which" => {
                    return first.map_or_else(dynamic, |name| self.texts(scope, name, depth));
                }
                "os.getenv" if call.arguments.args.len() == 2 => {
                    let mut texts = dynamic();
                    texts.extend(self.texts(scope, &call.arguments.args[1], depth));
                    return texts;
                }
                _ => {}
            }
        }
        match (&*call.func, first) {
            (Expr::Name(name), Some(value)) if name.id.as_str() == "str" => {
                self.texts(scope, value, depth)
            }
            _ => dynamic(),
        }
    }

    /// The texts of any of a table's values.
    fn table_texts(&self, scope: usize, table: &'a Expr, depth: usize) -> Vec<String> {
        let dynamic = || vec![DYNAMIC.to_string()];
        let written = |scope: usize, table: &'a ExprDict| -> Vec<String> {
            table
                .items
                .iter()
                .take(8)
                .flat_map(|item| self.texts(scope, &item.value, depth))
                .collect()
        };
        let name = match table {
            Expr::Dict(table) => return written(scope, table),
            Expr::Name(name) => name.id.as_str(),
            _ => return dynamic(),
        };
        let Some(scope) = self.scope_of(scope, name) else {
            return dynamic();
        };
        let [Binding::Value(origin, Expr::Dict(table))] = self.bindings(scope, name) else {
            return dynamic();
        };
        once(&self.known_tables, scope, name, dynamic(), || {
            let mut texts = written(*origin, table);
            // Code that adds to a table may add more than it shows here.
            if let Some(added) = self.additions.get(&(scope, name)) {
                for value in added.iter().take(8) {
                    if let Binding::Value(scope, value) = value {
                        texts.extend(self.texts(*scope, value, depth));
                    }
                }
                texts.extend(dynamic());
            }
            texts
        })
    }

    /// The words of an argument vector, as far as they are known.
    fn words(&self, scope: usize, expression: &'a Expr, depth: usize) -> Vec<String> {
        if !self.step(depth) {
            return Vec::new();
        }
        let next = depth + 1;
        let elements = match expression {
            Expr::List(list) => &list.elts,
            Expr::Tuple(tuple) => &tuple.elts,
            Expr::Starred(starred) => return self.words(scope, &starred.value, next),
            Expr::BinOp(operation) if operation.op == Operator::Add => {
                let mut words = self.words(scope, &operation.left, next);
                words.extend(self.words(scope, &operation.right, next));
                return words;
            }
            Expr::Name(name) => {
                let value =
                    self.bindings(scope, &name.id)
                        .iter()
                        .find_map(|binding| match binding {
                            Binding::Value(scope, value) => Some((*scope, *value)),
                            _ => None,
                        });
                let (Some(bound), Some((scope, value))) = (self.scope_of(scope, &name.id), value)
                else {
                    return Vec::new();
                };
                return once(&self.known_words, bound, &name.id, Vec::new(), || {
                    self.words(scope, value, next)
                });
            }
            Expr::Call(call)
                if self
                    .names(scope, &call.func, next)
                    .iter()
                    .any(|function| function == "shlex.split") =>
            {
                return call
                    .arguments
                    .args
                    .first()
                    .map(|script| shell_words(&self.texts(scope, script, next).swap_remove(0)))
                    .unwrap_or_default();
            }
            _ => return Vec::new(),
        };
        elements
            .iter()
            .take(256)
            .flat_map(|element| match element {
                Expr::Starred(_) => self.words(scope, element, next),
                word => vec![self.texts(scope, word, next).swap_remove(0)],
            })
            .take(256)
            .collect()
    }
}

impl<'a> Visitor<'a> for Calls<'a> {
    fn visit_stmt(&mut self, statement: &'a Stmt) {
        match statement {
            Stmt::Import(import) => {
                for alias in &import.names {
                    let module = alias.name.as_str();
                    let (name, module) = match &alias.asname {
                        Some(name) => (name.as_str(), module),
                        // `import a.b` binds `a`.
                        None => {
                            let root = module.split('.').next().unwrap_or(module);
                            (root, root)
                        }
                    };
                    self.bind(name, Binding::Import(module.to_string()));
                }
            }
            Stmt::ImportFrom(import) => {
                let module = import.module.as_ref().filter(|_| import.level == 0);
                for alias in &import.names {
                    let name = alias.asname.as_ref().unwrap_or(&alias.name);
                    let binding = module.map_or(Binding::Unknown, |module| {
                        Binding::Import(format!("{module}.{}", alias.name))
                    });
                    self.bind(name, binding);
                }
            }
            Stmt::Assign(assignment) => {
                for target in &assignment.targets {
                    self.bind_target(target, Some(&assignment.value));
                }
            }
            Stmt::AnnAssign(assignment) => {
                if let Some(value) = &assignment.value {
                    self.bind_target(&assignment.target, Some(value));
                }
            }
            Stmt::AugAssign(assignment) => self.bind_target(&assignment.target, None),
            Stmt::For(statement) => self.bind_target(&statement.target, None),
            Stmt::With(statement) => {
                for item in &statement.items {
                    if let Some(target) = &item.optional_vars {
                        self.bind_target(target, Some(&item.context_expr));
                    }
                }
            }
            Stmt::FunctionDef(function) => {
                self.bind(&function.name, Binding::Unknown);
                let parent = *self.stack.last().unwrap_or(&0);
                self.scopes.push(Scope {
                    parent,
                    names: HashMap::new(),
                });
                self.stack.push(self.scopes.len() - 1);
                for parameter in &function.parameters {
                    self.bind(parameter.name(), Binding::Unknown);
                    if let Some(default) = parameter.default() {
                        self.bind(parameter.name(), self.value(Some(default)));
                    }
                }
                walk_stmt(self, statement);
                self.stack.pop();
                return;
            }
            _ => {}
        }
        walk_stmt(self, statement);
    }

    fn visit_expr(&mut self, expression: &'a Expr) {
        match expression {
            Expr::Named(named) => self.bind_target(&named.target, Some(&named.value)),
            Expr::Call(call) => {
                self.calls.push((*self.stack.last().unwrap_or(&0), call));
                if let Expr::Attribute(method) = &*call.func
                    && matches!(method.attr.as_str(), "update" | "setdefault")
                {
                    self.add(&method.value, Binding::Unknown);
                }
            }
            _ => {}
        }
        walk_expr(self, expression);
    }
}
