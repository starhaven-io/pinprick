//! Finds the calls in a JavaScript or TypeScript source that fetch at
//! runtime, by the function they reach rather than by how the call is
//! spelled: through an import's new name, a compiler's `(0, exec_1.exec)`, or
//! arguments on later lines.
//!
//! Names are followed heuristically. A bundler's numbered modules are known
//! only by the variable that holds them.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use oxc_allocator::Allocator;
use oxc_ast::AstKind;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, AssignmentOperator, BinaryOperator, BindingPattern,
    CallExpression, Expression, IdentifierReference, ObjectExpression, ObjectPropertyKind,
    TemplateLiteral,
};
use oxc_parser::{ParseOptions, Parser};
use oxc_semantic::{AstNodes, Scoping, SemanticBuilder, SymbolId};
use oxc_span::{GetSpan, SourceType, Span};

use crate::audit_fetches::{
    DYNAMIC, FetchCall, FetchKind, MAX_STEPS, Reading, SourceFetches, bounded, combine,
    script_downloads, words_download,
};
use crate::audit_javascript::{EXECUTION_CALLS, expression_property, inner, key_name};
use crate::audit_shell::shell_words;

/// Bounds alias chains and expression nesting.
const MAX_DEPTH: usize = 64;

const REQUEST_METHODS: &[&str] = &[
    "get", "post", "put", "patch", "delete", "head", "request", "stream",
];

/// What a callee names: `members` of `module`, or of the global scope.
#[derive(Clone, Default)]
struct Named<'a> {
    module: Option<&'a str>,
    members: Vec<&'a str>,
}

type Texts = Rc<Vec<String>>;

/// An object's values, as far as they are known.
#[derive(Default)]
struct Table<'a> {
    /// Some of them, whatever their key.
    values: Vec<&'a Expression<'a>>,
    named: HashMap<&'a str, Vec<&'a Expression<'a>>>,
    /// Those whose key is not written out.
    unnamed: Vec<&'a Expression<'a>>,
    /// Whether it may hold more than these.
    open: bool,
}

struct Calls<'s, 'a> {
    nodes: &'s AstNodes<'a>,
    scoping: &'s Scoping,
    names: RefCell<HashMap<SymbolId, Rc<Vec<Named<'a>>>>>,
    texts: RefCell<HashMap<SymbolId, Texts>>,
    tables: RefCell<HashMap<SymbolId, Option<Rc<Table<'a>>>>>,
    lookups: RefCell<HashMap<(SymbolId, Option<&'a str>), Texts>>,
    steps: Cell<usize>,
}

pub(crate) fn parsed_fetches(path: &str, code: &str) -> Reading {
    let source_type = SourceType::from_path(path).unwrap_or_else(|_| SourceType::unambiguous());
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, code, source_type)
        .with_options(ParseOptions {
            // `actions/github-script` runs its input as a function's body.
            allow_return_outside_function: true,
            ..ParseOptions::default()
        })
        .parse();
    if parsed.fatal_error {
        return Reading::Invalid;
    }
    let semantic = SemanticBuilder::new()
        .with_build_nodes(true)
        .build(&parsed.program)
        .semantic;
    let calls = Calls {
        nodes: semantic.nodes(),
        scoping: semantic.scoping(),
        names: RefCell::default(),
        texts: RefCell::default(),
        tables: RefCell::default(),
        lookups: RefCell::default(),
        steps: Cell::new(0),
    };
    let mut fetches = SourceFetches::default();
    for comment in &parsed.program.comments {
        fetches.opaque.push(bounds(comment.span));
    }
    for node in calls.nodes.iter() {
        match node.kind() {
            AstKind::RegExpLiteral(literal) => fetches.opaque.push(bounds(literal.span)),
            AstKind::CallExpression(call) => {
                if let Some(kind) = calls.fetch(call) {
                    let (start, end) = bounds(call.span);
                    fetches.calls.push(FetchCall {
                        start,
                        end,
                        callee_end: call.callee.span().end as usize,
                        kind,
                    });
                }
            }
            _ => {}
        }
    }
    fetches.opaque.sort_unstable();
    fetches.complete = calls.steps.get() <= MAX_STEPS;
    Reading::Read(fetches)
}

fn bounds(span: Span) -> (usize, usize) {
    (span.start as usize, span.end as usize)
}

/// The library a variable is named after, as compilers and bundlers name the
/// modules they import: `child_process_1`, `import_axios`, `external_https_`.
fn module_hint(name: &str) -> Option<&'static str> {
    let name = name
        .to_ascii_lowercase()
        .replace("__webpack_imported_module", "")
        .replace("_namespaceobject", "")
        .replace("_default", "");
    let name = name.trim_matches(|character: char| character == '_' || character.is_ascii_digit());
    let name = name
        .strip_prefix("import_")
        .or_else(|| name.strip_prefix("external_"))
        .unwrap_or(name);
    known_module(&name.replacen("node_http", "http", 1).replace('_', "-"))
}

fn known_module(module: &str) -> Option<&'static str> {
    Some(match module.strip_prefix("node:").unwrap_or(module) {
        "axios" => "axios",
        "got" => "got",
        "http" => "http",
        "https" => "https",
        "undici" => "undici",
        "fetch" | "node-fetch" | "cross-fetch" | "isomorphic-fetch" | "node-fetch-native" => {
            "node-fetch"
        }
        _ => return None,
    })
}

/// A function's own name, without what a bundler adds to tell it from
/// another: `exec2`, `lib_exec`.
fn is_function(name: &str, functions: &[&str]) -> bool {
    let name = name.trim_end_matches(|character: char| character.is_ascii_digit());
    functions.contains(&name)
        || name
            .rsplit_once('_')
            .is_some_and(|(_, name)| functions.contains(&name))
}

impl<'a> Named<'a> {
    /// The request this function makes, and whether the function is known to
    /// be that library's rather than only named like it.
    fn request(&self) -> Option<(&'static str, bool)> {
        if self
            .members
            .last()
            .is_some_and(|name| is_function(name, &["downloadTool"]))
        {
            return Some(("downloadTool() from", true));
        }
        let (module, members) = match self.module.and_then(known_module) {
            Some(module) => (module, self.members.as_slice()),
            // The library may be reached through any object: `lib.https.get`.
            None => {
                let position = self
                    .members
                    .iter()
                    .rposition(|name| module_hint(name).is_some())?;
                (
                    module_hint(self.members[position])?,
                    &self.members[position + 1..],
                )
            }
        };
        // A server's own requests are options, not a URL to be read.
        let known = members != ["request"]
            && (self.module.is_some() || self.members.len() == members.len() + 1);
        let client = match (module, members) {
            ("node-fetch" | "undici", [] | ["fetch"]) => "fetch() to",
            ("axios", []) => "axios request to",
            ("axios", [method]) if REQUEST_METHODS.contains(method) => "axios request to",
            ("got", []) => "got() request to",
            ("got", [method]) if REQUEST_METHODS.contains(method) => "got() request to",
            ("http" | "https", ["get" | "request"]) => "http.get() to",
            ("undici", [method]) if REQUEST_METHODS.contains(method) => "undici request() to",
            _ => return None,
        };
        Some((client, known))
    }
}

impl<'a> Table<'a> {
    fn written(object: &'a ObjectExpression<'a>) -> Self {
        let mut table = Self::default();
        for property in &object.properties {
            match property {
                ObjectPropertyKind::ObjectProperty(property) => {
                    table.add(key_name(&property.key), &property.value);
                }
                _ => table.open = true,
            }
        }
        table
    }

    fn add(&mut self, key: Option<&'a str>, value: &'a Expression<'a>) {
        if self.values.len() < MAX_NAMES {
            self.values.push(value);
        }
        match key {
            Some(key) => self.named.entry(key).or_default().push(value),
            None => {
                self.unnamed.push(value);
                self.open = true;
            }
        }
    }
}

impl<'s, 'a> Calls<'s, 'a> {
    /// Whether to follow one more expression.
    fn step(&self, depth: usize) -> bool {
        self.steps.set(self.steps.get() + 1);
        depth <= MAX_DEPTH && self.steps.get() <= MAX_STEPS
    }

    fn fetch(&self, call: &'a CallExpression<'a>) -> Option<FetchKind> {
        let first = call.arguments.first()?.as_expression()?;
        let names = self.names(&call.callee, 0);
        if names.iter().any(|named| {
            named
                .members
                .last()
                .is_some_and(|name| is_function(name, EXECUTION_CALLS))
        }) && self.runs_download(call, first)
        {
            return Some(FetchKind::Command);
        }
        let (client, known) = names.iter().find_map(Named::request)?;
        Some(FetchKind::Request {
            client: client.to_string(),
            urls: self.request_urls(first),
            known,
        })
    }

    /// Whether an execution call's program or script is `curl` or `wget`.
    fn runs_download(&self, call: &'a CallExpression<'a>, first: &'a Expression<'a>) -> bool {
        if let Some((receiver, _)) = expression_property(inner(&call.callee))
            && self.is_regex(receiver)
        {
            return false;
        }
        let arguments = call
            .arguments
            .get(1)
            .and_then(Argument::as_expression)
            .map(|argument| self.words(argument, 0))
            .unwrap_or_default();
        self.texts(first, 0).iter().any(|program| {
            if arguments.is_empty() {
                return script_downloads(program);
            }
            let mut words = shell_words(program);
            words.extend(arguments.iter().cloned());
            words_download(&words)
        })
    }

    fn is_regex(&self, expression: &'a Expression<'a>) -> bool {
        match inner(expression) {
            Expression::RegExpLiteral(_) => true,
            Expression::NewExpression(call) => matches!(inner(&call.callee),
                Expression::Identifier(name) if name.name.as_str() == "RegExp"),
            Expression::Identifier(identifier) => self
                .symbol(identifier)
                .and_then(|symbol| self.initializer(symbol))
                .is_some_and(|value| {
                    !matches!(inner(value), Expression::Identifier(_)) && self.is_regex(value)
                }),
            _ => false,
        }
    }

    /// A request's URLs: its first argument, or that argument's `url`.
    fn request_urls(&self, argument: &'a Expression<'a>) -> Vec<String> {
        self.lookup(argument, Some("url"), 0)
            .map_or_else(|| self.texts(argument, 0), |texts| texts.to_vec())
    }

    fn symbol(&self, reference: &IdentifierReference) -> Option<SymbolId> {
        reference
            .reference_id
            .get()
            .and_then(|reference| self.scoping.get_reference(reference).symbol_id())
    }

    /// The only value a variable declared by name is given.
    fn initializer(&self, symbol: SymbolId) -> Option<&'a Expression<'a>> {
        match self.assigned(symbol)?.as_slice() {
            [value] => Some(value),
            _ => None,
        }
    }

    /// Every value a variable is given, or `None` when it may hold others.
    fn assigned(&self, symbol: SymbolId) -> Option<Vec<&'a Expression<'a>>> {
        let AstKind::VariableDeclarator(declarator) =
            self.nodes.kind(self.scoping.symbol_declaration(symbol))
        else {
            return None;
        };
        if !matches!(declarator.id, BindingPattern::BindingIdentifier(_)) {
            return None;
        }
        let mut values: Vec<_> = declarator.init.iter().collect();
        for reference in self
            .scoping
            .get_resolved_references(symbol)
            .filter(|reference| reference.is_write())
        {
            match self.nodes.parent_kind(reference.node_id()) {
                AstKind::AssignmentExpression(assignment)
                    if assignment.operator == AssignmentOperator::Assign
                        && assignment.left.span()
                            == self.nodes.kind(reference.node_id()).span() =>
                {
                    values.push(&assignment.right);
                }
                _ => return None,
            }
        }
        Some(values)
    }

    /// What a callee, or the object it belongs to, may name.
    fn names(&self, expression: &'a Expression<'a>, depth: usize) -> Vec<Named<'a>> {
        if !self.step(depth) {
            return Vec::new();
        }
        match inner(expression) {
            Expression::Identifier(identifier) => {
                let name = identifier.name.as_str();
                match self.symbol(identifier) {
                    Some(symbol) => self.symbol_names(symbol, name, depth).to_vec(),
                    None => vec![Named {
                        module: None,
                        members: vec![name],
                    }],
                }
            }
            Expression::CallExpression(call) => self.call_names(call, depth),
            Expression::ImportExpression(import) => module_named(&import.source),
            Expression::LogicalExpression(logical) => {
                let mut names = self.names(&logical.left, depth + 1);
                names.extend(self.names(&logical.right, depth + 1));
                names
            }
            Expression::ConditionalExpression(conditional) => {
                let mut names = self.names(&conditional.consequent, depth + 1);
                names.extend(self.names(&conditional.alternate, depth + 1));
                names
            }
            expression => {
                let Some((object, name)) = expression_property(expression) else {
                    return Vec::new();
                };
                let mut names = self.names(object, depth + 1);
                if names.is_empty() {
                    names.push(Named::default());
                }
                if name != "default" {
                    for named in &mut names {
                        if named.module.is_none()
                            && matches!(
                                named.members.as_slice(),
                                ["globalThis" | "global" | "window" | "self"]
                            )
                        {
                            named.members.clear();
                        }
                        named.members.push(name);
                    }
                }
                names
            }
        }
    }

    fn call_names(&self, call: &'a CallExpression<'a>, depth: usize) -> Vec<Named<'a>> {
        let first = call.arguments.first().and_then(Argument::as_expression);
        let callee = inner(&call.callee);
        let (receiver, name) = match callee {
            Expression::Identifier(callee) => (None, callee.name.as_str()),
            callee => match expression_property(callee) {
                Some((receiver, name)) => (Some(receiver), name),
                None => return Vec::new(),
            },
        };
        match (receiver, name) {
            (None, "require") => first.map(module_named).unwrap_or_default(),
            (Some(function), "bind") => self.names(function, depth + 1),
            // An instance of a client makes the client's requests.
            (Some(client), "create" | "extend" | "defaults") => self.names(client, depth + 1),
            _ if is_function(name, &["promisify"])
                || self
                    .names(&call.callee, depth + 1)
                    .iter()
                    .any(|named| named.members.last() == Some(&"promisify"))
                || is_interop(name) =>
            {
                first
                    .map(|argument| self.names(argument, depth + 1))
                    .unwrap_or_default()
            }
            _ => Vec::new(),
        }
    }

    fn symbol_names(&self, symbol: SymbolId, name: &'a str, depth: usize) -> Rc<Vec<Named<'a>>> {
        if let Some(names) = self.names.borrow().get(&symbol) {
            return Rc::clone(names);
        }
        let own = Named {
            module: None,
            members: vec![name],
        };
        // Stands for the name while its own value is followed.
        self.names
            .borrow_mut()
            .insert(symbol, Rc::new(vec![own.clone()]));
        let declaration = self.scoping.symbol_declaration(symbol);
        let import = || match self.nodes.parent_kind(declaration) {
            AstKind::ImportDeclaration(import) => import.source.value.as_str(),
            _ => None,
        };
        let mut names = match self.nodes.kind(declaration) {
            AstKind::ImportSpecifier(specifier) => vec![Named {
                module: import(),
                members: Some(specifier.imported.name().as_str())
                    .filter(|name| *name != "default")
                    .into_iter()
                    .collect(),
            }],
            AstKind::ImportDefaultSpecifier(_) | AstKind::ImportNamespaceSpecifier(_) => {
                vec![Named {
                    module: import(),
                    members: Vec::new(),
                }]
            }
            AstKind::VariableDeclarator(declarator) => match &declarator.id {
                BindingPattern::BindingIdentifier(_) => self
                    .assigned(symbol)
                    .unwrap_or_default()
                    .into_iter()
                    .take(MAX_NAMES)
                    .flat_map(|value| self.names(value, depth + 1))
                    .collect(),
                BindingPattern::ObjectPattern(pattern) => {
                    let key = pattern.properties.iter().find_map(|property| {
                        let binding = match &property.value {
                            BindingPattern::AssignmentPattern(pattern) => &pattern.left,
                            value => value,
                        };
                        match binding {
                            BindingPattern::BindingIdentifier(binding)
                                if binding.symbol_id.get() == Some(symbol) =>
                            {
                                key_name(&property.key)
                            }
                            _ => None,
                        }
                    });
                    let mut names = declarator
                        .init
                        .as_ref()
                        .map(|value| self.names(value, depth + 1))
                        .unwrap_or_default();
                    if names.is_empty() {
                        names.push(Named::default());
                    }
                    match key {
                        Some("default") => {}
                        Some(key) => names.iter_mut().for_each(|named| named.members.push(key)),
                        None => names.clear(),
                    }
                    names
                }
                _ => Vec::new(),
            },
            _ => Vec::new(),
        };
        names.truncate(MAX_NAMES);
        // A module this does not know may still be known by the variable.
        if !names
            .iter()
            .any(|named| named.module.and_then(known_module).is_some())
        {
            names.push(own);
        }
        let names = Rc::new(names);
        self.names.borrow_mut().insert(symbol, Rc::clone(&names));
        names
    }

    fn table(&self, expression: &'a Expression<'a>) -> Option<Rc<Table<'a>>> {
        match inner(expression) {
            Expression::ObjectExpression(object) => Some(Rc::new(Table::written(object))),
            Expression::Identifier(identifier) => {
                let symbol = self.symbol(identifier)?;
                if let Some(table) = self.tables.borrow().get(&symbol) {
                    return table.clone();
                }
                let table = match self.initializer(symbol).map(inner) {
                    Some(Expression::ObjectExpression(object)) => {
                        let mut table = Table::written(object);
                        self.add_later_values(symbol, &mut table);
                        Some(Rc::new(table))
                    }
                    _ => None,
                };
                self.tables.borrow_mut().insert(symbol, table.clone());
                table
            }
            _ => None,
        }
    }

    /// Adds what code gives the table in `symbol` after creating it.
    fn add_later_values(&self, symbol: SymbolId, table: &mut Table<'a>) {
        for reference in self.scoping.get_resolved_references(symbol) {
            let node = reference.node_id();
            let span = self.nodes.kind(node).span();
            let (member, key) = match self.nodes.parent_kind(node) {
                AstKind::StaticMemberExpression(member) if member.object.span() == span => {
                    (member.span, Some(member.property.name.as_str()))
                }
                AstKind::ComputedMemberExpression(member) if member.object.span() == span => {
                    let key = match inner(&member.expression) {
                        Expression::StringLiteral(key) => key.value.as_str(),
                        _ => None,
                    };
                    (member.span, key)
                }
                // Whatever else is given the table may add to it.
                _ => {
                    table.open |= reference.is_read();
                    continue;
                }
            };
            if let AstKind::AssignmentExpression(assignment) =
                self.nodes.parent_kind(self.nodes.parent_id(node))
                && assignment.left.span() == member
            {
                table.add(key, &assignment.right);
                table.open = true;
            }
        }
    }

    /// The texts of the values that `key` may name in a table, or of any of
    /// them.
    fn lookup(
        &self,
        object: &'a Expression<'a>,
        key: Option<&'a str>,
        depth: usize,
    ) -> Option<Texts> {
        let table = self.table(object)?;
        let place = match inner(object) {
            Expression::Identifier(identifier) => self.symbol(identifier),
            _ => None,
        }
        .map(|symbol| (symbol, key));
        if let Some(place) = place {
            if let Some(texts) = self.lookups.borrow().get(&place) {
                return Some(Rc::clone(texts));
            }
            // Stands for the value while what it leads to is followed.
            self.lookups
                .borrow_mut()
                .insert(place, Rc::new(vec![DYNAMIC.to_string()]));
        }
        let none = Vec::new();
        let (named, unnamed) = match key {
            Some(key) => (table.named.get(key).unwrap_or(&none), &table.unnamed),
            None => (&table.values, &none),
        };
        let mut texts: Vec<String> = named
            .iter()
            .chain(unnamed)
            .take(MAX_NAMES)
            .flat_map(|value| self.texts(value, depth + 1))
            .collect();
        if table.open {
            texts.push(DYNAMIC.to_string());
        }
        let texts = Rc::new(bounded(texts));
        if let Some(place) = place {
            self.lookups.borrow_mut().insert(place, Rc::clone(&texts));
        }
        Some(texts)
    }

    /// The texts an expression may be, with `DYNAMIC` for what is not known.
    fn texts(&self, expression: &'a Expression<'a>, depth: usize) -> Vec<String> {
        let dynamic = || vec![DYNAMIC.to_string()];
        if !self.step(depth) {
            return dynamic();
        }
        let texts = match inner(expression) {
            Expression::StringLiteral(literal) => {
                vec![literal.value.as_str().unwrap_or(DYNAMIC).to_string()]
            }
            Expression::NumericLiteral(number) => vec![number.value.to_string()],
            Expression::TemplateLiteral(template) => self.template_texts(template, depth),
            Expression::BinaryExpression(binary) if binary.operator == BinaryOperator::Addition => {
                combine(
                    &self.texts(&binary.left, depth + 1),
                    &self.texts(&binary.right, depth + 1),
                )
            }
            Expression::LogicalExpression(logical) => {
                let mut texts = self.texts(&logical.left, depth + 1);
                texts.extend(self.texts(&logical.right, depth + 1));
                texts
            }
            Expression::ConditionalExpression(conditional) => {
                let mut texts = self.texts(&conditional.consequent, depth + 1);
                texts.extend(self.texts(&conditional.alternate, depth + 1));
                texts
            }
            Expression::Identifier(identifier) => match self.symbol(identifier) {
                Some(symbol) => self.symbol_texts(symbol, depth).to_vec(),
                None => dynamic(),
            },
            Expression::NewExpression(call)
                if matches!(inner(&call.callee), Expression::Identifier(name)
                    if matches!(name.name.as_str(), "URL" | "Request")) =>
            {
                call.arguments
                    .first()
                    .and_then(Argument::as_expression)
                    .map_or_else(dynamic, |url| self.texts(url, depth + 1))
            }
            Expression::CallExpression(call) => self.call_texts(call, depth),
            Expression::ComputedMemberExpression(member)
                if expression_property(inner(expression)).is_none() =>
            {
                self.lookup(&member.object, None, depth)
                    .map_or_else(dynamic, |texts| texts.to_vec())
            }
            expression => match expression_property(expression) {
                Some((url, "href")) => self.texts(url, depth + 1),
                Some((object, name)) => self
                    .lookup(object, Some(name), depth)
                    .map_or_else(dynamic, |texts| texts.to_vec()),
                None => dynamic(),
            },
        };
        bounded(texts)
    }

    fn template_texts(&self, template: &'a TemplateLiteral<'a>, depth: usize) -> Vec<String> {
        let mut texts = vec![String::new()];
        for (index, quasi) in template.quasis.iter().enumerate() {
            let text = quasi
                .value
                .cooked
                .as_ref()
                .map_or(Some(quasi.value.raw.as_str()), |cooked| cooked.as_str())
                .unwrap_or(DYNAMIC);
            texts = combine(&texts, &[text.to_string()]);
            if let Some(part) = template.expressions.get(index) {
                texts = combine(&texts, &self.texts(part, depth + 1));
            }
        }
        texts
    }

    fn call_texts(&self, call: &'a CallExpression<'a>, depth: usize) -> Vec<String> {
        let first = call.arguments.first().and_then(Argument::as_expression);
        let named = self.names(&call.callee, depth + 1);
        let name = named.last().and_then(|named| named.members.last().copied());
        let receiver = expression_property(inner(&call.callee)).map(|(receiver, _)| receiver);
        match (name, receiver, first) {
            // The path of a program is as good as its name.
            (Some("which" | "whichSync" | "String" | "encodeURI"), _, Some(value)) => {
                self.texts(value, depth + 1)
            }
            (Some("toString" | "trim"), Some(receiver), _) => self.texts(receiver, depth + 1),
            // How template literals are compiled for older runtimes.
            (Some("concat"), Some(receiver), Some(_)) => {
                let mut texts = self.texts(receiver, depth + 1);
                for argument in &call.arguments {
                    let part = argument.as_expression().map_or_else(
                        || vec![DYNAMIC.to_string()],
                        |argument| self.texts(argument, depth + 1),
                    );
                    texts = combine(&texts, &part);
                }
                texts
            }
            (Some("join"), Some(receiver), separator) if self.is_array(receiver) => {
                let separator = separator
                    .and_then(|separator| self.texts(separator, depth + 1).into_iter().next())
                    .unwrap_or_else(|| ",".to_string());
                vec![self.words(receiver, depth + 1).join(&separator)]
            }
            _ => vec![DYNAMIC.to_string()],
        }
    }

    fn is_array(&self, expression: &'a Expression<'a>) -> bool {
        match inner(expression) {
            Expression::ArrayExpression(_) => true,
            Expression::Identifier(identifier) => self
                .symbol(identifier)
                .and_then(|symbol| self.initializer(symbol))
                .is_some_and(|value| matches!(inner(value), Expression::ArrayExpression(_))),
            _ => false,
        }
    }

    fn symbol_texts(&self, symbol: SymbolId, depth: usize) -> Texts {
        if let Some(texts) = self.texts.borrow().get(&symbol) {
            return Rc::clone(texts);
        }
        let dynamic = Rc::new(vec![DYNAMIC.to_string()]);
        self.texts.borrow_mut().insert(symbol, Rc::clone(&dynamic));
        let texts = match self.assigned(symbol) {
            Some(values) if !values.is_empty() => Rc::new(bounded(
                values
                    .into_iter()
                    .take(MAX_NAMES)
                    .flat_map(|value| self.texts(value, depth + 1))
                    .collect(),
            )),
            _ => dynamic,
        };
        self.texts.borrow_mut().insert(symbol, Rc::clone(&texts));
        texts
    }

    /// The words of an argument vector, as far as they are known.
    fn words(&self, expression: &'a Expression<'a>, depth: usize) -> Vec<String> {
        if !self.step(depth) {
            return Vec::new();
        }
        match inner(expression) {
            Expression::ArrayExpression(array) => array
                .elements
                .iter()
                .take(MAX_WORDS)
                .flat_map(|element| match element {
                    ArrayExpressionElement::SpreadElement(spread) => {
                        self.words(&spread.argument, depth + 1)
                    }
                    element => element
                        .as_expression()
                        .map(|word| self.texts(word, depth + 1).swap_remove(0))
                        .into_iter()
                        .collect(),
                })
                .take(MAX_WORDS)
                .collect(),
            Expression::Identifier(identifier) => self
                .symbol(identifier)
                .and_then(|symbol| self.initializer(symbol))
                .map(|value| self.words(value, depth + 1))
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }
}

const MAX_NAMES: usize = 8;
const MAX_WORDS: usize = 256;

fn module_named<'a>(specifier: &'a Expression<'a>) -> Vec<Named<'a>> {
    match inner(specifier) {
        Expression::StringLiteral(module) => vec![Named {
            module: module.value.as_str(),
            members: Vec::new(),
        }],
        _ => Vec::new(),
    }
}

/// Helpers that hand back the module they are given.
fn is_interop(name: &str) -> bool {
    name.starts_with("__import")
        || name.starts_with("__toESM")
        || name.starts_with("__toModule")
        || name.starts_with("_interop")
}
