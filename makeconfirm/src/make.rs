// SPDX-License-Identifier: GPL-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use makefile_lossless::{
    ConditionalBranch, ConditionalItem, Makefile, MakefileItem, MakefileVariant,
};
use z3::ast::{Ast, Bool, String as SmtString};

use crate::value::{
    ConcreteString, Value, Words, and, concatenate, insert, literal_text, or, subst,
};
use crate::{Result, symbol_part};

const GNU: MakefileVariant = MakefileVariant::GNUMake;

#[derive(Clone)]
enum Rhs {
    Expanded(Value),
    Deferred(String),
}

#[derive(Clone)]
struct Write {
    name: SmtString,
    prefix: String,
    guard: Bool,
    op: String,
    raw: String,
    immediate: Option<Value>,
    location: String,
}

struct Part {
    guard: Bool,
    space: Bool,
    rhs: Rhs,
    location: String,
}

struct Binding {
    parts: Vec<Part>,
    defined: Bool,
    simple: Bool,
    nonempty: Bool,
}

pub(crate) struct Variables<'a> {
    pub inputs: BTreeSet<String>,
    pub files: BTreeSet<PathBuf>,
    root: &'a Path,
    pub constants: BTreeMap<String, Value>,
    writes: Vec<Write>,
    expanding: Vec<(String, usize)>,
    reading: Vec<PathBuf>,
}

impl<'a> Variables<'a> {
    pub fn new(root: &'a Path, dir: &str, arch: &str, srcarch: &str) -> Self {
        let mut constants = BTreeMap::new();
        for (name, value) in [
            ("ARCH", arch),
            ("SRCARCH", srcarch),
            ("srctree", "."),
            ("srcroot", "."),
            ("objtree", "."),
            ("obj", dir),
            ("KBUILD_BUILTIN", "y"),
        ] {
            constants.insert(name.to_owned(), Value::literal(value));
        }
        // In an in-tree build scripts/Makefile.build sets src to $(srcroot)/$(obj).
        constants.insert("src".into(), Value::literal(&format!("./{dir}")));
        // scripts/Makefile.build initializes these as simply expanded variables.
        for name in [
            "obj-y",
            "obj-m",
            "lib-y",
            "lib-m",
            "always-y",
            "always-m",
            "targets",
            "subdir-y",
            "subdir-m",
            "asflags-y",
            "ccflags-y",
            "rustflags-y",
            "cppflags-y",
            "ldflags-y",
            "subdir-asflags-y",
            "subdir-ccflags-y",
            "subdir-rustflags-y",
        ] {
            constants.insert(name.to_owned(), Value::literal(""));
        }
        Self {
            root,
            constants,
            writes: vec![],
            inputs: BTreeSet::new(),
            files: BTreeSet::new(),
            expanding: vec![],
            reading: vec![],
        }
    }

    pub fn read(&mut self, file: &Path, active: &Bool) -> Result<()> {
        let path = file
            .canonicalize()
            .map_err(|e| format!("{}: {e}", file.display()))?;
        let relative = path
            .strip_prefix(self.root)
            .map_err(|_| format!("include outside the source tree: {}", path.display()))?;
        if self.reading.contains(&path) {
            return Err(format!(
                "recursive Makefile include: {}",
                relative.display()
            ));
        }
        let source =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", relative.display()))?;
        if source.contains('\0') {
            return Err(format!("{} contains a NUL byte", relative.display()));
        }
        let parsed = Makefile::parse_with_variant(&source, GNU);
        if let Some(error) = parsed.errors().first() {
            return Err(format!(
                "{}:{}: {}",
                relative.display(),
                error.line,
                error.message
            ));
        }
        self.files.insert(relative.to_owned());
        self.reading.push(path.clone());
        for item in parsed.tree().items() {
            self.item(relative, item, active)?;
        }
        self.reading.pop();
        Ok(())
    }

    fn item(&mut self, path: &Path, item: MakefileItem, active: &Bool) -> Result<()> {
        if active.as_bool() == Some(false) {
            return Ok(());
        }
        let location = format!("{}:{}", path.display(), item.line() + 1);
        let result = (|| match item {
            MakefileItem::Variable(v) => {
                if v.is_undefine()
                    || v.is_export()
                    || v.is_unexport()
                    || v.is_override()
                    || v.is_private()
                {
                    return Err("unsupported variable directive".into());
                }
                let name = v.name().ok_or("missing variable name")?;
                let op = v.assignment_operator().unwrap_or_else(|| "=".into());
                if !matches!(op.as_str(), "=" | ":=" | "::=" | "+=" | "?=") {
                    return Err(format!("unsupported assignment operator {op}"));
                }
                let end = self.writes.len();
                let expanded_name = self.expand(&name, end)?.text;
                let raw = v.value(GNU).unwrap_or_default();
                let immediate = match op.as_str() {
                    ":=" | "::=" => Some(self.expand(&raw, end)?),
                    // A computed name can select either a simple or a recursive variable.
                    // Capture the earlier environment for the simple case.
                    "+=" => {
                        let recursive = expanded_name.literal_text().is_some_and(|name| {
                            self.binding(&name, end).simple.as_bool() == Some(false)
                        });
                        if recursive {
                            None
                        } else {
                            Some(self.expand(&raw, end)?)
                        }
                    }
                    _ => None,
                };
                self.writes.push(Write {
                    name: expanded_name,
                    prefix: name.split('$').next().unwrap_or("").into(),
                    op,
                    guard: active.clone(),
                    raw,
                    immediate,
                    location: location.clone(),
                });
                Ok(())
            }
            MakefileItem::Conditional(c) => {
                let mut remaining = active.clone();
                for branch in c.branches() {
                    if remaining.as_bool() == Some(false) {
                        break;
                    }
                    let test = self.test(&branch)?;
                    let selected = and(&remaining, &test);
                    for child in branch.items() {
                        match child {
                            ConditionalItem::Item(child) => self.item(path, child, &selected)?,
                            _ if selected.as_bool() == Some(false) => (),
                            _ => return Err("unsupported recipe in conditional".into()),
                        }
                    }
                    remaining = and(&remaining, &test.not());
                }
                Ok(())
            }
            MakefileItem::Include(inc) => {
                let paths = inc.path_for(GNU).ok_or("missing include filename")?;
                let value = self.expand(&paths, self.writes.len())?;
                let names = value
                    .text
                    .simplify()
                    .literal_text()
                    .ok_or("symbolic Makefile include path")?;
                for name in names.split_ascii_whitespace() {
                    if name.contains(['*', '?', '[']) {
                        return Err("unsupported wildcard include".into());
                    }
                    let file = self.root.join(name);
                    if inc.is_optional() && !file.try_exists().map_err(|e| e.to_string())? {
                        continue;
                    }
                    self.read(&file, active)?;
                }
                Ok(())
            }
            other => Err(format!(
                "unsupported {:?} in the Kbuild object encoder",
                other.syntax().kind()
            )),
        })();
        result.map_err(|e| format!("{location}: {e}"))
    }

    fn test(&mut self, branch: &ConditionalBranch) -> Result<Bool> {
        let end = self.writes.len();
        let Some(kind) = branch.conditional_type() else {
            return Ok(Bool::from_bool(true));
        };
        let value = match kind.as_str() {
            "ifdef" | "ifndef" => {
                let name = self
                    .expand(
                        &branch.condition_for(GNU).ok_or("missing variable name")?,
                        end,
                    )?
                    .text
                    .simplify()
                    .literal_text()
                    .ok_or("symbolic ifdef variable name")?;
                self.binding(name.trim(), end).nonempty
            }
            "ifeq" | "ifneq" => {
                let raw = branch
                    .condition_for(GNU)
                    .ok_or("missing conditional arguments")?;
                let (a, b) =
                    if let Some(inner) = raw.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
                        let args = arguments(inner, 2);
                        if args.len() != 2 {
                            return Err("expected two conditional arguments".into());
                        }
                        (
                            args[0].trim_end().to_owned(),
                            args[1].trim_start().to_owned(),
                        )
                    } else {
                        branch
                            .ifeq_args_for(GNU)
                            .ok_or("invalid conditional arguments")?
                    };
                self.expand(&a, end)?
                    .text
                    .eq(self.expand(&b, end)?.text)
                    .simplify()
            }
            _ => return Err(format!("unsupported conditional {kind}")),
        };
        Ok(if matches!(kind.as_str(), "ifndef" | "ifneq") {
            value.not().simplify()
        } else {
            value
        })
    }

    fn binding(&mut self, name: &str, end: usize) -> Binding {
        let mut b = Binding {
            parts: vec![],
            defined: Bool::from_bool(false),
            simple: Bool::from_bool(false),
            nonempty: Bool::from_bool(false),
        };
        let initial = if let Some(value) = self.constants.get(name) {
            b.defined = Bool::from_bool(true);
            b.simple = Bool::from_bool(true);
            Some(value.clone())
        } else if let Some(config) = name.strip_prefix("CONFIG_") {
            self.inputs.insert(config.into());
            b.defined = Bool::new_const(format!("mk.in.defined.{}", symbol_part(config)));
            let text = SmtString::new_const(format!("mk.in.text.{}", symbol_part(config)));
            Some(Value::symbolic(b.defined.ite(&text, &SmtString::from(""))))
        } else {
            None
        };
        if let Some(value) = initial {
            b.nonempty = value.nonempty();
            b.parts.push(Part {
                guard: Bool::from_bool(true),
                space: Bool::from_bool(false),
                rhs: Rhs::Expanded(value),
                location: name.into(),
            });
        }
        let key = literal_text(name);
        for w in &self.writes[..end] {
            if !name.starts_with(&w.prefix) {
                continue;
            }
            let mut guard = and(&w.guard, &w.name.eq(&key));
            if w.op == "?=" {
                guard = and(&guard, &b.defined.not());
            }
            if guard.as_bool() == Some(false) {
                continue;
            }
            let append = w.op == "+=";
            if !append {
                b.parts.retain_mut(|part| {
                    part.guard = and(&part.guard, &guard.not());
                    part.guard.as_bool() != Some(false)
                });
            }
            let simple = if append {
                b.simple.clone()
            } else {
                Bool::from_bool(matches!(w.op.as_str(), ":=" | "::="))
            };
            let space = if append {
                b.nonempty.clone()
            } else {
                Bool::from_bool(false)
            };
            let mut nonempty = Bool::from_bool(!w.raw.is_empty());
            if let Some(value) = &w.immediate {
                let now = and(&guard, &simple);
                if now.as_bool() != Some(false) {
                    b.parts.push(Part {
                        guard: now,
                        space: and(&space, &value.nonempty()),
                        rhs: Rhs::Expanded(value.clone()),
                        location: w.location.clone(),
                    });
                }
                nonempty = simple.ite(&value.nonempty(), &nonempty).simplify();
            }
            let later = and(&guard, &simple.not());
            if later.as_bool() != Some(false) {
                b.parts.push(Part {
                    guard: later,
                    space: and(&space, &Bool::from_bool(!w.raw.is_empty())),
                    rhs: Rhs::Deferred(w.raw.clone()),
                    location: w.location.clone(),
                });
            }
            if append {
                b.nonempty = or(&b.nonempty, &and(&guard, &nonempty));
            } else {
                b.nonempty = guard.ite(&nonempty, &b.nonempty).simplify();
                b.simple = guard.ite(&simple, &b.simple).simplify();
            }
            b.defined = or(&b.defined, &guard);
        }
        b
    }

    fn expand_rhs(&mut self, rhs: Rhs, location: &str, end: usize) -> Result<Value> {
        match rhs {
            Rhs::Expanded(value) => Ok(value),
            Rhs::Deferred(raw) => self
                .expand(&raw, end)
                .map_err(|e| format!("{location}: {e}")),
        }
    }

    fn get(&mut self, name: &str, end: usize) -> Result<Value> {
        let key = (name.to_owned(), end);
        if self.expanding.contains(&key) {
            return Err(format!("recursive variable {name}"));
        }
        self.expanding.push(key);
        let mut result = Value::literal("");
        for part in self.binding(name, end).parts {
            let value = self.expand_rhs(part.rhs, &part.location, end)?;
            result.append(&value, &part.guard, &part.space);
        }
        self.expanding.pop();
        Ok(result)
    }

    pub fn words(&mut self, name: &str) -> Result<Words> {
        // An append separates words regardless of the earlier variable value.
        // Build membership directly without expanding all possible list strings.
        let end = self.writes.len();
        let mut words = Words::new();
        for part in self.binding(name, end).parts {
            let value = self.expand_rhs(part.rhs, &part.location, end)?;
            for (word, guard) in value.words.ok_or_else(|| {
                format!("{}: cannot enumerate target names in {name}", part.location)
            })? {
                insert(&mut words, &word, and(&part.guard, &guard));
            }
        }
        Ok(words)
    }

    pub fn nonempty(&mut self, name: &str) -> Result<Bool> {
        Ok(self.get(name, self.writes.len())?.nonempty())
    }

    fn expand(&mut self, raw: &str, end: usize) -> Result<Value> {
        if !raw.contains('$') {
            return Ok(Value::literal(raw));
        }
        let mut terms = vec![];
        let mut token = vec![];
        let mut words = Some(Words::new());
        let mut rest = raw;
        while !rest.is_empty() {
            if let Some(after) = rest.strip_prefix('$') {
                let first = after.chars().next().unwrap_or('$');
                let value = match first {
                    '(' | '{' => {
                        let close = if first == '(' { ')' } else { '}' };
                        let mut level = 1;
                        let len = after[1..]
                            .find(|c| {
                                if c == first {
                                    level += 1;
                                } else if c == close {
                                    level -= 1;
                                }
                                level == 0
                            })
                            .ok_or("unterminated Make reference")?;
                        let inner = &after[1..=len];
                        rest = &after[len + 2..];
                        self.reference(inner, end)?
                    }
                    '$' if !after.is_empty() => {
                        rest = &after[1..];
                        Value::literal("$")
                    }
                    _ if after.is_empty() => {
                        rest = "";
                        Value::literal("")
                    }
                    c => {
                        rest = &after[c.len_utf8()..];
                        self.get(&c.to_string(), end)?
                    }
                };
                terms.push(value.text.clone());
                token.push(value);
            } else {
                let blank = rest.as_bytes()[0].is_ascii_whitespace();
                let len = rest
                    .find(|c: char| c == '$' || c.is_ascii_whitespace() != blank)
                    .unwrap_or(rest.len());
                let (part, tail) = rest.split_at(len);
                rest = tail;
                terms.push(literal_text(part));
                if blank {
                    finish_word(&mut words, &mut token);
                } else {
                    token.push(Value::literal(part));
                }
            }
        }
        finish_word(&mut words, &mut token);
        Ok(Value {
            text: SmtString::concat(&terms).simplify(),
            words,
        })
    }

    fn reference(&mut self, inner: &str, end: usize) -> Result<Value> {
        if let Some(split) = inner.find([' ', '\t']) {
            let (function, tail) = inner.split_at(split);
            let raw = tail.trim_start_matches([' ', '\t']);
            if matches!(function, "and" | "or") {
                let mut args = arguments(raw, usize::MAX).into_iter();
                let mut current = self.expand(args.next().unwrap_or(""), end)?;
                for arg in args {
                    let nonempty = current.nonempty();
                    let proceed = if function == "and" {
                        nonempty
                    } else {
                        nonempty.not().simplify()
                    };
                    if proceed.as_bool() == Some(false) {
                        break;
                    }
                    current = Value::choose(&proceed, &self.expand(arg, end)?, &current);
                }
                return Ok(current);
            }
            if function == "if" {
                let args = arguments(raw, 3);
                if args.len() < 2 {
                    return Err("if needs two arguments".into());
                }
                let test = self.expand(args[0].trim(), end)?.nonempty();
                let yes = if test.as_bool() == Some(false) {
                    Value::literal("")
                } else {
                    self.expand(args[1], end)?
                };
                let no = if test.as_bool() == Some(true) {
                    Value::literal("")
                } else {
                    self.expand(args.get(2).copied().unwrap_or(""), end)?
                };
                return Ok(Value::choose(&test, &yes, &no));
            }
            let count = match function {
                "strip" | "sort" => 1,
                "addprefix" | "addsuffix" | "filter" | "filter-out" => 2,
                "subst" | "patsubst" => 3,
                _ => return Err(format!("unsupported Make function {function}")),
            };
            let args = arguments(raw, count);
            if args.len() != count {
                return Err(format!("{function} needs {count} arguments"));
            }
            if function == "subst" {
                let from = self.expand(args[0], end)?;
                let to = self.expand(args[1], end)?;
                let text = self.expand(args[2], end)?;
                return Ok(subst(&from.text, &to.text, &text.text));
            }
            let args: Vec<_> = args
                .into_iter()
                .map(|a| {
                    self.expand(a, end)?
                        .text
                        .simplify()
                        .literal_text()
                        .ok_or_else(|| format!("symbolic argument to {function}"))
                })
                .collect::<Result<_>>()?;
            return Ok(Value::literal(&constant_function(function, &args)?));
        }
        if let Some((name, substitution)) = inner.split_once(':') {
            let (from, to) = substitution
                .split_once('=')
                .ok_or("unsupported substitution reference")?;
            let name = self
                .expand(name, end)?
                .text
                .literal_text()
                .ok_or("symbolic substitution variable name")?;
            let value = self
                .get(&name, end)?
                .text
                .simplify()
                .literal_text()
                .ok_or("symbolic substitution reference")?;
            let mut from = self
                .expand(from, end)?
                .text
                .literal_text()
                .ok_or("symbolic substitution pattern")?;
            let mut to = self
                .expand(to, end)?
                .text
                .literal_text()
                .ok_or("symbolic substitution replacement")?;
            if !from.contains('%') {
                from.insert(0, '%');
                to.insert(0, '%');
            }
            return Ok(Value::literal(&constant_function(
                "patsubst",
                &[from, to, value],
            )?));
        }
        let name = self
            .expand(inner, end)?
            .text
            .simplify()
            .literal_text()
            .ok_or("unbounded computed variable name")?;
        self.get(&name, end)
    }
}

fn finish_word(words: &mut Option<Words>, parts: &mut Vec<Value>) {
    if parts.is_empty() {
        return;
    }
    let value = concatenate(std::mem::take(parts));
    if let (Some(all), Some(new)) = (words.as_mut(), value.words) {
        for (name, guard) in new {
            insert(all, &name, guard);
        }
    } else {
        *words = None;
    }
}

fn arguments(raw: &str, limit: usize) -> Vec<&str> {
    let mut closes = Vec::new();
    raw.splitn(limit, |c| match c {
        '(' => {
            closes.push(')');
            false
        }
        '{' => {
            closes.push('}');
            false
        }
        c if closes.last() == Some(&c) => {
            closes.pop();
            false
        }
        ',' => closes.is_empty(),
        _ => false,
    })
    .collect()
}

fn constant_function(name: &str, args: &[String]) -> Result<String> {
    let text = args.last().unwrap();
    let mut words = vec![];
    for word in text.split_ascii_whitespace() {
        let value = match name {
            "strip" | "sort" => word.into(),
            "addprefix" => format!("{}{word}", args[0]),
            "addsuffix" => format!("{word}{}", args[0]),
            "filter" | "filter-out" => {
                let mut found = false;
                for pattern in args[0].split_ascii_whitespace() {
                    found |= pattern_stem(pattern, word)?.is_some();
                }
                if found != (name == "filter") {
                    continue;
                }
                word.into()
            }
            "patsubst" => match pattern_stem(&args[0], word)? {
                Some(stem) if args[0].contains('%') => {
                    if args[1].contains('\\') {
                        return Err("escaped patsubst replacement".into());
                    }
                    args[1].replacen('%', stem, 1)
                }
                Some(_) => args[1].clone(),
                None => word.into(),
            },
            _ => unreachable!(),
        };
        if !value.is_empty() {
            words.push(value);
        }
    }
    if name == "sort" {
        words.sort();
        words.dedup();
    }
    Ok(words.join(" "))
}

fn pattern_stem<'a>(pattern: &str, word: &'a str) -> Result<Option<&'a str>> {
    if pattern.contains('\\') {
        return Err("escaped Make pattern".into());
    }
    Ok(match pattern.split_once('%') {
        Some((prefix, suffix)) => word
            .strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(suffix)),
        None => (pattern == word).then_some(""),
    })
}
