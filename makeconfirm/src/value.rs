// SPDX-License-Identifier: GPL-2.0

use std::collections::BTreeMap;
use z3::Context;
use z3::ast::{Ast, Bool, String as SmtString};

/// For a Make word list, record the condition under which each word occurs.
/// The text term also retains the order, duplicates, and original whitespace.
pub(crate) type Words = BTreeMap<String, Bool>;

pub(crate) trait ConcreteString {
    fn literal_text(&self) -> Option<String>;
}

impl ConcreteString for SmtString {
    fn literal_text(&self) -> Option<String> {
        let context = self.get_ctx().get_z3_context();
        // SAFETY: both handles belong to this live AST. Copy Z3's buffer
        // before another Z3 call. Z3_get_lstring requires a string literal.
        unsafe {
            if !z3_sys::Z3_is_string(context, self.get_z3_ast()) {
                return None;
            }
            let mut len = 0;
            let ptr = z3_sys::Z3_get_lstring(context, self.get_z3_ast(), &mut len);
            if len == 0 {
                return Some(String::new());
            }
            let bytes = std::slice::from_raw_parts(ptr.cast::<u8>(), len as usize);
            std::str::from_utf8(bytes).ok().map(str::to_owned)
        }
    }
}

/// Keep the Make bytes literal, including backslashes in paths and values.
pub(crate) fn literal_text(raw: &str) -> SmtString {
    let ctx = Context::thread_local();
    // SAFETY: Z3 copies exactly len bytes from the live string.
    unsafe {
        SmtString::wrap(
            &ctx,
            z3_sys::Z3_mk_lstring(
                ctx.get_z3_context(),
                raw.len()
                    .try_into()
                    .expect("Make string exceeds Z3's length limit"),
                raw.as_ptr().cast(),
            )
            .unwrap(),
        )
    }
}

pub(crate) fn subst(from: &SmtString, to: &SmtString, text: &SmtString) -> Value {
    let ctx = text.get_ctx();
    // SAFETY: the three string ASTs were created in the encoder's thread-local context.
    let replaced = unsafe {
        SmtString::wrap(
            ctx,
            z3_sys::Z3_mk_seq_replace_all(
                ctx.get_z3_context(),
                text.get_z3_ast(),
                from.get_z3_ast(),
                to.get_z3_ast(),
            )
            .unwrap(),
        )
    };
    // GNU Make appends the replacement once when the search string is empty.
    Value::symbolic(
        from.eq(SmtString::from(""))
            .ite(&SmtString::concat(&[text, to]), &replaced),
    )
}

pub(crate) fn and(a: &Bool, b: &Bool) -> Bool {
    Bool::and(&[a, b]).simplify()
}

pub(crate) fn or(a: &Bool, b: &Bool) -> Bool {
    Bool::or(&[a, b]).simplify()
}

pub(crate) fn insert(words: &mut Words, name: &str, guard: Bool) {
    if guard.as_bool() != Some(false) {
        words
            .entry(name.to_owned())
            .and_modify(|old| *old = or(old, &guard))
            .or_insert(guard);
    }
}

#[derive(Clone)]
pub(crate) struct Value {
    pub text: SmtString,
    pub words: Option<Words>,
}

impl Value {
    pub fn literal(s: &str) -> Self {
        Self {
            text: literal_text(s),
            words: Some(
                s.split_ascii_whitespace()
                    .map(|w| (w.to_owned(), Bool::from_bool(true)))
                    .collect(),
            ),
        }
    }

    pub fn symbolic(text: SmtString) -> Self {
        let text = text.simplify();
        match text.literal_text() {
            Some(s) => Self::literal(&s),
            None => Self { text, words: None },
        }
    }

    pub fn nonempty(&self) -> Bool {
        self.text.eq(SmtString::from("")).not().simplify()
    }

    pub fn choose(test: &Bool, yes: &Self, no: &Self) -> Self {
        match test.as_bool() {
            Some(true) => return yes.clone(),
            Some(false) => return no.clone(),
            None => (),
        }
        let words = yes.words.as_ref().zip(no.words.as_ref()).map(|(a, b)| {
            let mut result = Words::new();
            for (name, guard) in a {
                insert(&mut result, name, and(guard, test));
            }
            for (name, guard) in b {
                insert(&mut result, name, and(guard, &test.not()));
            }
            result
        });
        Self {
            text: test.ite(&yes.text, &no.text),
            words,
        }
    }

    /// A Make append starts a new word when the previous definition contains text.
    pub fn append(&mut self, next: &Self, active: &Bool, space: &Bool) {
        if active.as_bool() == Some(false) {
            return;
        }
        let empty = SmtString::from("");
        let separator = space.ite(&SmtString::from(" "), &empty);
        let suffix = SmtString::concat(&[&separator, &next.text]);
        self.text = SmtString::concat(&[&self.text, &active.ite(&suffix, &empty)]).simplify();
        match (&mut self.words, &next.words) {
            (Some(old), Some(new)) => {
                for (word, guard) in new {
                    insert(old, word, and(active, guard));
                }
            }
            _ => self.words = None,
        }
    }
}

/// Concatenate fragments inside one Make word. A symbolic filename with an
/// unbounded range can participate in comparisons, but cannot supply an index.
pub(crate) fn concatenate(mut parts: Vec<Value>) -> Value {
    match parts.len() {
        0 => Value::literal(""),
        1 => parts.pop().unwrap(),
        _ => Value::symbolic(SmtString::concat(
            &parts.iter().map(|p| &p.text).collect::<Vec<_>>(),
        )),
    }
}
