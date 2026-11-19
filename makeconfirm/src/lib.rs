// SPDX-License-Identifier: GPL-2.0

//! Standalone SMT encoding of Kbuild object selection for an entered build directory.

mod make;
mod value;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::path::{Component, Path, PathBuf};
use z3::Solver;
use z3::ast::{Bool, String as SmtString};

use make::Variables;
use value::{Value, Words, and, insert, or};

type Result<T> = std::result::Result<T, String>;

/// Encode one shared object-selection model for the given entry directories
/// or Kbuild files. Each entry is assumed reached. The default is the tree root.
pub fn encode(linux: &Path, entries: &[PathBuf], arch: &str) -> Result<String> {
    let root = linux
        .canonicalize()
        .map_err(|e| format!("{}: {e}", linux.display()))?;
    let mut files = BTreeSet::new();
    if entries.is_empty() {
        files.insert(find_kbuild(&root)?);
    }
    for entry in entries {
        files.insert(find_kbuild(&root.join(entry))?);
    }
    let mut model = Model::default();
    model.inputs.insert("MODULES".into());
    let mut relative = Vec::new();
    for file in &files {
        relative.push(
            file.strip_prefix(&root)
                .map_err(|_| "Kbuild entry outside the Linux tree")?,
        );
        model.directory(&root, file, arch, &Reach::entry(), &mut Vec::new())?;
    }
    Ok(model.smt(&relative, arch))
}

fn find_kbuild(path: &Path) -> Result<PathBuf> {
    let file = if path.is_dir() {
        let kbuild = path.join("Kbuild");
        if kbuild.try_exists().map_err(|e| e.to_string())? {
            kbuild
        } else {
            path.join("Makefile")
        }
    } else {
        path.to_owned()
    };
    file.canonicalize()
        .map_err(|e| format!("{}: {e}", file.display()))
}

fn symbol_part(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"/._-".contains(&b) {
            out.push(char::from(b));
        } else {
            write!(out, "%{b:02X}").unwrap();
        }
    }
    out
}

fn relative_name(dir: &Path, word: &str) -> Result<String> {
    let mut path = dir.to_owned();
    for part in Path::new(word).components() {
        match part {
            Component::CurDir => (),
            Component::Normal(name) => path.push(name),
            Component::ParentDir if path.pop() => (),
            _ => return Err(format!("target outside the source tree: {word}")),
        }
    }
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| "non-UTF-8 target path".into())
}

fn get(words: &Words, name: &str) -> Bool {
    words
        .get(name)
        .cloned()
        .unwrap_or_else(|| Bool::from_bool(false))
}

#[derive(Default)]
struct Model {
    inputs: BTreeSet<String>,
    files: BTreeSet<PathBuf>,
    targets: BTreeMap<(&'static str, String), Bool>,
    sources: BTreeMap<(String, &'static str, String), Bool>,
}

/// Kbuild descends into obj-m directories without requesting their built-in archive.
struct Reach {
    entered: Bool,
    builtin: Bool,
    modorder: Bool,
}

impl Reach {
    fn entry() -> Self {
        Self {
            entered: Bool::from_bool(true),
            builtin: Bool::from_bool(true),
            modorder: Bool::from_bool(true),
        }
    }

    fn absent() -> Self {
        Self {
            entered: Bool::from_bool(false),
            builtin: Bool::from_bool(false),
            modorder: Bool::from_bool(false),
        }
    }
}

impl Model {
    fn record(&mut self, role: &'static str, path: &str, guard: &Bool) {
        if guard.as_bool() != Some(false) {
            self.targets
                .entry((role, path.to_owned()))
                .and_modify(|old| *old = or(old, guard))
                .or_insert_with(|| guard.clone());
        }
    }

    fn primary(
        &mut self,
        root: &Path,
        role: &'static str,
        target: &str,
        extensions: &[&str],
        guard: &Bool,
    ) -> Result<()> {
        if guard.as_bool() == Some(false) {
            return Ok(());
        }
        let stem = target.strip_suffix(".o").unwrap_or(target);
        for ext in extensions {
            let path = format!("{stem}.{ext}");
            if root.join(&path).is_file() {
                self.record(role, target, guard);
                if matches!(*ext, "c" | "rs") {
                    self.sources
                        .entry((path, role, target.into()))
                        .and_modify(|old| *old = or(old, guard))
                        .or_insert_with(|| guard.clone());
                }
                return Ok(());
            }
        }
        // Guards from two different assignments can cancel only after solving.
        let solver = Solver::new();
        solver.assert(guard);
        if solver.check() == z3::SatResult::Unsat {
            return Ok(());
        }
        Err(format!(
            "no supported compiler input for {target} (generated or custom rule required)"
        ))
    }

    fn directory(
        &mut self,
        root: &Path,
        file: &Path,
        arch: &str,
        reach: &Reach,
        stack: &mut Vec<PathBuf>,
    ) -> Result<()> {
        let entered = &reach.entered;
        let builtin = &reach.builtin;
        if entered.as_bool() == Some(false) {
            return Ok(());
        }
        let relative = file
            .strip_prefix(root)
            .map_err(|_| format!("subdirectory outside tree: {}", file.display()))?;
        let dir = relative.parent().unwrap_or(Path::new(""));
        if stack.iter().any(|p| p == file) {
            return Err(format!(
                "recursive Kbuild directory: {}",
                relative.display()
            ));
        }
        stack.push(file.into());
        let srcarch = match arch {
            "i386" | "x86_64" => "x86",
            "sparc32" | "sparc64" => "sparc",
            "parisc64" => "parisc",
            a => a,
        };
        let obj = dir.to_str().ok_or("non-UTF-8 Kbuild path")?;
        let mut vars = Variables::new(root, if obj.is_empty() { "." } else { obj }, arch, srcarch);
        let modules_enabled = SmtString::new_const("mk.in.text.MODULES").eq(SmtString::from("y"));
        for (name, flag, on) in [
            ("need-builtin", builtin, "1"),
            ("need-modorder", &reach.modorder, "1"),
            ("KBUILD_MODULES", &modules_enabled, "y"),
        ] {
            vars.constants.insert(
                name.into(),
                Value::choose(flag, &Value::literal(on), &Value::literal("")),
            );
        }
        vars.read(file, &Bool::from_bool(true))?;
        let result = (|| {
            let objects_y = vars.words("obj-y")?;
            let objects_m = vars.words("obj-m")?;
            let mut subdirs = BTreeMap::new();
            let modules = and(entered, &modules_enabled);
            self.record("builtin", &relative_name(dir, "built-in.a")?, builtin);
            for name in objects_y
                .keys()
                .chain(objects_m.keys())
                .collect::<BTreeSet<_>>()
            {
                let y = get(&objects_y, name);
                let m = and(&get(&objects_m, name), &y.not());
                let built = and(builtin, &y);
                let target = relative_name(dir, name)?;
                if name.ends_with('/') {
                    let child = subdirs.entry(target).or_insert_with(Reach::absent);
                    let selected = or(&y, &m);
                    child.entered = or(&child.entered, &and(entered, &selected));
                    child.builtin = or(&child.builtin, &built);
                    child.modorder = or(&child.modorder, &and(&reach.modorder, &selected));
                } else if let Some(stem) = name.strip_suffix(".o") {
                    self.object(root, dir, stem, &mut vars, "builtin", &built)?;
                    self.object(root, dir, stem, &mut vars, "module", &and(&modules, &m))?;
                } else {
                    return Err(format!("unsupported obj target {name}"));
                }
            }
            for list in ["subdir-y", "subdir-m"] {
                for (name, guard) in vars.words(list)? {
                    let child = subdirs
                        .entry(relative_name(dir, &name)?)
                        .or_insert_with(Reach::absent);
                    child.entered = or(&child.entered, &and(entered, &guard));
                }
            }
            let mut libs = vars.words("lib-y")?;
            let mut archive = vars
                .words("lib-")?
                .into_values()
                .fold(Bool::from_bool(false), |a, b| or(&a, &b));
            for (name, guard) in vars.words("lib-m")? {
                archive = or(&archive, &guard);
                insert(&mut libs, &name, guard);
            }
            for (name, guard) in libs {
                if !name.ends_with(".o") {
                    return Err(format!("unsupported lib target {name}"));
                }
                let selected = and(&guard, &get(&objects_y, &name).not());
                archive = or(&archive, &selected);
                self.primary(
                    root,
                    "builtin",
                    &relative_name(dir, &name)?,
                    &["c", "rs", "S"],
                    &and(entered, &selected),
                )?;
            }
            self.record(
                "builtin",
                &relative_name(dir, "lib.a")?,
                &and(entered, &archive),
            );
            self.host_programs(root, dir, &mut vars, entered)?;
            // These Kbuild lists select additional rules outside the object model.
            for list in [
                "extra-y",
                "always-y",
                "always-m",
                "userprogs-always-y",
                "userprogs-always-m",
                "dtb-y",
            ] {
                if vars.nonempty(list)?.as_bool() != Some(false) {
                    return Err(format!("unsupported target list {list}"));
                }
            }
            for (path, child) in subdirs {
                if child.entered.as_bool() == Some(false) {
                    continue;
                }
                self.record("directory", &path, &child.entered);
                let kbuild = find_kbuild(&root.join(path))?;
                self.directory(root, &kbuild, arch, &child, stack)?;
            }
            Ok(())
        })();
        self.inputs.extend(vars.inputs);
        self.files.extend(vars.files);
        stack.pop();
        result.map_err(|e| format!("{}: {e}", relative.display()))
    }

    fn object(
        &mut self,
        root: &Path,
        dir: &Path,
        stem: &str,
        vars: &mut Variables<'_>,
        role: &'static str,
        guard: &Bool,
    ) -> Result<()> {
        if guard.as_bool() == Some(false) {
            return Ok(());
        }
        let mut members = Words::new();
        let suffixes: &[&str] = if role == "module" {
            &["-objs", "-y", "-m"]
        } else {
            &["-objs", "-y"]
        };
        let mut composite: Bool = Bool::from_bool(false);
        for suffix in suffixes.iter().copied().chain(["-"]) {
            for (part, condition) in vars.words(&format!("{stem}{suffix}"))? {
                composite = or(&composite, &condition);
                if suffix != "-" {
                    insert(&mut members, &part, condition);
                }
            }
        }
        let target = relative_name(dir, &format!("{stem}.o"))?;
        if role == "module" {
            self.record(role, &target, guard);
        }
        // Kbuild flattens a built-in composite into archive members. A module
        // also has a linked object of its own.
        self.primary(
            root,
            role,
            &target,
            &["c", "rs", "S"],
            &and(guard, &composite.not()),
        )?;
        for (member, condition) in members {
            if !member.ends_with(".o") {
                return Err(format!("unsupported composite member {member}"));
            }
            self.primary(
                root,
                role,
                &relative_name(dir, &member)?,
                &["c", "rs", "S"],
                &and(guard, &condition),
            )?;
        }
        Ok(())
    }

    fn host_programs(
        &mut self,
        root: &Path,
        dir: &Path,
        vars: &mut Variables<'_>,
        entered: &Bool,
    ) -> Result<()> {
        let mut programs = vars.words("hostprogs-always-y")?;
        for (name, guard) in vars.words("hostprogs-always-m")? {
            insert(&mut programs, &name, guard);
        }
        for (name, guard) in programs {
            if vars.nonempty(&format!("{name}-cxxobjs"))?.as_bool() != Some(false)
                || vars.nonempty(&format!("{name}-objs"))?.as_bool() != Some(false)
            {
                return Err(format!("unsupported multi-file host program {name}"));
            }
            let rust = vars.nonempty(&format!("{name}-rust"))?;
            let selected = and(entered, &guard);
            let target = relative_name(dir, &name)?;
            self.primary(root, "host", &target, &["rs"], &and(&selected, &rust))?;
            self.primary(root, "host", &target, &["c"], &and(&selected, &rust.not()))?;
        }
        Ok(())
    }

    fn smt(&self, entries: &[&Path], arch: &str) -> String {
        let mut out = format!(
            "; makeconfirm 1\n; scope kbuild-objects\n; Each entry is assumed reached, with in-tree Kbuild paths.\n; arch {}\n; goal all\n",
            symbol_part(arch)
        );
        for entry in entries {
            writeln!(out, "; entry {}", symbol_part(&entry.to_string_lossy())).unwrap();
        }
        let solver = Solver::new();
        for path in &self.files {
            writeln!(out, "; makefile {}", symbol_part(&path.to_string_lossy())).unwrap();
        }
        for name in &self.inputs {
            let key = symbol_part(name);
            writeln!(out, "; input {key}").unwrap();
            let defined = Bool::new_const(format!("mk.in.defined.{key}"));
            let text = SmtString::new_const(format!("mk.in.text.{key}"));
            solver.assert(defined.not().implies(text.eq(SmtString::from(""))));
        }
        let mut shared = HashMap::new();
        for ((role, path), condition) in &self.targets {
            let path = symbol_part(path);
            let name = format!("mk.target.{role}.{path}");
            writeln!(out, "; target {role} {path} {name}").unwrap();
            let target = Bool::new_const(name);
            solver.assert(target.eq(shared.get(condition).unwrap_or(condition)));
            shared.entry(condition.clone()).or_insert(target);
        }
        for ((source, role, target), guard) in &self.sources {
            let name = if self.targets[&(*role, target.clone())] == *guard {
                format!("mk.target.{role}.{}", symbol_part(target))
            } else {
                let name = format!(
                    "mk.primary.{role}.{}:{}",
                    symbol_part(target),
                    symbol_part(source)
                );
                solver.assert(Bool::new_const(name.clone()).eq(guard));
                name
            };
            writeln!(
                out,
                "; source {} {role} {} {name}",
                symbol_part(source),
                symbol_part(target)
            )
            .unwrap();
        }
        out.push_str(&solver.to_string());
        out.push('\n');
        out
    }
}
