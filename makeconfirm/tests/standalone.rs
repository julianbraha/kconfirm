// SPDX-License-Identifier: GPL-2.0

use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::tempdir;
use z3::ast::{Bool, String as SmtString};
use z3::{SatResult, Solver};

fn write(root: &Path, path: &str, content: &str) {
    let file = root.join(path);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, content).unwrap();
}

fn load(text: &str) -> Solver {
    let solver = Solver::new();
    solver.from_string(text);
    solver
}

fn input(solver: &Solver, name: &str, value: Option<&str>) {
    let defined = Bool::new_const(format!("mk.in.defined.{name}"));
    solver.assert(if value.is_some() {
        defined
    } else {
        defined.not()
    });
    solver.assert(
        SmtString::new_const(format!("mk.in.text.{name}")).eq(SmtString::from(value.unwrap_or(""))),
    );
}

fn target(solver: &Solver, role: &str, path: &str, expected: bool) {
    let term = Bool::new_const(format!("mk.target.{role}.{path}"));
    for selected in [true, false] {
        solver.push();
        solver.assert(if selected { term.clone() } else { term.not() });
        assert_eq!(
            solver.check(),
            if selected == expected {
                SatResult::Sat
            } else {
                SatResult::Unsat
            },
            "{role} {path} = {selected}"
        );
        solver.pop(1);
    }
}

#[test]
fn tristate_directory_and_composite_match_kbuild() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    write(root, "Kbuild", "obj-$(CONFIG_PARENT) += child/\n");
    write(root, "Makefile", "$(error Kbuild must take precedence)\n");
    write(
        root,
        "child/Makefile",
        "obj-$(CONFIG_DRIVER) += driver.o\n\
        driver-objs := common.o\n\
        driver-$(CONFIG_PART) += part.o\n",
    );
    write(root, "child/common.c", "#include \"included.c\"\n");
    write(root, "child/included.c", "");
    write(root, "child/part.rs", "mod detail;\n");
    write(root, "child/detail.rs", "");
    let encoded = makeconfirm::encode(root, &[], "x86").unwrap();
    assert!(!encoded.contains("included.c") && !encoded.contains("detail.rs"));
    assert!(encoded.contains("; source child/part.rs module child/part.o "));
    assert!(!encoded.contains("(check-sat)"));
    assert_eq!(encoded, makeconfirm::encode(root, &[], "x86").unwrap());
    let solver = load(&encoded);
    for parent in [None, Some("m"), Some("y")] {
        for driver in [None, Some("m"), Some("y")] {
            for part in [None, Some("m"), Some("y")] {
                solver.push();
                input(&solver, "MODULES", Some("y"));
                input(&solver, "PARENT", parent);
                input(&solver, "DRIVER", driver);
                input(&solver, "PART", part);
                let builtin = parent == Some("y") && driver == Some("y");
                let module = parent.is_some() && driver == Some("m");
                target(&solver, "builtin", "child/common.o", builtin);
                target(&solver, "module", "child/common.o", module);
                target(
                    &solver,
                    "builtin",
                    "child/part.o",
                    builtin && part == Some("y"),
                );
                target(&solver, "module", "child/part.o", module && part.is_some());
                solver.pop(1);
            }
        }
    }
    input(&solver, "MODULES", None);
    target(&solver, "module", "child/common.o", false);
}

#[test]
fn make_assignment_flavors_and_conditional_includes() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    write(
        root,
        "Kbuild",
        "include $(src)/rules.mk\n\
        obj-y += $(snap) $(later) $(first) $(optional)\n\
        ifdef STORED\n\
        obj-$(subst m,y,$(CONFIG_MODE)) += converted.o\n\
        endif\n\
        ifeq ($(CONFIG_MODE),y)\nobj-y += yes.o\n\
        else ifeq ($(CONFIG_MODE),m)\nobj-m += module.o\nelse\nobj-y += off.o\nendif\n",
    );
    write(
        root,
        "rules.mk",
        "name := early.o\nsnap := $(name)\nlater = $(name)\n\
        first ?= first.o\nfirst ?= missing.o\n\
        optional =\noptional ?= missing.o\n\
        name := late.o\nSTORED = $(EMPTY)\n",
    );
    for stem in [
        "early",
        "late",
        "first",
        "converted",
        "yes",
        "module",
        "off",
    ] {
        write(root, &format!("{stem}.c"), "");
    }
    let encoded = makeconfirm::encode(root, &[], "x86").unwrap();
    let solver = load(&encoded);
    for mode in [None, Some("m"), Some("y")] {
        solver.push();
        input(&solver, "MODULES", Some("y"));
        input(&solver, "MODE", mode);
        for object in ["early.o", "late.o", "first.o"] {
            target(&solver, "builtin", object, true);
        }
        target(&solver, "builtin", "converted.o", mode.is_some());
        target(&solver, "builtin", "yes.o", mode == Some("y"));
        target(&solver, "module", "module.o", mode == Some("m"));
        target(&solver, "builtin", "off.o", mode.is_none());
        solver.pop(1);
    }
}

#[test]
fn shared_model_selects_only_requested_targets_and_primary_inputs() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    write(
        root,
        "Makefile",
        "obj-y += main.o\nobj-$(CONFIG_DIRECT) += shared.o\n\
        ifeq ($(CONFIG_SIDE),left)\nobj-y += left.o\nelse\nobj-y += right.o\nendif\n",
    );
    write(root, "main.c", "#include \"shared.c\"\n");
    for name in ["shared.c", "left.c", "right.rs"] {
        write(root, name, "");
    }
    let model = makeconfirm::encode(root, &[], "arm64").unwrap();
    let solver = load(&model);
    input(&solver, "DIRECT", None);
    target(&solver, "builtin", "shared.o", false);
    for name in ["left.o", "right.o"] {
        solver.push();
        solver.assert(Bool::new_const(format!("mk.target.builtin.{name}")));
        assert_eq!(solver.check(), SatResult::Sat);
        solver.pop(1);
    }
    for name in ["left.o", "right.o"] {
        solver.assert(Bool::new_const(format!("mk.target.builtin.{name}")));
    }
    assert_eq!(solver.check(), SatResult::Unsat);
}

#[test]
fn unsupported_expression_preserves_previous_output() {
    let tmp = tempdir().unwrap();
    write(tmp.path(), "Kbuild", "obj-y += $(shell echo custom.o)\n");
    write(tmp.path(), "old.smt2", "previous output\n");
    let result = Command::new(env!("CARGO_BIN_EXE_makeconfirm"))
        .current_dir(tmp.path())
        .args(["encode", "--linux", ".", "--output-smt-lib", "old.smt2"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    let diagnostic = String::from_utf8(result.stderr).unwrap();
    assert!(
        diagnostic.contains("Kbuild:1") && diagnostic.contains("shell"),
        "{diagnostic}"
    );
    assert_eq!(
        fs::read_to_string(tmp.path().join("old.smt2")).unwrap(),
        "previous output\n"
    );
}

#[test]
fn separate_entries_share_inputs_and_use_the_same_model_in_either_order() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    write(root, "c/Kbuild", "obj-$(CONFIG_DEMO) += driver.o\n");
    write(root, "rs/Kbuild", "obj-$(CONFIG_DEMO) += driver.o\n");
    write(root, "c/driver.c", "");
    write(root, "rs/driver.rs", "");
    let entries = ["rs".into(), "c".into()];
    let model = makeconfirm::encode(root, &entries, "x86").unwrap();
    let reverse = ["c".into(), "rs".into(), "rs".into()];
    assert_eq!(model, makeconfirm::encode(root, &reverse, "x86").unwrap());
    assert_eq!(model.matches("; input DEMO\n").count(), 1);
    let solver = load(&model);
    solver.assert(Bool::new_const("mk.target.builtin.c/driver.o"));
    solver.assert(Bool::new_const("mk.target.module.rs/driver.o"));
    assert_eq!(solver.check(), SatResult::Unsat);
}

#[test]
fn empty_appends_follow_the_variable_flavor_and_subst_replaces_every_match() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    write(
        root,
        "Makefile",
        "simple := x\nsimple += $(EMPTY)\nrecursive = x\nrecursive += $(EMPTY)\n\
        ifeq ($(simple),x)\nifneq '$(recursive)' 'x'\n\
        ifeq ($(subst m,y,$(CONFIG_TEXT)),yyy)\nobj-y += literal.o\nendif\nendif\nendif\n",
    );
    write(root, "literal.c", "");
    let model = makeconfirm::encode(root, &[], "x86").unwrap();
    let solver = load(&model);
    for (value, wanted) in [("mmm", true), ("ymy", true), ("m", false)] {
        solver.push();
        input(&solver, "TEXT", Some(value));
        target(&solver, "builtin", "literal.o", wanted);
        solver.pop(1);
    }
}
