//! Reusable SMT-LIB exports.

use crate::{KconfigType, TypeInfo, Z3Types};
use nom_kconfig::attribute::r#type::Type;
use std::{collections::BTreeMap, ffi::CStr, fmt::Write};
use z3::{
    Solver,
    ast::{Int, String as Z3String},
};

const HEADER: &str = "; kconfirm-smt-model 1\n";
const BODY: &str = "; kconfirm-smt-constraints\n";
const END: &str = "; end-kconfirm-smt-model\n";

pub(crate) fn export(
    solver: &Solver,
    symbols: &BTreeMap<String, TypeInfo>,
) -> Result<String, String> {
    #[cfg(feature = "debug")]
    let export_solver = {
        use z3::{DeclKind, ast::Ast};
        let exported = Solver::new();
        for assertion in solver.get_assertions() {
            if assertion.decl().kind() != DeclKind::Implies {
                return Err("expected a tracked base-model assertion".into());
            }
            let tracker = assertion
                .nth_child(0)
                .and_then(|a| a.as_bool())
                .ok_or("expected a Boolean tracking literal")?;
            exported.assert(&assertion);
            exported.assert(tracker);
        }
        exported
    };
    #[cfg(feature = "debug")]
    let solver = &export_solver;

    let mut out = HEADER.to_owned();
    for (name, info) in symbols {
        let kind = match info.kind() {
            Some(KconfigType::Bool) => "bool",
            Some(KconfigType::Tristate) => "tristate",
            Some(KconfigType::Int) => "int",
            Some(KconfigType::Hex) => "hex",
            Some(KconfigType::String) => "string",
            None => return Err(format!("cannot export the Kconfig type of {name}")),
        };
        writeln!(out, "; symbol {kind} {name}").unwrap();
    }
    writeln!(out, "; assertions {}", solver.get_assertions().len()).unwrap();
    out.push_str(BODY);
    out.push_str(&solver.to_string());
    out.push('\n');
    out.push_str(END);
    Ok(out)
}

pub(crate) fn load(text: &str) -> Result<(Solver, BTreeMap<String, TypeInfo>), String> {
    if text.contains('\0') {
        return Err("model file contains a NUL byte".into());
    }
    let text = text.strip_prefix(HEADER).ok_or(
        "missing or unsupported symbol metadata; regenerate the file with --output-smt-lib",
    )?;
    let (metadata, body) = text
        .split_once(BODY)
        .ok_or("missing SMT constraints section")?;
    let body = body
        .strip_suffix(END)
        .ok_or("incomplete model file (missing end marker)")?;
    let mut symbols = BTreeMap::new();
    let mut assertion_count = None;
    for line in metadata.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        match fields.as_slice() {
            [";", "symbol", kind, name] => {
                let (kconfig_type, z3_type) = match *kind {
                    "bool" => (
                        Type::Bool(None),
                        Z3Types::Ternary(z3_ternary::new_bool(name)),
                    ),
                    "tristate" => (
                        Type::Tristate(None),
                        Z3Types::Ternary(z3_ternary::new_tristate(name).0),
                    ),
                    "int" => (Type::Int(None), Z3Types::Integer(Int::new_const(*name))),
                    "hex" => (Type::Hex(None), Z3Types::Integer(Int::new_const(*name))),
                    "string" => (
                        Type::String(None),
                        Z3Types::String(Z3String::new_const(*name)),
                    ),
                    _ => return Err(format!("unknown Kconfig type {kind}")),
                };
                let info = TypeInfo {
                    kconfig_type: Some(kconfig_type),
                    z3_type: Some(z3_type),
                    ..Default::default()
                };
                if symbols.insert((*name).to_owned(), info).is_some() {
                    return Err(format!("duplicate symbol metadata for {name}"));
                }
            }
            [";", "assertions", count] if assertion_count.is_none() => {
                assertion_count = Some(
                    count
                        .parse::<usize>()
                        .map_err(|_| "invalid assertion count")?,
                );
            }
            _ => return Err(format!("invalid model metadata: {line}")),
        }
    }
    let expected = assertion_count.ok_or("missing assertion count")?;
    let solver = Solver::new();
    let context = solver.get_context().get_z3_context();
    solver.from_string(body);
    unsafe {
        let code = z3_sys::Z3_get_error_code(context);
        if code != z3_sys::ErrorCode::Ok {
            let error = CStr::from_ptr(z3_sys::Z3_get_error_msg(context, code));
            return Err(format!("invalid SMT-LIB: {}", error.to_string_lossy()));
        }
    }
    let actual = solver.get_assertions().len();
    if actual != expected {
        return Err(format!(
            "incomplete model: expected {expected} assertions, loaded {actual}"
        ));
    }
    Ok((solver, symbols))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nom_kconfig::{KconfigFile, KconfigInput, entry::Source, parse_kconfig};

    #[test]
    fn smt_lib_preserves_all_five_kconfig_types() {
        let input = "\
config ENABLED
    def_bool y
config DRIVER
    def_tristate n
config COUNT
    int
config ADDRESS
    hex
config LABEL
    string
";
        let file = KconfigFile::new(".".into(), "Kconfig".into());
        let (_, ast) = parse_kconfig(KconfigInput::new_extra(input, file)).unwrap();
        let model = crate::encode_source(Source {
            kconfigs: vec![ast],
        });
        let text = export(model.solver(), model.symbols()).unwrap();
        let (_, loaded) = load(&text).unwrap();
        for (name, tag, kind) in [
            ("ENABLED", "bool", KconfigType::Bool),
            ("DRIVER", "tristate", KconfigType::Tristate),
            ("COUNT", "int", KconfigType::Int),
            ("ADDRESS", "hex", KconfigType::Hex),
            ("LABEL", "string", KconfigType::String),
        ] {
            assert_eq!(model.symbols()[name].kind(), Some(kind));
            assert!(text.contains(&format!("; symbol {tag} {name}\n")));
            assert_eq!(loaded[name].kind(), Some(kind));
        }
    }
}
