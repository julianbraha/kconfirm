// SPDX-License-Identifier: GPL-2.0-only
use crate::{
    output::{
        Finding,
        Severity, //
    },
    symbol_table::{
        AttributeDef,
        TypeInfo, //
    },
};
use log::error;
use nom_kconfig::attribute::{
    AndExpression,
    Expression,
    Term,
    range::RangeBound, //
};
use std::collections::HashSet;

/// The various kinds of supported checks for user selection.
///
/// Each enum variant represents a specific rule. These variants are tracked by [`Finding`]
/// structures and can be selectively filtered using [`AnalysisArgs`].
///
/// # Examples
///
/// ```
/// use kconfirm_lib::Check;
///
/// let rule = Check::ReverseRange;
/// assert_eq!(rule.as_str(), "reverse_range");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Check {
    /// `nom-kconfig` failed to parse the Kconfig.
    FailedParse,
    /// The SMT model could not be built or solved reliably.
    FailedModel,
    /// A reachable select can force an option past its dependencies.
    UnmetDependency,
    /// Style: attributes aren't grouped by type.
    UngroupedAttribute,
    /// Dead link found in `help` attribute text.
    DeadLink,
    /// Misuse of the `select` attribute: selects a visible config option.
    SelectVisible,
    /// Duplicate dependency on the same config option. Redundant.
    DuplicateDependency,
    /// Duplicate `range` attribute for the same config option. Redundant.
    DuplicateRange,
    /// Unreachable but not duplicate `range` attribute. May cause misconfiguration.
    DeadRange,
    /// An interval within declared int/hex ranges that no valid configuration can reach.
    /// Available in SMT `--confirm` mode.
    DeadSubrange,
    /// Duplicate `select` attribute for the same config option. Redundant.
    DuplicateSelect,
    /// Unreachable but not duplicate `select` attribute. May cause misconfiguration.
    DeadSelect,
    /// Duplicate `default` attribute for the same config option. Redundant.
    DuplicateDefault,
    /// Unreachable but not duplicate `default` attribute. May cause misconfiguration.
    DeadDefault,
    /// An active int/hex default can fall outside the active range before kconfig adjusts it.
    /// Available in SMT `--confirm` mode.
    OutOfRangeDefault,
    /// Style: multiple `default` attributes have the same value, but different conditions.
    /// May be combined into a single `default` attribute.
    DuplicateDefaultValue,
    /// `if` condition that is effectively constant. May cause dead code.
    ConstantCondition,
    /// Duplicate `imply` attribute for the same config option. Redundant.
    DuplicateImply,
    /// Unreachable but not duplicate `imply` attribute. May cause misconfiguration.
    DeadImply,
    /// A `range` attribute with a lower bound that is greater than the upper bound.
    /// There is no valid value for these ranges.
    ReverseRange,
}

impl Check {
    /// Returns the string ID of the corresponding [`Check`] variant.
    ///
    /// # Examples
    ///
    /// ```
    /// use kconfirm_lib::Check;
    ///
    /// assert_eq!(Check::DeadLink.as_str(), "dead_link");
    /// assert_eq!(Check::DuplicateRange.as_str(), "duplicate_range");
    /// ```
    pub fn as_str(self) -> &'static str {
        match self {
            Check::FailedParse => "failed_parse",
            Check::FailedModel => "failed_model",
            Check::UnmetDependency => "unmet_dependency",
            Check::UngroupedAttribute => "ungrouped_attribute",
            Check::DeadLink => "dead_link",
            Check::SelectVisible => "select_visible",
            Check::DuplicateDependency => "duplicate_dependency",
            Check::DuplicateRange => "duplicate_range",
            Check::DeadRange => "dead_range",
            Check::DeadSubrange => "dead_subrange",
            Check::DuplicateSelect => "duplicate_select",
            Check::DeadSelect => "dead_select",
            Check::DeadDefault => "dead_default",
            Check::OutOfRangeDefault => "out_of_range_default",
            Check::ConstantCondition => "constant_condition",
            Check::DuplicateDefault => "duplicate_default",
            Check::DuplicateDefaultValue => "duplicate_default_value",
            Check::DuplicateImply => "duplicate_imply",
            Check::DeadImply => "dead_imply",
            Check::ReverseRange => "reverse_range",
        }
    }
}

/// Parses the string ID of a check into its corresponding [`Check`] variant.
///
/// Returns `Some(Check)` if a matching variant is found, or `None` if the identifier
/// is unrecognized.
///
/// # Examples
///
/// ```
/// use kconfirm_lib::{parse_check, Check};
///
/// assert_eq!(parse_check("failed_parse"), Some(Check::FailedParse));
/// assert_eq!(parse_check("reverse_range"), Some(Check::ReverseRange));
/// assert_eq!(parse_check("invalid_lint_name"), None);
/// ```
pub fn parse_check(name: &str) -> Option<Check> {
    match name {
        "failed_parse" => Some(Check::FailedParse),
        "failed_model" => Some(Check::FailedModel),
        "unmet_dependency" | "unmet_deps" => Some(Check::UnmetDependency),
        "ungrouped_attribute" => Some(Check::UngroupedAttribute),
        "dead_link" => Some(Check::DeadLink),
        "select_visible" => Some(Check::SelectVisible),
        "duplicate_dependency" => Some(Check::DuplicateDependency),
        "duplicate_range" => Some(Check::DuplicateRange),
        "dead_range" => Some(Check::DeadRange),
        "dead_subrange" => Some(Check::DeadSubrange),
        "duplicate_select" => Some(Check::DuplicateSelect),
        "dead_select" => Some(Check::DeadSelect),
        "dead_default" => Some(Check::DeadDefault),
        "out_of_range_default" => Some(Check::OutOfRangeDefault),
        "constant_condition" => Some(Check::ConstantCondition),
        "duplicate_default" => Some(Check::DuplicateDefault),
        "duplicate_default_value" => Some(Check::DuplicateDefaultValue),
        "duplicate_imply" => Some(Check::DuplicateImply),
        "dead_imply" => Some(Check::DeadImply),
        "reverse_range" => Some(Check::ReverseRange),
        _ => None,
    }
}

/// The set of enabled checks to run analysis with.
///
/// Checks can be toggled using `[enable_check]` and `[disable_check]`.
///
/// # Examples
///
/// ```
/// use kconfirm_lib::{AnalysisArgs, Check};
///
/// let mut args = AnalysisArgs::new();
/// args.enable_check(Check::ReverseRange);
///
/// assert!(args.is_enabled(Check::ReverseRange));
/// assert!(!args.is_enabled(Check::DeadLink));
/// ```
#[derive(Clone, Debug)]
pub struct AnalysisArgs {
    /// The set of checks to use during analysis.
    enabled_checks: HashSet<Check>,
}

impl AnalysisArgs {
    pub fn new() -> AnalysisArgs {
        let no_checks = HashSet::new();
        AnalysisArgs {
            enabled_checks: no_checks,
        }
    }

    pub fn enable_check(&mut self, check: Check) -> bool {
        return self.enabled_checks.insert(check);
    }

    pub fn disable_check(&mut self, check: Check) -> bool {
        return self.enabled_checks.remove(&check);
    }

    pub fn is_enabled(&self, check: Check) -> bool {
        self.enabled_checks.contains(&check)
    }
}

pub fn check_reverse_ranges(
    arch: &Option<String>,
    var_symbol: &str,
    info: &AttributeDef,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    // Lint mode can only compare literal bounds.
    let literal_bound = |bound: &RangeBound| match bound {
        RangeBound::Number(n) => Some(i128::from(*n)),
        RangeBound::Hex(text) => {
            let digits = text.trim_start_matches("0x").trim_start_matches("0X");
            i128::from_str_radix(digits, 16)
                .inspect_err(|_| error!("couldn't parse hex range bound {text} for {var_symbol}"))
                .ok()
        }
        RangeBound::Symbol(_) | RangeBound::Variable(_) | RangeBound::FunctionCall(_) => None,
    };

    for range in &info.kconfig_ranges {
        let (Some(lower), Some(upper)) = (
            literal_bound(&range.lower_bound),
            literal_bound(&range.upper_bound),
        ) else {
            continue;
        };
        if lower > upper {
            findings.push(Finding {
                severity: Severity::Warning,
                check: Check::ReverseRange,
                symbol: Some(var_symbol.to_owned()),
                arch: arch.to_owned(),
                message: format!(
                    "reverse range {range} for config option: {var_symbol}, no value is valid",
                ),
            });
        }
    }

    findings
}

pub fn check_constant_conditions(
    arch: &Option<String>,
    var_symbol: &str,
    info: &AttributeDef,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let default_conditions: Vec<&Expression> = info
        .kconfig_defaults
        .iter()
        .filter_map(|conditional_default| conditional_default.r#if.as_ref())
        .collect();

    check_conditions(
        arch,
        &mut findings,
        &var_symbol,
        &info.kconfig_dependencies,
        default_conditions,
        "default",
    );

    let select_conditions: Vec<&Expression> = info
        .selects
        .iter()
        .filter_map(|conditional_select| conditional_select.1.as_ref())
        .collect();

    check_conditions(
        arch,
        &mut findings,
        var_symbol,
        &info.kconfig_dependencies,
        select_conditions,
        "select",
    );

    let imply_conditions: Vec<&Expression> = info
        .implies
        .iter()
        .filter_map(|imp| imp.1.as_ref())
        .collect();

    check_conditions(
        arch,
        &mut findings,
        var_symbol,
        &info.kconfig_dependencies,
        imply_conditions,
        "imply",
    );

    let range_conditions: Vec<&Expression> = info
        .kconfig_ranges
        .iter()
        .filter_map(|conditional_range| conditional_range.r#if.as_ref())
        .collect();

    check_conditions(
        arch,
        &mut findings,
        var_symbol,
        &info.kconfig_dependencies,
        range_conditions,
        "range",
    );

    fn check_conditions(
        arch: &Option<String>,
        findings: &mut Vec<Finding>,
        symbol: &str,
        kconfig_dependencies: &[Expression],
        attribute_conditions: Vec<&Expression>,
        context: &str,
    ) {
        for attribute_condition in attribute_conditions.into_iter() {
            // check if the attribute condition is contained
            if kconfig_dependencies.contains(attribute_condition) {
                let message = format!(
                    "constant {} condition 'if {}' for config option: {}, this condition is a dependency and will always be true",
                    context,
                    attribute_condition.to_string(),
                    symbol,
                );
                findings.push(Finding {
                    severity: Severity::Warning,
                    check: Check::ConstantCondition,
                    symbol: Some(symbol.to_owned()),
                    arch: arch.to_owned(),
                    message,
                });
            }

            // check if the negative is contained
            let negative_attribute_condition = match attribute_condition {
                Expression::Term(and_expression) => {
                    match and_expression {
                        AndExpression::Term(term) => {
                            match term {
                                Term::Not(n) => {
                                    // it's already negative, so let's check if the positive is contained
                                    Some(Expression::Term(AndExpression::Term(Term::Atom(
                                        n.to_owned(),
                                    ))))
                                }
                                Term::Atom(a) => Some(Expression::Term(AndExpression::Term(
                                    Term::Not(a.to_owned()),
                                ))),
                            }
                        }
                        _ => {
                            // do nothing
                            None
                        }
                    }
                }
                _ => {
                    // do nothing
                    None
                }
            };

            if let Some(negative) = negative_attribute_condition {
                if kconfig_dependencies.contains(&negative) {
                    let message = format!(
                        "constant {} condition 'if {}' for config option: {}, the negation of this condition is a dependency and will always be false",
                        context,
                        attribute_condition.to_string(),
                        symbol,
                    );
                    findings.push(Finding {
                        severity: Severity::Warning,
                        check: Check::ConstantCondition,
                        symbol: Some(symbol.to_owned()),
                        arch: arch.to_owned(),
                        message,
                    });
                }
            }
        }
    }
    findings
}

pub fn check_variable_info(
    args: &AnalysisArgs,
    var_symbol: &str,
    arch_specific: &Option<String>,
    info: &AttributeDef,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    if args.is_enabled(Check::DuplicateDependency) {
        findings.extend(check_duplicate_dependencies(
            arch_specific,
            var_symbol,
            info,
        ));
    }

    if args.is_enabled(Check::DuplicateImply) || args.is_enabled(Check::DeadImply) {
        findings.extend(check_duplicate_implies(arch_specific, var_symbol, info));
    }

    if args.is_enabled(Check::DuplicateRange) || args.is_enabled(Check::DeadRange) {
        findings.extend(check_duplicate_ranges(arch_specific, var_symbol, info));
    }

    if args.is_enabled(Check::DuplicateSelect) || args.is_enabled(Check::DeadSelect) {
        findings.extend(check_duplicate_selects(arch_specific, var_symbol, info));
    }

    if args.is_enabled(Check::ConstantCondition) {
        findings.extend(check_constant_conditions(arch_specific, var_symbol, info));
    }

    if args.is_enabled(Check::DeadDefault)
        || args.is_enabled(Check::DuplicateDefault)
        || args.is_enabled(Check::DuplicateDefaultValue)
    {
        findings.extend(check_defaults(arch_specific, var_symbol, info, args));
    }

    if args.is_enabled(Check::ReverseRange) {
        findings.extend(check_reverse_ranges(arch_specific, var_symbol, info));
    }

    findings.retain(|finding| args.is_enabled(finding.check));
    findings
}

// TODO: also check if a config option in one arch unconditionally references a config option that only exists in another arch (need SMT for this first)
pub fn check_select_visible(var_symbol: &str, info: &TypeInfo) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (selector, selects) in &info.selected_by {
        for _ in selects {
            for (conditions, attributes) in &info.attribute_defs {
                if conditions.is_empty() && attributes.visibility.is_empty() {
                    findings.push(Finding {
                        severity: Severity::Warning,
                        check: Check::SelectVisible,
                        symbol: Some(selector.clone()),
                        message: format!(
                            "selects the visible {var_symbol}; consider using 'depends on' or 'imply' instead"
                        ),
                        arch: None,
                    });
                }
            }
        }
    }
    findings
}

fn is_duplicate<T: Eq + std::hash::Hash>(set: &mut HashSet<T>, key: T) -> bool {
    !set.insert(key)
}

fn check_duplicate_dependencies(
    arch_specific: &Option<String>,
    var_symbol: &str,
    info: &AttributeDef,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen = HashSet::new();

    for dep in &info.kconfig_dependencies {
        if is_duplicate(&mut seen, dep.to_string()) {
            let message = format!("duplicate dependency on {}", dep.to_string());
            findings.push(Finding {
                severity: Severity::Warning,
                check: Check::DuplicateDependency,
                symbol: Some(var_symbol.to_owned()),
                message,
                arch: arch_specific.to_owned(),
            });
        }
    }

    findings
}

fn check_duplicate_implies(
    arch: &Option<String>,
    var_symbol: &str,
    info: &AttributeDef,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    // symbols implied unconditionally
    let mut unconditional: HashSet<String> = HashSet::new();

    // (symbol, condition)
    let mut conditional: HashSet<(String, String)> = HashSet::new();

    for imp in &info.implies {
        let imply_var = imp.0.clone();

        match &imp.1 {
            Some(cond) => {
                let cond_str = cond.to_string();

                // duplicate conditional imply
                if !conditional.insert((imply_var.clone(), cond_str.clone())) {
                    findings.push(Finding {
                        severity: Severity::Warning,
                        check: Check::DuplicateImply,
                        symbol: Some(var_symbol.to_owned()),
                        message: format!(
                            "duplicate imply of {:?} with condition {}",
                            imp.0, cond_str
                        ),
                        arch: arch.to_owned(),
                    });
                }

                // conditional imply is dead if unconditional exists
                if unconditional.contains(&imply_var) {
                    findings.push(Finding {
                        severity: Severity::Warning,
                        check: Check::DeadImply,
                        symbol: Some(var_symbol.to_owned()),
                        message: format!("dead imply of {:?}", imp),
                        arch: arch.to_owned(),
                    });
                }
            }

            None => {
                // duplicate unconditional imply
                if !unconditional.insert(imply_var.clone()) {
                    findings.push(Finding {
                        severity: Severity::Warning,
                        check: Check::DuplicateImply,
                        symbol: Some(var_symbol.to_owned()),
                        message: format!("duplicate imply of {:?}", imp),
                        arch: arch.to_owned(),
                    });
                }

                // previous conditionals with same symbol are dead
                for (sym, _) in &conditional {
                    if sym == &imply_var {
                        findings.push(Finding {
                            severity: Severity::Warning,
                            check: Check::DeadImply,
                            symbol: Some(var_symbol.to_owned()),
                            message: format!("dead imply of {:?}", imp),
                            arch: arch.to_owned(),
                        });
                    }
                }
            }
        }
    }

    findings
}

fn check_duplicate_ranges(
    arch: &Option<String>,
    var_symbol: &str,
    info: &AttributeDef,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    // unconditional ranges by bounds
    let mut unconditional: HashSet<String> = HashSet::new();

    // (bounds, condition)
    let mut conditional: HashSet<(String, String)> = HashSet::new();

    for range in &info.kconfig_ranges {
        // uniquely identify the range bounds
        let range_key = format!("{} {}", range.lower_bound, range.upper_bound);

        match &range.r#if {
            Some(cond) => {
                let cond_str = cond.to_string();

                // duplicate conditional range
                if !conditional.insert((range_key.clone(), cond_str.clone())) {
                    findings.push(Finding {
                        severity: Severity::Warning,
                        check: Check::DuplicateRange,
                        symbol: Some(var_symbol.to_owned()),
                        message: format!("duplicate range {:?} with condition {}", range, cond_str),
                        arch: arch.to_owned(),
                    });
                }

                // conditional range is dead if unconditional exists
                if unconditional.contains(&range_key) {
                    findings.push(Finding {
                        severity: Severity::Warning,
                        check: Check::DeadRange,
                        symbol: Some(var_symbol.to_owned()),
                        message: format!("dead range of {:?}", range),
                        arch: arch.to_owned(),
                    });
                }
            }

            None => {
                // duplicate unconditional range
                if !unconditional.insert(range_key.clone()) {
                    findings.push(Finding {
                        severity: Severity::Warning,
                        check: Check::DeadRange,
                        symbol: Some(var_symbol.to_owned()),
                        message: format!("duplicate range {:?}", range),
                        arch: arch.to_owned(),
                    });
                }

                // previous conditionals with same bounds are dead
                for (bounds, _) in &conditional {
                    if bounds == &range_key {
                        findings.push(Finding {
                            severity: Severity::Warning,
                            check: Check::DeadRange,
                            symbol: Some(var_symbol.to_owned()),
                            message: format!("dead range of {:?}", range),
                            arch: arch.to_owned(),
                        });
                    }
                }
            }
        }
    }

    findings
}

fn check_duplicate_selects(
    arch: &Option<String>,
    var_symbol: &str,
    info: &AttributeDef,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    // symbols selected unconditionally
    let mut unconditional: HashSet<String> = HashSet::new();

    // (symbol, condition)
    let mut conditional: HashSet<(String, String)> = HashSet::new();

    for select in &info.selects {
        let select_var = select.0.clone();

        match &select.1 {
            Some(cond) => {
                let cond_str = cond.to_string();

                // duplicate conditional select
                if !conditional.insert((select_var.clone(), cond_str.clone())) {
                    findings.push(Finding {
                        severity: Severity::Warning,
                        check: Check::DuplicateSelect,
                        symbol: Some(var_symbol.to_owned()),
                        message: format!(
                            "duplicate select of {:?} with condition {}",
                            select.0, cond_str
                        ),
                        arch: arch.to_owned(),
                    });
                }

                // conditional is dead if unconditional exists
                if unconditional.contains(&select_var) {
                    findings.push(Finding {
                        severity: Severity::Warning,
                        check: Check::DeadSelect,
                        symbol: Some(var_symbol.to_owned()),
                        message: format!("dead select of {:?}", select.0),
                        arch: arch.to_owned(),
                    });
                }
            }

            None => {
                // duplicate unconditional select
                if !unconditional.insert(select_var.clone()) {
                    findings.push(Finding {
                        severity: Severity::Warning,
                        check: Check::DuplicateSelect,
                        symbol: Some(var_symbol.to_owned()),
                        message: format!("duplicate select of {:?}", select.0),
                        arch: arch.to_owned(),
                    });
                }

                // any previous conditional selects are now dead too
                for (sym, _) in &conditional {
                    if sym == &select_var {
                        findings.push(Finding {
                            severity: Severity::Warning,
                            check: Check::DeadSelect,
                            symbol: Some(var_symbol.to_owned()),
                            message: format!("dead select of {:?}", select.0),
                            arch: arch.to_owned(),
                        });
                    }
                }
            }
        }
    }

    findings
}

#[allow(clippy::collapsible_if)]
fn check_defaults(
    arch: &Option<String>,
    var_symbol: &str,
    info: &AttributeDef,
    args: &AnalysisArgs,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen_conditions = HashSet::new();
    let mut seen_values = HashSet::new();
    let mut seen_unconditional_values: HashSet<String> = HashSet::new();
    let mut already_unconditional = false;
    for default in &info.kconfig_defaults {
        let val_str = default.expression.to_string();
        let has_real_condition = match &default.r#if {
            Some(cond) => {
                let cond_str = cond.to_string();
                !cond_str.is_empty()
            }
            None => false,
        };
        let is_value_dup = if has_real_condition {
            is_duplicate(&mut seen_values, val_str.clone())
        } else {
            false
        };

        if already_unconditional {
            // if the default is itself unconditional AND repeats a value
            // we've already seen unconditionally, it's a duplicate, not "dead".
            let is_unconditional_dup =
                default.r#if.is_none() && seen_unconditional_values.contains(&val_str);
            if is_unconditional_dup {
                if args.is_enabled(Check::DuplicateDefault) {
                    findings.push(Finding {
                        severity: Severity::Warning,
                        check: Check::DuplicateDefault,
                        symbol: Some(var_symbol.to_owned()),
                        message: format!("duplicate default of {}", val_str),
                        arch: arch.to_owned(),
                    });
                }
            } else if args.is_enabled(Check::DeadDefault) {
                findings.push(Finding {
                    severity: Severity::Warning,
                    check: Check::DeadDefault,
                    symbol: Some(var_symbol.to_owned()),
                    message: format!("dead default of {}", val_str),
                    arch: arch.to_owned(),
                });
            }
        }

        if args.is_enabled(Check::DuplicateDefaultValue) {
            if default.r#if.is_some() && is_value_dup {
                findings.push(Finding {
                    severity: Severity::Style,
                    check: Check::DuplicateDefaultValue,
                    symbol: Some(var_symbol.to_owned()),
                    message: format!(
                        "duplicate default value of {}; consider combining the conditions with a logical-or: ||",
                        val_str
                    ),
                    arch: arch.to_owned(),
                });
            }
        }
        match &default.r#if {
            Some(cond) => {
                let cond_str = cond.to_string();

                // duplicate default + condition = duplicate default
                if is_duplicate(&mut seen_conditions, cond_str.clone()) {
                    if is_value_dup {
                        if args.is_enabled(Check::DuplicateDefault) {
                            findings.push(Finding {
                                severity: Severity::Warning,
                                check: Check::DuplicateDefault,
                                symbol: Some(var_symbol.to_owned()),
                                message: format!("dead default of {}", default),
                                arch: arch.to_owned(),
                            });
                        }
                    } else {
                        // duplicate condition only = dead default
                        if args.is_enabled(Check::DeadDefault) {
                            findings.push(Finding {
                                severity: Severity::Warning,
                                check: Check::DeadDefault,
                                symbol: Some(var_symbol.to_owned()),
                                message: format!("dead default of {}", val_str),
                                arch: arch.to_owned(),
                            });
                        }
                    }
                }
            }
            None => {
                seen_unconditional_values.insert(val_str.clone());
                already_unconditional = true;
            }
        }
    }
    findings
}
