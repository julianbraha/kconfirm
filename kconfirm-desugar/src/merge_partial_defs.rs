use std::collections::HashMap;

use nom_kconfig::{
    Attribute,
    Entry,
    attribute::Expression,
    entry::Config, //
};

use crate::utils::and_terms::and_expressions;

// Merges all partial definitions of a config option into a single definition,
// placed where the earliest partial definition was. A partial definition's
// `depends on` applies only to the attributes written in that same definition:
// it is removed and its expression is ANDed onto the `if` condition of each of
// those attributes.
// An option defined exactly once is not a partial definition and is kept unchanged,
// `depends on` included.
pub fn visit_entries(entries: Vec<Entry>) -> Vec<Entry> {
    let mut definitions = HashMap::new();
    collect_definitions(&entries, &mut definitions);
    let mut merged = definitions
        .into_iter()
        .filter(|(_, parts)| parts.len() > 1)
        .map(|(name, parts)| (name.to_owned(), Some(merge_attributes(&parts))))
        .collect();
    rebuild(entries, &mut merged)
}

/// Keep configdefault blocks interleaved with ordinary definitions in source order.
fn collect_definitions<'a>(
    entries: &'a [Entry],
    definitions: &mut HashMap<&'a str, Vec<&'a Entry>>,
) {
    for entry in entries {
        match entry {
            Entry::Config(c) | Entry::MenuConfig(c) => {
                definitions.entry(&c.symbol).or_default().push(entry);
            }
            Entry::ConfigDefault(c) => {
                definitions.entry(&c.symbol).or_default().push(entry);
            }
            Entry::Menu(menu) => collect_definitions(&menu.entries, definitions),
            Entry::Choice(choice) => collect_definitions(&choice.entries, definitions),
            _ => {}
        }
    }
}

fn merge_attributes(parts: &[&Entry]) -> Vec<Attribute> {
    // A configdefault contributes attributes without defining the symbol.
    let multiple = parts
        .iter()
        .filter(|part| matches!(part, Entry::Config(_) | Entry::MenuConfig(_)))
        .nth(1)
        .is_some();
    let mut attributes = Vec::new();
    for entry in parts {
        match entry {
            Entry::Config(config) | Entry::MenuConfig(config) if multiple => {
                attributes.extend(distribute_depends(config.clone()).attributes);
            }
            Entry::Config(config) | Entry::MenuConfig(config) => {
                attributes.extend(config.attributes.iter().cloned());
            }
            Entry::ConfigDefault(defaults) => {
                attributes.extend(
                    defaults
                        .default_attributes
                        .iter()
                        .cloned()
                        .map(Attribute::Default),
                );
            }
            _ => unreachable!("only definitions and configdefault blocks were collected"),
        }
    }
    attributes
}

/// Rebuild the entry tree: the merged definition is placed at the earliest definition
/// and everything else stays where it was.
fn rebuild(
    entries: Vec<Entry>,
    merged_attributes: &mut HashMap<String, Option<Vec<Attribute>>>,
) -> Vec<Entry> {
    let mut rebuilt = Vec::new();
    for entry in entries {
        match entry {
            Entry::Config(config) => {
                if let Some(merged) = rebuild_config(config, merged_attributes) {
                    rebuilt.push(Entry::Config(merged));
                }
            }
            Entry::MenuConfig(config) => {
                if let Some(merged) = rebuild_config(config, merged_attributes) {
                    rebuilt.push(Entry::MenuConfig(merged));
                }
            }
            Entry::Menu(mut menu) => {
                menu.entries = rebuild(menu.entries, merged_attributes);
                rebuilt.push(Entry::Menu(menu));
            }
            Entry::Choice(mut choice) => {
                choice.entries = rebuild(choice.entries, merged_attributes);
                rebuilt.push(Entry::Choice(choice));
            }
            // Already attached to the first actual definition, if any.
            Entry::ConfigDefault(_) => {}
            Entry::If(_if) => {
                unreachable!("if entries should have been eliminated in a previous pass")
            }
            other => rebuilt.push(other),
        }
    }
    rebuilt
}

/// A single definition passes through unchanged (identity), `depends on` included.
/// The first definition of a multiply defined symbol takes the full merged
/// attribute list; every later one yields `None` and is dropped.
fn rebuild_config(
    config: Config,
    merged_attributes: &mut HashMap<String, Option<Vec<Attribute>>>,
) -> Option<Config> {
    match merged_attributes.get_mut(&config.symbol) {
        None => Some(config),
        Some(merged) => merged.take().map(|attributes| Config {
            symbol: config.symbol,
            attributes,
        }),
    }
}

// Removes a partial definition's `depends on` attributes and ANDs their
// expression onto the `if` condition of every remaining attribute that can
// carry one.
pub fn distribute_depends(config: Config) -> Config {
    let mut dependencies: Vec<Expression> = Vec::new();
    let mut attributes = Vec::new();
    for attribute in config.attributes {
        match attribute {
            Attribute::DependsOn(dependency) => {
                // expand_depends_if already lowered `depends on X if Y`.
                assert!(dependency.r#if.is_none());
                dependencies.push(dependency.expression);
            }
            other => attributes.push(other),
        }
    }

    // combine_depends has already folded multiple `depends on` into one, but
    // AND-combining here keeps this pass correct on its own.
    let Some(dependency) = dependencies.into_iter().reduce(and_expressions) else {
        return Config {
            symbol: config.symbol,
            attributes,
        };
    };

    Config {
        symbol: config.symbol,
        attributes: attributes
            .into_iter()
            .map(|attribute| add_attribute_condition(attribute, &dependency))
            .collect(),
    }
}

/// AND `dependency` onto a single attribute's `if` condition, keeping the
/// attribute's existing condition first when it already has one.
fn add_attribute_condition(attribute: Attribute, dependency: &Expression) -> Attribute {
    match attribute {
        Attribute::Prompt(mut prompt) => {
            prompt.r#if = Some(match prompt.r#if {
                Some(existing) => and_expressions(existing, dependency.clone()),
                None => dependency.clone(),
            });
            Attribute::Prompt(prompt)
        }
        Attribute::Select(mut select) => {
            select.r#if = Some(match select.r#if {
                Some(existing) => and_expressions(existing, dependency.clone()),
                None => dependency.clone(),
            });
            Attribute::Select(select)
        }
        Attribute::Imply(mut imply) => {
            imply.r#if = Some(match imply.r#if {
                Some(existing) => and_expressions(existing, dependency.clone()),
                None => dependency.clone(),
            });
            Attribute::Imply(imply)
        }
        Attribute::Default(mut default) => {
            default.r#if = Some(match default.r#if {
                Some(existing) => and_expressions(existing, dependency.clone()),
                None => dependency.clone(),
            });
            Attribute::Default(default)
        }
        Attribute::Range(mut range) => {
            range.r#if = Some(match range.r#if {
                Some(existing) => and_expressions(existing, dependency.clone()),
                None => dependency.clone(),
            });
            Attribute::Range(range)
        }
        Attribute::Type(mut config_type) => {
            config_type.r#if = Some(match config_type.r#if {
                Some(existing) => and_expressions(existing, dependency.clone()),
                None => dependency.clone(),
            });
            Attribute::Type(config_type)
        }
        Attribute::Visible(visible) => Attribute::Visible(Some(match visible {
            Some(existing) => and_expressions(existing, dependency.clone()),
            None => dependency.clone(),
        })),
        Attribute::DependsOn(_) => unreachable!("depends on attributes were removed above"),
        // these attributes cannot carry an `if` condition.
        other @ (Attribute::Help(_)
        | Attribute::Modules
        | Attribute::Optional
        | Attribute::Requires(_)
        | Attribute::Option(_)
        | Attribute::Transitional) => other,
    }
}
