//! Guard configdefault attributes before the container passes flatten their scopes.

use std::collections::HashMap;

use nom_kconfig::{Attribute, Entry, attribute::Expression, entry::configdefault::ConfigDefault};

use crate::utils::and_terms::{and_expressions, combine_and_terms, into_and_terms, or_expressions};

#[derive(Clone, Copy)]
pub enum PartialDefinitions {
    Preserve,
    Merge,
}

#[derive(Default)]
struct Target<'a> {
    dependencies: Vec<Option<Expression>>,
    blocks: Vec<&'a mut ConfigDefault>,
}

pub fn visit_entries(mut entries: Vec<Entry>, definitions: PartialDefinitions) -> Vec<Entry> {
    // Trees without configdefault skip dependency collection.
    let mut targets = HashMap::new();
    find_targets(&entries, &mut targets);
    if targets.is_empty() {
        return entries;
    }

    Scope::default().visit(&mut entries, &mut targets, definitions);

    for Target {
        dependencies,
        blocks,
    } in targets.into_values()
    {
        if dependencies.len() == 1 || dependencies.iter().any(Option::is_none) {
            continue;
        }
        if let Some(condition) = dependencies.into_iter().flatten().reduce(or_expressions) {
            for block in blocks {
                guard(block, &condition);
            }
        }
    }
    entries
}

fn find_targets(entries: &[Entry], targets: &mut HashMap<String, Target>) {
    for entry in entries {
        match entry {
            Entry::ConfigDefault(block) => {
                targets.entry(block.symbol.clone()).or_default();
            }
            Entry::If(block) => find_targets(&block.entries, targets),
            Entry::Menu(menu) => find_targets(&menu.entries, targets),
            Entry::Choice(choice) => find_targets(&choice.entries, targets),
            _ => {}
        }
    }
}

/// Match the order used by distribute_if, distribute_menu and distribute_choice.
#[derive(Clone, Default)]
struct Scope<'a> {
    ifs: Vec<&'a Expression>,
    menus: Vec<&'a Expression>,
    choices: Vec<&'a Expression>,
}

impl<'a> Scope<'a> {
    fn conditions(&self) -> impl Iterator<Item = &'a Expression> {
        self.ifs
            .iter()
            .chain(&self.menus)
            .chain(&self.choices)
            .copied()
    }

    fn visit(
        &self,
        entries: &'a mut [Entry],
        targets: &mut HashMap<String, Target<'a>>,
        definitions: PartialDefinitions,
    ) {
        for entry in entries {
            match entry {
                Entry::If(block) => {
                    let mut inner = self.clone();
                    inner.ifs.push(&block.condition);
                    inner.visit(&mut block.entries, targets, definitions);
                }
                Entry::Menu(menu) => {
                    let mut inner = self.clone();
                    inner
                        .menus
                        .extend(menu.depends_on.iter().map(|dep| &dep.expression));
                    inner.menus.append(&mut inner.ifs);
                    inner.visit(&mut menu.entries, targets, definitions);
                }
                Entry::Choice(choice) => {
                    let mut inner = self.clone();
                    inner.choices.extend(dependencies(&choice.options));
                    inner.choices.append(&mut inner.ifs);
                    inner.visit(&mut choice.entries, targets, definitions);
                }
                Entry::ConfigDefault(block) => {
                    for condition in self.conditions() {
                        guard(block, condition);
                    }
                    if matches!(definitions, PartialDefinitions::Merge) {
                        targets
                            .get_mut(&block.symbol)
                            .expect("collected each configdefault target")
                            .blocks
                            .push(block);
                    }
                }
                Entry::Config(config) | Entry::MenuConfig(config)
                    if matches!(definitions, PartialDefinitions::Merge) =>
                {
                    if let Some(target) = targets.get_mut(&config.symbol) {
                        let terms = dependencies(&config.attributes)
                            .chain(self.conditions())
                            .cloned()
                            .flat_map(into_and_terms)
                            .collect();
                        target
                            .dependencies
                            .push(combine_and_terms(terms).map(Expression::Term));
                    }
                }
                _ => {}
            }
        }
    }
}

fn dependencies(attributes: &[Attribute]) -> impl Iterator<Item = &Expression> {
    attributes.iter().filter_map(|attr| match attr {
        Attribute::DependsOn(dep) => Some(&dep.expression),
        _ => None,
    })
}

/// A configdefault's conditions apply only to its defaults.
fn guard(block: &mut ConfigDefault, condition: &Expression) {
    for default in &mut block.default_attributes {
        default.r#if = Some(match default.r#if.take() {
            Some(existing) => and_expressions(existing, condition.clone()),
            None => condition.clone(),
        });
    }
}
