use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use crate::format::{Name, NameError};

use super::{DeclarationError, Input, Inputs, printable};
use crate::manifest::Secret;

#[derive(Debug, thiserror::Error)]
pub enum IssuerError {
    #[error("secret {name} has the issuer type {found:?}; sauce has no plugin for that type")]
    Type { name: Name, found: String },
    #[error("{name}: {source}")]
    Declaration {
        name: Name,
        plugin: &'static str,
        #[source]
        source: DeclarationError,
    },
    #[error("{name} refers to {target:?} in issuer.{key}; {source}")]
    Name {
        name: Name,
        key: String,
        target: String,
        #[source]
        source: NameError,
    },
    #[error("{name} refers to {target} in issuer.{key}; no machine declares {target}")]
    Undeclared {
        name: Name,
        key: String,
        target: Name,
    },
    #[error(
        "{name} refers to {target} in issuer.{key}; the {plugin} plugin does not read a secret at {key}"
    )]
    Unread {
        name: Name,
        key: String,
        target: Name,
        plugin: &'static str,
    },
    #[error("{0}; no secret in this loop can be set first")]
    Cycle(Loop),
    #[error(
        "secret {name} holds at most {bound} bytes; a {plugin} token that the provider makes can be {longest} bytes; raise its maxLength"
    )]
    Bound {
        name: Name,
        plugin: &'static str,
        bound: usize,
        longest: usize,
    },
}

#[derive(Debug)]
pub struct Loop(Vec<Name>);

impl fmt::Display for Loop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0[0].as_str())?;
        for (index, name) in self.0.iter().enumerate().skip(1) {
            f.write_str(if index == 1 {
                " needs "
            } else {
                ", which needs "
            })?;
            f.write_str(name.as_str())?;
        }
        Ok(())
    }
}

pub fn resolve(
    secrets: &BTreeMap<Name, Secret<'_>>,
    partial: bool,
) -> Result<Vec<(Name, Vec<Input>)>, IssuerError> {
    let mut needs = BTreeMap::new();
    let mut inputs = BTreeMap::new();
    for (name, secret) in secrets {
        let mut own = BTreeSet::new();
        let mut found = Vec::new();
        if let Some(declaration) = &secret.definition.issuer {
            let plugin = super::find(&declaration.r#type).ok_or_else(|| IssuerError::Type {
                name: name.clone(),
                found: declaration.r#type.clone(),
            })?;
            for reference in declaration.references() {
                let target =
                    reference
                        .secret
                        .parse::<Name>()
                        .map_err(|source| IssuerError::Name {
                            name: name.clone(),
                            key: printable(&reference.key),
                            target: reference.secret.to_owned(),
                            source,
                        })?;
                let declared = secrets.get_key_value(&target).map(|(target, _)| target);
                if declared.is_none() && !partial {
                    return Err(IssuerError::Undeclared {
                        name: name.clone(),
                        key: printable(&reference.key),
                        target,
                    });
                }
                let Some(read) = plugin.reads().iter().find(|read| read.key == reference.key)
                else {
                    return Err(IssuerError::Unread {
                        name: name.clone(),
                        key: printable(&reference.key),
                        target,
                        plugin: plugin.r#type(),
                    });
                };
                if let Some(declared) = declared {
                    own.insert(declared);
                    found.push(Input {
                        key: read,
                        secret: declared.clone(),
                    });
                }
            }
            plugin
                .describe(name, declaration, &Inputs::default())
                .map_err(|source| IssuerError::Declaration {
                    name: name.clone(),
                    plugin: plugin.r#type(),
                    source,
                })?;
            if let Some(bound) = secret.definition.max_length
                && let Some(longest) = plugin.longest().filter(|longest| *longest > bound)
            {
                return Err(IssuerError::Bound {
                    name: name.clone(),
                    plugin: plugin.r#type(),
                    bound,
                    longest,
                });
            }
        }
        needs.insert(name, own);
        inputs.insert(name, found);
    }
    let order = sort(&needs).map_err(IssuerError::Cycle)?;
    Ok(order
        .into_iter()
        .map(|name| {
            let found = inputs.remove(name).expect("every secret has its inputs");
            (name.clone(), found)
        })
        .collect())
}

#[must_use]
pub fn order<'a>(secrets: &'a BTreeMap<Name, Secret<'_>>) -> Vec<&'a Name> {
    let mut names: Vec<&Name> = secrets.keys().collect();
    names.sort_by_key(|name| secrets[*name].rank);
    names
}

fn sort<'a>(needs: &BTreeMap<&'a Name, BTreeSet<&'a Name>>) -> Result<Vec<&'a Name>, Loop> {
    let mut waiting: BTreeMap<&Name, usize> = needs
        .iter()
        .map(|(name, targets)| (*name, targets.len()))
        .collect();
    let mut needed_by: BTreeMap<&Name, Vec<&Name>> = BTreeMap::new();
    for (name, targets) in needs {
        for target in targets {
            needed_by.entry(target).or_default().push(name);
        }
    }
    let mut ready: BTreeSet<&Name> = waiting
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(name, _)| *name)
        .collect();
    let mut order = Vec::with_capacity(needs.len());
    while let Some(name) = ready.pop_first() {
        order.push(name);
        for dependent in needed_by.get(name).into_iter().flatten() {
            let count = waiting
                .get_mut(dependent)
                .expect("a secret that needs another is in `needs`");
            *count -= 1;
            if *count == 0 {
                ready.insert(dependent);
            }
        }
    }
    if order.len() == needs.len() {
        return Ok(order);
    }
    let left = |name: &Name| waiting[name] > 0;
    let mut path = vec![
        *waiting
            .keys()
            .find(|name| left(name))
            .expect("a secret is left when the order is short"),
    ];
    loop {
        let last = path[path.len() - 1];
        let next = *needs[last]
            .iter()
            .find(|name| left(name))
            .expect("a secret left needs a secret left");
        if let Some(start) = path.iter().position(|name| *name == next) {
            return Err(Loop(
                path[start..]
                    .iter()
                    .chain([&next])
                    .map(|name| (*name).clone())
                    .collect(),
            ));
        }
        path.push(next);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use crate::format::Name;

    use super::{IssuerError, Loop, sort};
    use crate::manifest::{Machines, RuleError};

    fn names(text: &[&str]) -> Vec<Name> {
        text.iter().map(|name| name.parse().unwrap()).collect()
    }

    fn sorted(secrets: &[&str], edges: &[(&str, &str)]) -> Result<Vec<String>, Loop> {
        let secrets = names(secrets);
        let find = |name: &str| {
            secrets
                .iter()
                .find(|secret| secret.as_str() == name)
                .unwrap()
        };
        let mut needs: BTreeMap<&Name, BTreeSet<&Name>> =
            secrets.iter().map(|name| (name, BTreeSet::new())).collect();
        for (name, target) in edges {
            needs.get_mut(find(name)).unwrap().insert(find(target));
        }
        sort(&needs).map(|order| order.iter().map(ToString::to_string).collect())
    }

    #[test]
    fn a_chain_comes_in_the_order_it_needs() {
        let order = sorted(
            &["a/token", "m/admin", "m/url"],
            &[("a/token", "m/admin"), ("m/admin", "m/url")],
        );

        assert_eq!(order.unwrap(), ["m/url", "m/admin", "a/token"]);
    }

    #[test]
    fn a_shared_secret_comes_once_before_both() {
        let order = sorted(
            &["a", "b", "c", "url"],
            &[("b", "url"), ("c", "url"), ("a", "b"), ("a", "c")],
        );

        assert_eq!(order.unwrap(), ["url", "b", "c", "a"]);
    }

    #[test]
    fn a_loop_names_its_secrets() {
        let error = sorted(
            &["first", "m/admin", "m/url", "token"],
            &[
                ("token", "m/admin"),
                ("m/admin", "m/url"),
                ("m/url", "token"),
                ("first", "token"),
            ],
        )
        .unwrap_err();

        assert_eq!(error.0, names(&["token", "m/admin", "m/url", "token"]));
    }

    fn machines(reference: &str) -> Machines {
        serde_json::from_value(serde_json::json!({
            "notes": {
                "recipient": "age1notes",
                "adminRecipients": { "age": ["age1admin"], "pgp": [] },
                "read": [],
                "secrets": {
                    "github/url": { "file": "secrets/url.sauce.yaml" },
                    "github/pat": {
                        "file": "secrets/pat.sauce.yaml",
                        "issuer": { "type": "github-pat", "days": 30, "account": { "secret": reference } }
                    }
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn a_reference_to_no_declared_secret_stops() {
        let error = machines("github/owner").secrets().unwrap_err();

        assert!(
            matches!(
                &error,
                RuleError::Issuer(IssuerError::Undeclared { name, key, target })
                    if name.as_str() == "github/pat"
                        && key == "account"
                        && target.as_str() == "github/owner"
            ),
            "{error:?}"
        );
    }

    #[test]
    fn a_reference_at_a_key_that_the_plugin_does_not_read_stops() {
        let error = machines("github/url").secrets().unwrap_err();

        assert!(
            matches!(
                &error,
                RuleError::Issuer(IssuerError::Unread { name, key, target, plugin: "github-pat" })
                    if name.as_str() == "github/pat"
                        && key == "account"
                        && target.as_str() == "github/url"
            ),
            "{error:?}"
        );
    }
}
