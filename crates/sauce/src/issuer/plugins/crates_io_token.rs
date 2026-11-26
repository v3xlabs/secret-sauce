//! No crates.io API call makes a token.

use std::{borrow::Borrow, num::NonZero};

use serde::Deserialize;

use crate::format::{Name, Value};
use crate::issuer::{Action, Brand, Declaration, DeclarationError, Description, Inputs, Plugin};

const NEW_TOKEN: &str = "https://crates.io/settings/tokens/new";

/// The Expiration list offers only these lifetimes.
const LISTED_DAYS: [u16; 5] = [7, 30, 60, 90, 365];

/// Scopes the crates.io token page offers.
const SCOPES: [&str; 6] = [
    "change-owners",
    "crate-owner-invitations",
    "publish-new",
    "publish-update",
    "trusted-publishing",
    "yank",
];

const PREFIX: &str = "cio";

const SECRET_LENGTH: usize = 32;

/// crates.io's maximum token name length.
const LONGEST_CRATE: usize = 64;

#[derive(Debug, thiserror::Error)]
enum SettingsError {
    #[error("{0}")]
    Shape(#[source] serde_json::Error),
    #[error("it has no scopes; a crates.io token needs at least one")]
    NoScopes,
    #[error("it has the scope {0:?}; crates.io offers {scopes}", scopes = SCOPES.join(", "))]
    Scope(String),
    #[error(
        "it has the crate {0:?}; a crate pattern is `*`, or a crate name of at most {LONGEST_CRATE} letters, digits, `-` and `_` that starts with a letter, with an optional `*` at the end"
    )]
    Crate(String),
}

pub struct CratesIoToken;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    crates: Option<Vec<CratePattern>>,
    scopes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct CratePattern(String);

impl Borrow<str> for CratePattern {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl CratePattern {
    /// crates.io's name rules, stricter than its token page.
    fn is_valid(&self) -> bool {
        let pattern = self.0.as_str();
        if pattern == "*" {
            return true;
        }
        let name = pattern.strip_suffix('*').unwrap_or(pattern);
        name.len() <= LONGEST_CRATE
            && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
    }
}

impl TryFrom<&Declaration> for Settings {
    type Error = SettingsError;

    fn try_from(declaration: &Declaration) -> Result<Self, SettingsError> {
        let settings = Self::deserialize(&declaration.settings).map_err(SettingsError::Shape)?;
        if settings.scopes.is_empty() {
            return Err(SettingsError::NoScopes);
        }
        if let Some(scope) = settings
            .scopes
            .iter()
            .find(|scope| !SCOPES.contains(&scope.as_str()))
        {
            return Err(SettingsError::Scope(scope.clone()));
        }
        if let Some(pattern) = settings
            .crates
            .iter()
            .flatten()
            .find(|pattern| !pattern.is_valid())
        {
            return Err(SettingsError::Crate(pattern.0.clone()));
        }
        Ok(settings)
    }
}

impl Plugin for CratesIoToken {
    fn r#type(&self) -> &'static str {
        "crates-io-token"
    }

    fn brand(&self) -> Brand {
        Brand {
            rgb: [139, 90, 43],
            index: 94,
        }
    }

    fn describe(
        &self,
        name: &Name,
        declaration: &Declaration,
        _inputs: &Inputs<'_>,
    ) -> Result<Description, DeclarationError> {
        let settings = Settings::try_from(declaration).map_err(DeclarationError::new)?;
        let crates = settings.crates.filter(|crates| !crates.is_empty());

        let scopes = settings.scopes.join(", ");
        let mut steps = vec![format!("Open {NEW_TOKEN}"), format!("Set Name to {name}.")];
        steps.push(match declaration.days.map(NonZero::get) {
            None => String::from("Set Expiration to No expiration."),
            Some(days) if LISTED_DAYS.contains(&days) => format!("Set Expiration to {days} days."),
            Some(days) => {
                format!("Set Expiration to Custom, and pick the date {days} days from today.")
            }
        });
        steps.push(format!("Under Scopes, tick {scopes}."));
        if let Some(crates) = &crates {
            steps.push(format!(
                "Under Crates, choose Add pattern for each of {}.",
                crates.join(", ")
            ));
        }
        steps.push(String::from("Choose Generate Token and copy the token."));

        let reach = crates.map_or_else(|| String::from("every crate"), |crates| crates.join(", "));
        let life = declaration
            .days
            .map_or_else(|| String::from("no expiry"), |days| format!("{days} days"));
        Ok(Description {
            summary: format!("crates.io token, {reach}, {scopes}, {life}"),
            steps,
        })
    }

    fn inspect(&self, value: &Value) -> Result<(), &'static str> {
        match value.expose().strip_prefix(PREFIX.as_bytes()) {
            Some(rest)
                if rest.len() == SECRET_LENGTH && rest.iter().all(u8::is_ascii_alphanumeric) =>
            {
                Ok(())
            }
            _ => Err("is not a crates.io token; it is cio and 32 letters or digits"),
        }
    }

    fn requests(&self, _: Action) -> &'static [&'static str] {
        &[]
    }
}

#[cfg(test)]
mod tests {
    use crate::format::Value;

    use super::{CratesIoToken, Declaration, Inputs, Plugin as _};

    fn declaration(json: serde_json::Value) -> Declaration {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn steps_fill_every_declared_field() {
        let declaration = declaration(serde_json::json!({
            "type": "crates-io-token",
            "crates": ["sauce", "sauce-*"],
            "scopes": ["publish-update", "yank"],
            "days": 90
        }));

        let description = CratesIoToken
            .describe(
                &"crates/publish".parse().unwrap(),
                &declaration,
                &Inputs::default(),
            )
            .unwrap();

        let steps = &description.steps;
        assert!(steps[0].contains("https://crates.io/settings/tokens/new"));
        for choice in [
            "crates/publish",
            "90 days",
            "publish-update, yank",
            "sauce, sauce-*",
        ] {
            assert!(steps.iter().any(|step| step.contains(choice)), "{choice}");
        }
    }

    #[test]
    fn a_lifetime_outside_the_list_needs_the_custom_date() {
        for (days, step) in [
            (Some(365), "Set Expiration to 365 days."),
            (
                Some(100),
                "Set Expiration to Custom, and pick the date 100 days from today.",
            ),
            (None, "Set Expiration to No expiration."),
        ] {
            let mut json = serde_json::json!({ "type": "crates-io-token", "scopes": ["yank"] });
            if let Some(days) = days {
                json["days"] = days.into();
            }

            let description = CratesIoToken
                .describe(
                    &"crates/yank".parse().unwrap(),
                    &declaration(json),
                    &Inputs::default(),
                )
                .unwrap();

            assert_eq!(description.steps[2], step);
        }
    }

    #[test]
    fn a_declaration_that_the_token_page_refuses_is_refused() {
        for (scopes, crates, refused) in [
            (vec!["yank"], vec!["*"], false),
            (vec![], vec!["sauce"], true),
            (vec!["publish_update"], vec!["sauce"], true),
            (vec!["publish-updates"], vec!["sauce"], true),
            (vec!["yank", "trusted-publishing"], vec!["sauce"], false),
            (vec!["yank"], vec!["_sauce"], true),
            (vec!["yank"], vec!["1sauce*"], true),
            (vec!["yank"], vec!["sauce**"], true),
            (vec!["yank"], vec!["sauce*"], false),
            (vec!["yank"], vec!["sau*ce"], true),
        ] {
            let json = serde_json::json!({
                "type": "crates-io-token",
                "scopes": scopes,
                "crates": crates
            });

            let result = CratesIoToken.describe(
                &"crates/yank".parse().unwrap(),
                &declaration(json),
                &Inputs::default(),
            );

            assert_eq!(result.is_err(), refused, "{scopes:?} {crates:?}");
        }
    }

    #[test]
    fn a_crate_pattern_is_at_most_64_characters_before_its_wildcard() {
        for (length, wildcard, refused) in [
            (64, "", false),
            (64, "*", false),
            (65, "", true),
            (65, "*", true),
        ] {
            let json = serde_json::json!({
                "type": "crates-io-token",
                "scopes": ["yank"],
                "crates": [format!("{}{wildcard}", "a".repeat(length))]
            });

            let result = CratesIoToken.describe(
                &"crates/yank".parse().unwrap(),
                &declaration(json),
                &Inputs::default(),
            );

            assert_eq!(result.is_err(), refused, "{length} {wildcard}");
        }
    }

    #[test]
    fn only_cio_and_32_letters_or_digits_pass() {
        for (value, passes) in [
            (concat!("cio", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"), true),
            (concat!("cio", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456"), false),
            (concat!("cio", "AbCdEfGhIjKlMnOpQrStUvWxYz01234"), false),
            ("cio", false),
            (concat!("cio", "AbCdEfGhIjKlMnOpQrStUvWxYz01234_"), false),
            ("ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345", false),
        ] {
            let result = CratesIoToken.inspect(&Value::from(value.as_bytes().to_vec()));

            assert_eq!(result.is_ok(), passes, "{value}");
        }
    }
}
