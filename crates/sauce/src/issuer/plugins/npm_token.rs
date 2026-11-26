//! No npm API call makes a token without a login and a one-time password.

use std::{borrow::Borrow, fmt::Write as _, num::NonZeroU16};

use serde::Deserialize;

use crate::format::{Name, Value};
use crate::issuer::{Action, Brand, Declaration, DeclarationError, Description, Inputs, Plugin};

/// npm's cap on write access since its token changes of 2025-09-29.
const LONGEST_WRITE_DAYS: u16 = 90;

/// Named in the line, because a `registry` in an `.npmrc` would get the password.
const REGISTRY: &str = "https://registry.npmjs.org/";

/// npm reads `--name` and `--packages` as null even when quoted.
const READ_AS_NULL: &[&str] = &["null", "false"];

/// No flag resets `scopes` or `orgs`: npm sends `--scopes=null` and `--scopes=` as a literal null or empty entry.
const DEFAULT_ACCESS: &str =
    "--packages-all=false --orgs-permission=null --cidr=null --bypass-2fa=false";

/// npm allows 50 entries in total in a granular token list.
const MOST_PACKAGES: usize = 50;

const PREFIX: &str = "npm_";

#[derive(Debug, thiserror::Error)]
enum SettingsError {
    #[error("{0}")]
    Shape(#[source] serde_json::Error),
    #[error("it has no days; set days to at most {LONGEST_WRITE_DAYS} for write access")]
    NoDays,
    #[error("it has no packages; a token with no packages can reach every package")]
    NoPackages,
    #[error("it has the package {0:?}; npm reads that word as null, even in quotes")]
    NullPackage(String),
    #[error("its secret is named {0}; npm reads that token name as null, even in quotes")]
    NullName(String),
    #[error("it has {0} packages; npm gives a token at most {MOST_PACKAGES}")]
    TooManyPackages(usize),
    #[error(
        "it has the package {0:?}; an npm package is a name of `a-z`, `0-9`, `-`, `.`, `_` and `~`, with a scope `@scope/` before it"
    )]
    Package(String),
    #[error(
        "days = {0} is out of range; npm gives write access for at most {LONGEST_WRITE_DAYS} days"
    )]
    WriteDays(u16),
}

pub struct NpmToken;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    packages: Vec<PackageName>,
    permission: Permission,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Permission {
    ReadOnly,
    ReadWrite,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct PackageName(String);

impl Permission {
    fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::ReadWrite => "read-write",
        }
    }

    fn verb(self) -> &'static str {
        match self {
            Self::ReadOnly => "read",
            Self::ReadWrite => "read and write",
        }
    }
}

impl Borrow<str> for PackageName {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl PackageName {
    fn is_valid(&self) -> bool {
        let word = |word: &str| {
            word.as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
        };
        let name = self.0.as_str();
        match name.strip_prefix('@') {
            Some(scoped) => scoped
                .split_once('/')
                .is_some_and(|(scope, package)| word(scope) && word(package)),
            None => word(name),
        }
    }
}

impl Settings {
    fn checked(
        name: &Name,
        declaration: &Declaration,
    ) -> Result<(Self, NonZeroU16), SettingsError> {
        let settings = Self::deserialize(&declaration.settings).map_err(SettingsError::Shape)?;
        let days = declaration.days.ok_or(SettingsError::NoDays)?;
        if READ_AS_NULL.contains(&name.as_str()) {
            return Err(SettingsError::NullName(name.to_string()));
        }
        if settings.packages.is_empty() {
            return Err(SettingsError::NoPackages);
        }
        if settings.packages.len() > MOST_PACKAGES {
            return Err(SettingsError::TooManyPackages(settings.packages.len()));
        }
        if let Some(package) = settings
            .packages
            .iter()
            .find(|package| READ_AS_NULL.contains(&package.0.as_str()))
        {
            return Err(SettingsError::NullPackage(package.0.clone()));
        }
        if let Some(package) = settings.packages.iter().find(|package| !package.is_valid()) {
            return Err(SettingsError::Package(package.0.clone()));
        }
        if settings.permission == Permission::ReadWrite && days.get() > LONGEST_WRITE_DAYS {
            return Err(SettingsError::WriteDays(days.get()));
        }
        Ok((settings, days))
    }
}

impl Plugin for NpmToken {
    fn r#type(&self) -> &'static str {
        "npm-token"
    }

    fn brand(&self) -> Brand {
        Brand {
            rgb: [203, 56, 55],
            index: 167,
        }
    }

    fn describe(
        &self,
        name: &Name,
        declaration: &Declaration,
        _inputs: &Inputs<'_>,
    ) -> Result<Description, DeclarationError> {
        let (settings, days) =
            Settings::checked(name, declaration).map_err(DeclarationError::new)?;

        let mut line = format!("npm token create --registry={REGISTRY} --name {name}");
        for package in &settings.packages {
            write!(line, " --packages {}", package.0).expect("a String takes any text");
        }
        write!(
            line,
            " --packages-and-scopes-permission {} --expires {days} {DEFAULT_ACCESS}",
            settings.permission.as_str()
        )
        .expect("a String takes any text");

        Ok(Description {
            summary: format!(
                "granular npm token, {} {}, {days} days",
                settings.permission.verb(),
                settings.packages.join(", ")
            ),
            steps: vec![
                format!(
                    "Log in with npm login --registry={REGISTRY}, if npm is not logged in there yet."
                ),
                String::from(
                    "Open a folder with no .npmrc. Check that your ~/.npmrc sets no scopes or orgs: npm sends them with the packages, and no flag clears them.",
                ),
                format!("Run {line}"),
                String::from(
                    "Enter your password at the prompt, complete npm's two-factor challenge, then copy the token.",
                ),
            ],
        })
    }

    fn inspect(&self, value: &Value) -> Result<(), &'static str> {
        match value.expose().strip_prefix(PREFIX.as_bytes()) {
            Some(rest) if !rest.is_empty() && rest.iter().all(u8::is_ascii_alphanumeric) => Ok(()),
            _ => Err("is not a granular npm token; it starts with npm_"),
        }
    }

    fn requests(&self, _: Action) -> &'static [&'static str] {
        &[]
    }
}

#[cfg(test)]
mod tests {
    use crate::format::Value;

    use super::{Declaration, Inputs, NpmToken, Plugin as _};

    fn declaration(json: serde_json::Value) -> Declaration {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn line_has_every_declared_field() {
        let declaration = declaration(serde_json::json!({
            "type": "npm-token",
            "packages": ["@v3xlabs/sauce", "left-pad"],
            "permission": "read-write",
            "days": 90
        }));

        let description = NpmToken
            .describe(
                &"npm/publish".parse().unwrap(),
                &declaration,
                &Inputs::default(),
            )
            .unwrap();

        assert!(description.steps[0].contains("npm login --registry=https://registry.npmjs.org/"));
        assert_eq!(
            description.steps[2],
            "Run npm token create --registry=https://registry.npmjs.org/ --name npm/publish --packages @v3xlabs/sauce --packages left-pad --packages-and-scopes-permission read-write --expires 90 --packages-all=false --orgs-permission=null --cidr=null --bypass-2fa=false"
        );
    }

    #[test]
    fn only_a_token_with_write_access_is_limited_to_90_days() {
        for (permission, days, refused) in [
            ("read-write", 90, false),
            ("read-write", 91, true),
            ("read-only", 365, false),
        ] {
            let json = serde_json::json!({
                "type": "npm-token",
                "packages": ["left-pad"],
                "permission": permission,
                "days": days
            });

            let result = NpmToken.describe(
                &"npm/publish".parse().unwrap(),
                &declaration(json),
                &Inputs::default(),
            );

            assert_eq!(result.is_err(), refused, "{permission} {days}");
        }
    }

    #[test]
    fn packages_that_a_shell_would_read_are_refused() {
        for (package, refused) in [
            ("@v3xlabs/sauce", false),
            ("left-pad", false),
            ("@scope", true),
            ("--packages-all", true),
            ("a;rm", true),
            ("$HOME", true),
        ] {
            let json = serde_json::json!({
                "type": "npm-token",
                "packages": [package],
                "permission": "read-only",
                "days": 30
            });

            let result = NpmToken.describe(
                &"npm/read".parse().unwrap(),
                &declaration(json),
                &Inputs::default(),
            );

            assert_eq!(result.is_err(), refused, "{package}");
        }
    }

    #[test]
    fn words_that_npm_reads_as_null_are_refused_as_package_and_name() {
        for (word, refused) in [
            ("null", true),
            ("false", true),
            ("true", false),
            ("nullable", false),
        ] {
            let with = |packages: &str| {
                declaration(serde_json::json!({
                    "type": "npm-token",
                    "packages": [packages],
                    "permission": "read-only",
                    "days": 30
                }))
            };

            let package = NpmToken.describe(
                &"npm/read".parse().unwrap(),
                &with(word),
                &Inputs::default(),
            );
            let name = NpmToken.describe(
                &word.parse().unwrap(),
                &with("left-pad"),
                &Inputs::default(),
            );

            assert_eq!(package.is_err(), refused, "package {word}");
            assert_eq!(name.is_err(), refused, "name {word}");
        }
    }

    #[test]
    fn a_token_takes_at_most_50_packages() {
        for (count, refused) in [(50, false), (51, true)] {
            let packages: Vec<String> = (0..count)
                .map(|number| format!("package-{number}"))
                .collect();
            let declaration = declaration(serde_json::json!({
                "type": "npm-token",
                "packages": packages,
                "permission": "read-only",
                "days": 30
            }));

            let result = NpmToken.describe(
                &"npm/read".parse().unwrap(),
                &declaration,
                &Inputs::default(),
            );

            assert_eq!(result.is_err(), refused, "{count} packages");
        }
    }

    #[test]
    fn only_a_granular_token_passes() {
        for (value, passes) in [
            ("npm_abcDEF0123456789", true),
            ("npm_", false),
            ("npm_abc def", false),
            ("11111111-2222-3333-4444-555555555555", false),
        ] {
            let result = NpmToken.inspect(&Value::from(value.as_bytes().to_vec()));

            assert_eq!(result.is_ok(), passes, "{value}");
        }
    }
}
