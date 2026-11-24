//! A granular npm access token.
//!
//! No call of the npm API makes one without a login and a one-time password, so the plugin prints the `npm token create` line for the user to run.
//! The flags are in the `npm token` page of the npm CLI docs.

use crate::color::Brand;
use std::fmt::Write as _;

use sauce::format::{Name, Value};
use serde::Deserialize;

use super::{Declaration, DeclarationError, Description, Inputs, Plugin};

/// The longest lifetime that npm gives a token with write access, since the changes of 2025-09-29 to npm tokens.
const LONGEST_WRITE_DAYS: u16 = 90;

/// The registry that `npm token create` sends the password to.
///
/// npm takes the registry from its config, so a `registry` in an `.npmrc` would send the password there unless the line names it.
const REGISTRY: &str = "https://registry.npmjs.org/";

/// The words that npm reads as null in `--name` and `--packages`.
/// Quotes cannot prevent it, because the shell removes them before npm reads the word.
const READ_AS_NULL: &[&str] = &["null", "false"];

/// The flags that set each access option of `npm token create` that the declaration leaves out back to its default, so that an `.npmrc` cannot add it to the token.
///
/// `scopes` and `orgs` are not here, because no flag clears them: `--scopes=null` and `--scopes=` reach the registry as `[null]` and `[""]`, checked with npm 11.19.1 against a local stub.
const DEFAULT_ACCESS: &str =
    "--packages-all=false --orgs-permission=null --cidr=null --bypass-2fa=false";

/// The most packages that a granular token reaches.
///
/// npm gives a token up to 50 packages, 50 scopes, or 50 packages and scopes together, as "About granular access tokens" says at <https://docs.npmjs.com/about-access-tokens/#about-granular-access-tokens>.
/// The line has packages only, and a scoped package counts as one, so the limit is the whole 50.
/// A longer list sends the user to a prompt that cannot make the token.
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

/// The settings of the plugin in the declaration.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// The packages that the token reaches, as `--packages` takes them.
    packages: Vec<String>,
    permission: Permission,
}

/// The values of `--packages-and-scopes-permission` that make a token with access.
#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Permission {
    ReadOnly,
    ReadWrite,
}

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
        describe(name, declaration).map_err(DeclarationError::new)
    }

    fn inspect(&self, value: &Value) -> Result<(), &'static str> {
        inspect(value)
    }
}

fn describe(name: &Name, declaration: &Declaration) -> Result<Description, SettingsError> {
    let settings: Settings =
        serde_json::from_value(serde_json::Value::Object(declaration.settings.clone()))
            .map_err(SettingsError::Shape)?;
    let days = declaration.days.ok_or(SettingsError::NoDays)?.get();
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
        .find(|package| READ_AS_NULL.contains(&package.as_str()))
    {
        return Err(SettingsError::NullPackage(package.clone()));
    }
    if let Some(package) = settings
        .packages
        .iter()
        .find(|package| !is_package(package))
    {
        return Err(SettingsError::Package(package.clone()));
    }
    if settings.permission == Permission::ReadWrite && days > LONGEST_WRITE_DAYS {
        return Err(SettingsError::WriteDays(days));
    }

    let mut line = format!("npm token create --registry={REGISTRY} --name {name}");
    for package in &settings.packages {
        write!(line, " --packages {package}").expect("a String takes any text");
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
        longest: None,
    })
}

fn inspect(value: &Value) -> Result<(), &'static str> {
    match value.expose().strip_prefix(PREFIX.as_bytes()) {
        Some(rest) if !rest.is_empty() && rest.iter().all(u8::is_ascii_alphanumeric) => Ok(()),
        _ => Err("is not a granular npm token; it starts with npm_"),
    }
}

/// Whether `name` is a package name, bare or in a scope, that the printed line can carry with no quoting.
fn is_package(name: &str) -> bool {
    let word = |word: &str| {
        word.as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            && word
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
    };
    match name.strip_prefix('@') {
        Some(scoped) => scoped
            .split_once('/')
            .is_some_and(|(scope, package)| word(scope) && word(package)),
        None => word(name),
    }
}

#[cfg(test)]
mod tests {
    use sauce::format::Value;

    use super::{Declaration, describe, inspect};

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

        let description = describe(&"npm/publish".parse().unwrap(), &declaration).unwrap();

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

            let result = describe(&"npm/publish".parse().unwrap(), &declaration(json));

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

            let result = describe(&"npm/read".parse().unwrap(), &declaration(json));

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

            let package = describe(&"npm/read".parse().unwrap(), &with(word));
            let name = describe(&word.parse().unwrap(), &with("left-pad"));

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

            let result = describe(&"npm/read".parse().unwrap(), &declaration);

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
            let result = inspect(&Value::from(value.as_bytes().to_vec()));

            assert_eq!(result.is_ok(), passes, "{value}");
        }
    }
}
