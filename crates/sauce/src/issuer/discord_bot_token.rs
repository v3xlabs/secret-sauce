//! A Discord bot token.
//!
//! No call of the Discord API makes the token of a bot, so the plugin explains how the Developer Portal gives one, and prints the install URL when the declaration has the permissions.
//! The steps are in "Building your first Discord Bot" and the URL is in "Bot authorization flow" of the Discord docs.

use crate::color::Brand;
use std::fmt::Write as _;

use sauce::format::{Name, Value};
use serde::Deserialize;

use super::{Declaration, DeclarationError, Description, Inputs, Plugin};

#[derive(Debug, thiserror::Error)]
enum SettingsError {
    #[error("{0}")]
    Shape(#[source] serde_json::Error),
    #[error(
        "it has application {0:?}; a Discord application ID is a number from 1 to 18446744073709551615, with no leading zero"
    )]
    Application(String),
    #[error("days is set, and Discord bot tokens do not expire")]
    Days,
    #[error("it has permissions = null; leave permissions out, or give a number")]
    NullPermissions,
}

pub struct DiscordBotToken;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// A string, because the ids are larger than what every JSON reader keeps.
    application: String,
    permissions: Option<u64>,
}

impl Plugin for DiscordBotToken {
    fn r#type(&self) -> &'static str {
        "discord-bot-token"
    }

    fn brand(&self) -> Brand {
        Brand {
            rgb: [88, 101, 242],
            index: 63,
        }
    }

    fn describe(
        &self,
        _name: &Name,
        declaration: &Declaration,
        _inputs: &Inputs<'_>,
    ) -> Result<Description, DeclarationError> {
        describe(declaration).map_err(DeclarationError::new)
    }

    fn inspect(&self, value: &Value) -> Result<(), &'static str> {
        inspect(value)
    }
}

fn describe(declaration: &Declaration) -> Result<Description, SettingsError> {
    let settings: Settings =
        serde_json::from_value(serde_json::Value::Object(declaration.settings.clone()))
            .map_err(SettingsError::Shape)?;
    if declaration
        .settings
        .get("permissions")
        .is_some_and(serde_json::Value::is_null)
    {
        return Err(SettingsError::NullPermissions);
    }
    let application = settings.application;
    if !application
        .parse::<u64>()
        .is_ok_and(|id| id != 0 && id.to_string() == application)
    {
        return Err(SettingsError::Application(application));
    }
    if declaration.days.is_some() {
        return Err(SettingsError::Days);
    }

    let mut steps = vec![
        format!(
            "Open https://discord.com/developers/applications/{application}/bot in the Developer Portal."
        ),
        String::from("If you have the current token, enter it and skip the reset."),
        String::from("Discord shows a token only when you reset it."),
        String::from("A reset ends the old token. A running bot fails until the next deploy."),
        String::from(
            "Under Token, choose Reset Token, and enter your two-factor code if Discord asks.",
        ),
        String::from("Copy the token."),
    ];
    if let Some(permissions) = settings.permissions {
        let mut url = String::from("https://discord.com/oauth2/authorize");
        write!(
            url,
            "?client_id={application}&scope=bot&permissions={permissions}"
        )
        .expect("a String takes any text");
        steps.push(format!("Add the bot to a server at {url}"));
    }
    Ok(Description {
        summary: format!("Discord bot token, application {application}, no expiry"),
        steps,
        longest: None,
    })
}

fn inspect(value: &Value) -> Result<(), &'static str> {
    if value.expose().iter().all(u8::is_ascii_graphic) {
        Ok(())
    } else {
        Err(
            "has a space, a control character or a character outside ASCII; paste the token without `Bot ` before it",
        )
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
    fn steps_name_the_application_and_the_install_url() {
        let declaration = declaration(serde_json::json!({
            "type": "discord-bot-token",
            "application": "1234567890123456789",
            "permissions": 2048
        }));

        let steps = describe(&declaration).unwrap().steps.join("\n");

        assert!(
            steps.contains("https://discord.com/developers/applications/1234567890123456789/bot ")
        );
        assert!(steps.contains("https://discord.com/oauth2/authorize?client_id=1234567890123456789&scope=bot&permissions=2048"));
    }

    #[test]
    fn no_install_url_without_permissions() {
        let declaration = declaration(serde_json::json!({
            "type": "discord-bot-token",
            "application": "1234567890123456789"
        }));

        assert!(
            !describe(&declaration)
                .unwrap()
                .steps
                .join("\n")
                .contains("oauth2/authorize")
        );
    }

    #[test]
    fn a_declaration_with_days_or_a_name_for_the_application_is_refused() {
        for json in [
            serde_json::json!({ "type": "discord-bot-token", "application": "123", "days": 90 }),
            serde_json::json!({ "type": "discord-bot-token", "application": "123", "permissions": null }),
            serde_json::json!({ "type": "discord-bot-token", "application": "teapot" }),
            serde_json::json!({ "type": "discord-bot-token", "application": "18446744073709551616" }),
            serde_json::json!({ "type": "discord-bot-token", "application": "0123" }),
            serde_json::json!({ "type": "discord-bot-token", "application": "0" }),
            serde_json::json!({ "type": "discord-bot-token" }),
        ] {
            assert!(describe(&declaration(json.clone())).is_err(), "{json}");
        }
    }

    #[test]
    fn a_copied_authorization_header_is_refused() {
        for (value, passes) in [
            ("abc.def.ghi", true),
            ("Bot abc.def.ghi", false),
            ("abc.def.ghi\n", false),
            ("abc.def\0ghi", false),
            ("abc.d\u{e9}f.ghi", false),
        ] {
            let result = inspect(&Value::from(value.as_bytes().to_vec()));

            assert_eq!(result.is_ok(), passes, "{value:?}");
        }
    }
}
