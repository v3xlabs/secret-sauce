//! No Discord API call makes a bot token.

use serde::Deserialize;

use crate::format::{Name, Value};
use crate::issuer::{Action, Brand, Declaration, DeclarationError, Description, Inputs, Plugin};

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
    /// A string: Discord ids exceed what JSON readers keep as numbers.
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
        Settings::try_from(declaration)
            .map(|settings| settings.description())
            .map_err(DeclarationError::new)
    }

    fn inspect(&self, value: &Value) -> Result<(), &'static str> {
        if value.expose().iter().all(u8::is_ascii_graphic) {
            Ok(())
        } else {
            Err(
                "has a space, a control character or a character outside ASCII; paste the token without `Bot ` before it",
            )
        }
    }

    fn requests(&self, _: Action) -> &'static [&'static str] {
        &[]
    }
}

impl TryFrom<&Declaration> for Settings {
    type Error = SettingsError;

    fn try_from(declaration: &Declaration) -> Result<Self, SettingsError> {
        let settings = Self::deserialize(&declaration.settings).map_err(SettingsError::Shape)?;
        if declaration
            .settings
            .get("permissions")
            .is_some_and(serde_json::Value::is_null)
        {
            return Err(SettingsError::NullPermissions);
        }
        if !settings
            .application
            .parse::<u64>()
            .is_ok_and(|id| id != 0 && id.to_string() == settings.application)
        {
            return Err(SettingsError::Application(settings.application));
        }
        if declaration.days.is_some() {
            return Err(SettingsError::Days);
        }
        Ok(settings)
    }
}

impl Settings {
    fn description(&self) -> Description {
        let application = &self.application;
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
        if let Some(permissions) = self.permissions {
            steps.push(format!(
                "Add the bot to a server at https://discord.com/oauth2/authorize?client_id={application}&scope=bot&permissions={permissions}"
            ));
        }
        Description {
            summary: format!("Discord bot token, application {application}, no expiry"),
            steps,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::format::Value;

    use super::{Declaration, DiscordBotToken, Plugin, Settings};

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

        let steps = Settings::try_from(&declaration)
            .unwrap()
            .description()
            .steps
            .join("\n");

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

        let steps = Settings::try_from(&declaration)
            .unwrap()
            .description()
            .steps
            .join("\n");

        assert!(!steps.contains("oauth2/authorize"));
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
            assert!(
                Settings::try_from(&declaration(json.clone())).is_err(),
                "{json}"
            );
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
            let result = DiscordBotToken.inspect(&Value::from(value.as_bytes().to_vec()));

            assert_eq!(result.is_ok(), passes, "{value:?}");
        }
    }
}
