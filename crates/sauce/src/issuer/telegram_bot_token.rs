//! A Telegram bot token.
//!
//! No call of the Bot API makes the token of an ordinary bot, so the plugin explains how `@BotFather` gives one.
//! The commands are in "Creating a new bot" and "Generating an authentication token" of the Telegram bot features page, where `/token` generates a new token.

use crate::color::Brand;
use sauce::format::{Name, Value};

use super::{Declaration, DeclarationError, Description, Inputs, Plugin};

/// The longest token that the Bot API server takes, from `ClientManager::send` in telegram-bot-api.
/// It answers 401 to a longer one before it looks for the bot.
const LONGEST_TOKEN: usize = 80;

/// The bot id that the Bot API server takes is below 2^54, from `ClientManager::send` in telegram-bot-api.
const ABOVE_LARGEST_ID: u64 = 1 << 54;

pub struct TelegramBotToken;

#[derive(Debug, thiserror::Error)]
enum SettingsError {
    #[error("it has the key {0:?}; the telegram-bot-token plugin takes no keys")]
    Key(String),
    #[error("days is set, and Telegram bot tokens do not expire")]
    Days,
}

impl Plugin for TelegramBotToken {
    fn r#type(&self) -> &'static str {
        "telegram-bot-token"
    }

    fn brand(&self) -> Brand {
        Brand {
            rgb: [34, 158, 217],
            index: 33,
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
    if let Some(key) = declaration.settings.keys().next() {
        return Err(SettingsError::Key(key.clone()));
    }
    if declaration.days.is_some() {
        return Err(SettingsError::Days);
    }

    Ok(Description {
        summary: String::from("Telegram bot token, no expiry"),
        steps: vec![
            String::from("Open a chat with @BotFather at https://t.me/BotFather."),
            String::from(
                "To use the token that the bot has now, send /mybots, pick the bot, and choose API Token.",
            ),
            String::from(
                "To make a new bot, send /newbot and answer with its name and its username.",
            ),
            String::from(
                "Replacing the token of an existing bot ends the old token. A running bot fails until the next deploy.",
            ),
            String::from("To replace it, send /token and pick the bot."),
            String::from("Copy the token that BotFather shows."),
        ],
        longest: None,
    })
}

fn inspect(value: &Value) -> Result<(), &'static str> {
    let shaped = std::str::from_utf8(value.expose())
        .ok()
        .filter(|text| text.len() <= LONGEST_TOKEN && !text.starts_with('0'))
        .and_then(|text| text.split_once(':'))
        .is_some_and(|(id, secret)| {
            id.bytes().all(|byte| byte.is_ascii_digit())
                && id.parse::<u64>().is_ok_and(|id| id < ABOVE_LARGEST_ID)
                && !secret.is_empty()
                && secret
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        });
    if shaped {
        Ok(())
    } else {
        Err(
            "is not a Telegram bot token; it is the ID of the bot, a colon and a secret, in at most 80 bytes",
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
    fn a_token_that_does_not_expire_takes_no_days_and_no_other_key() {
        for json in [
            serde_json::json!({ "type": "telegram-bot-token", "days": 90 }),
            serde_json::json!({ "type": "telegram-bot-token", "username": "teapot_bot" }),
        ] {
            assert!(describe(&declaration(json.clone())).is_err(), "{json}");
        }
    }

    #[test]
    fn only_an_id_a_colon_and_a_secret_pass() {
        for (value, passes) in [
            ("123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw", true),
            ("123456789:", false),
            (":AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw", false),
            ("12x456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw", false),
            ("123456789:AAHdq cvCH1vGWJxfSeofSAs0K5PALDsaw", false),
            ("AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw", false),
            ("0:abc", false),
            ("0123456789:abc", false),
            ("18014398509481983:abc", true),
            ("18014398509481984:abc", false),
            ("99999999999999999999:abc", false),
        ] {
            let result = inspect(&Value::from(value.as_bytes().to_vec()));

            assert_eq!(result.is_ok(), passes, "{value}");
        }
    }

    #[test]
    fn a_token_is_at_most_80_bytes() {
        for (secret, passes) in [(70, true), (71, false)] {
            let token = format!("123456789:{}", "A".repeat(secret));

            assert_eq!(
                inspect(&Value::from(token.into_bytes())).is_ok(),
                passes,
                "{secret}"
            );
        }
    }
}
