//! What the OpenRouter plugin reads from a declaration: the credit limit of the key and when the limit resets.
//!
//! It also builds the steps that make the key by hand, the link of the page that makes it with a code, and the bodies that make and change it through the API.
//! The fields of the bodies are in "Create a new API key" and "Update an API key" of <https://openrouter.ai/docs/api/api-reference/api-keys/create-a-new-api-key>.
//! The parameters of the link are in "Optional Parameters" of <https://openrouter.ai/docs/guides/overview/auth/oauth>.

use std::{fmt, fmt::Write as _, num::NonZeroU16};

use sauce::format::{Date, Name, Value};
use serde::Deserialize;
use serde_json::{Map, json};

use super::{
    Declaration, Description, Link, SecretSetting, http, openrouter_api::LONGEST_KEY, pkce,
};

/// The page of OpenRouter where a person makes a key by hand.
const KEYS_PAGE: &str = "https://openrouter.ai/keys";

/// The page of OpenRouter that shows a code to the person who authorizes a key, when the link has no `callback_url`.
const AUTH_PAGE: &str = "https://openrouter.ai/auth";

/// The longest name of a key that OpenRouter takes, from the `maxLength` of `name` in the API docs.
const LONGEST_NAME: usize = 256;

/// The credit limit below which OpenRouter takes a limit, from the `exclusiveMaximum` of `limit` in the API docs and "Optional Parameters" of the OAuth docs.
const LIMIT_BELOW: f64 = 1_000_000.0;

/// The values of `expiration` that the page of the link takes, with the days that each lasts.
///
/// `1-hour` has no day count, and `1-year` is 365 days here, which the docs do not say.
const EXPIRATIONS: [(u16, &str); 6] = [
    (1, "1-day"),
    (7, "7-days"),
    (30, "30-days"),
    (90, "90-days"),
    (180, "180-days"),
    (365, "1-year"),
];

#[derive(Debug, thiserror::Error)]
#[error(
    "{0} is not a credit limit; use a number above 0 and below 1000000 with at most two decimals, such as 25 or 12.5"
)]
struct LimitError(f64);

#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("{0}")]
    Shape(#[source] serde_json::Error),
    #[error("it has {0} = null; leave the key out instead")]
    Null(String),
    #[error("it has limit_reset but no limit; add a limit")]
    ResetWithoutLimit,
    #[error("the secret name is {0} characters; OpenRouter key names are at most {LONGEST_NAME}")]
    Name(usize),
    #[error("days = {0} is out of range; sauce cannot store a date after the year 9999")]
    Days(u16),
}

/// A credit limit in USD.
#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "f64")]
struct Limit(f64);

/// How often the credit limit of a key starts again, as the API names it.
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum LimitReset {
    Daily,
    Weekly,
    Monthly,
}

/// The settings of the plugin in the declaration.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    limit: Option<Limit>,
    limit_reset: Option<LimitReset>,
    /// The secret that holds the management key, which the plugin gets as its `credential` input.
    #[serde(rename = "credential")]
    _credential: Option<SecretSetting>,
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl TryFrom<f64> for Limit {
    type Error = LimitError;

    fn try_from(limit: f64) -> Result<Self, LimitError> {
        // `Display` of a float is the shortest text that reads back as the same number, and it never has an exponent.
        let cents = limit
            .to_string()
            .split_once('.')
            .is_none_or(|(_, decimals)| decimals.len() <= 2);
        if limit > 0.0 && limit < LIMIT_BELOW && cents {
            Ok(Self(limit))
        } else {
            Err(LimitError(limit))
        }
    }
}

impl LimitReset {
    fn as_str(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
        }
    }
}

impl TryFrom<&Declaration> for Settings {
    type Error = SettingsError;

    fn try_from(declaration: &Declaration) -> Result<Self, SettingsError> {
        if let Some(key) = declaration
            .settings
            .iter()
            .find_map(|(key, value)| value.is_null().then_some(key))
        {
            return Err(SettingsError::Null(key.clone()));
        }
        let settings = Self::deserialize(&declaration.settings).map_err(SettingsError::Shape)?;
        if settings.limit_reset.is_some() && settings.limit.is_none() {
            return Err(SettingsError::ResetWithoutLimit);
        }
        Ok(settings)
    }
}

impl Settings {
    /// The settings of a declaration that `describe` passed, which `sauce` asks for before it makes, links or changes a key.
    pub fn checked(declaration: &Declaration) -> Self {
        Self::try_from(declaration)
            .expect("`describe` passed the declaration before sauce asked to make a key")
    }

    /// What the key is and how to make it on the keys page.
    pub fn describe(
        &self,
        name: &Name,
        days: Option<NonZeroU16>,
    ) -> Result<Description, SettingsError> {
        self.describe_on(Date::today(), name, days)
    }

    /// [`Settings::describe`] on the day `today`, which only a test changes.
    fn describe_on(
        &self,
        today: Date,
        name: &Name,
        days: Option<NonZeroU16>,
    ) -> Result<Description, SettingsError> {
        let length = name.as_str().len();
        if length > LONGEST_NAME {
            return Err(SettingsError::Name(length));
        }

        let mut steps = vec![
            format!("Open {KEYS_PAGE} and start a new key."),
            format!("Set the name to {name}."),
        ];
        if let Some(limit) = self.limit {
            steps.push(format!("Set the credit limit to {limit} USD."));
        }
        if let Some(reset) = self.limit_reset {
            steps.push(format!("Set the limit to reset {}.", reset.as_str()));
        }
        if let Some(days) = days {
            let end = today
                .after(days.get())
                .ok_or(SettingsError::Days(days.get()))?;
            steps.push(format!(
                "Set the expiry to {}, which ends on {end}.",
                count(days.get())
            ));
        }
        steps.push(String::from("Create the key and copy it."));

        let limit = match (self.limit, self.limit_reset) {
            (None, _) => String::from("no limit"),
            (Some(limit), None) => format!("{limit} USD limit"),
            (Some(limit), Some(reset)) => format!("{limit} USD limit {}", reset.as_str()),
        };
        let lifetime = match days {
            Some(days) => count(days.get()),
            None => String::from("no expiry"),
        };
        Ok(Description {
            summary: format!("OpenRouter key, {limit}, {lifetime}"),
            steps,
            longest: Some(LONGEST_KEY),
        })
    }

    /// The body that makes the key of secret `name`, with no expiry, and with the limit and the reset only when the declaration has them.
    pub fn body(&self, name: &Name) -> Map<String, serde_json::Value> {
        let mut body = Map::new();
        body.insert("name".to_owned(), json!(name.as_str()));
        if let Some(Limit(limit)) = self.limit {
            body.insert("limit".to_owned(), json!(limit));
        }
        if let Some(reset) = self.limit_reset {
            body.insert("limit_reset".to_owned(), json!(reset.as_str()));
        }
        body
    }

    /// The body that brings the key of secret `name` to the declaration, with `null` for the limit and the reset that the declaration leaves out, so that the key drops them.
    pub fn changes(&self, name: &Name) -> Map<String, serde_json::Value> {
        let mut body = Map::new();
        body.insert("name".to_owned(), json!(name.as_str()));
        body.insert("limit".to_owned(), json!(self.limit.map(|limit| limit.0)));
        body.insert(
            "limit_reset".to_owned(),
            json!(self.limit_reset.map(LimitReset::as_str)),
        );
        body
    }

    /// The link of the page that makes the key of secret `name` and shows a code, with the name, the limit and the expiry filled in.
    ///
    /// The S256 challenge of `verifier` is in the link, and `verifier` stays with the [`Link`] to redeem the code.
    /// The page has no parameter for the reset, so the reset stays with the person.
    /// It takes only the expiries of [`EXPIRATIONS`], so the link asks for the longest one that is not longer than `days`, and the note says so when that is shorter.
    pub fn link(&self, name: &Name, days: Option<NonZeroU16>, verifier: Value) -> Link {
        let mut url = format!(
            "{AUTH_PAGE}?code_challenge={}&code_challenge_method=S256&key_label={}",
            pkce::challenge(&verifier),
            http::encode(name.as_str())
        );
        if let Some(limit) = self.limit {
            write!(url, "&limit={limit}").expect("a String takes any text");
        }
        let note = days.and_then(|days| {
            let (lasts, expiration) = EXPIRATIONS
                .iter()
                .rev()
                .find(|(lasts, _)| *lasts <= days.get())?;
            write!(url, "&expiration={expiration}").expect("a String takes any text");
            (*lasts != days.get()).then(|| {
                format!(
                    "The page has no expiry of {}. The link asks for {} instead.",
                    count(days.get()),
                    count(*lasts)
                )
            })
        });
        Link {
            url,
            verifier,
            note,
        }
    }
}

fn count(days: u16) -> String {
    match days {
        1 => String::from("1 day"),
        days => format!("{days} days"),
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use sauce::format::{Date, Value};
    use serde_json::json;

    use super::{Declaration, Settings, SettingsError};

    fn declaration(extra: serde_json::Value) -> Declaration {
        let mut json = json!({ "type": "openrouter-key" });
        let serde_json::Value::Object(extra) = extra else {
            panic!("the extra settings are an object");
        };
        json.as_object_mut().unwrap().extend(extra);
        serde_json::from_value(json).unwrap()
    }

    fn describe(declaration: &Declaration) -> Result<crate::issuer::Description, SettingsError> {
        Settings::try_from(declaration)?
            .describe(&"openrouter/acme".parse().unwrap(), declaration.days)
    }

    #[test]
    fn the_steps_follow_the_declaration() {
        let declaration =
            declaration(json!({ "limit": 12.5, "limit_reset": "monthly", "days": 90 }));

        let description = describe(&declaration).unwrap();

        let end = Date::today().after(90).unwrap();
        let steps = &description.steps;
        assert!(steps[0].contains("https://openrouter.ai/keys"));
        for choice in [
            "openrouter/acme",
            "12.5 USD",
            "monthly",
            "90 days",
            &end.to_string(),
        ] {
            assert!(steps.iter().any(|step| step.contains(choice)), "{choice}");
        }
    }

    #[test]
    fn a_key_with_no_settings_has_no_limit_and_no_expiry() {
        let description = describe(&declaration(json!({}))).unwrap();

        let steps = description.steps;
        for choice in ["USD", "monthly", "days"] {
            assert!(!steps.iter().any(|step| step.contains(choice)), "{choice}");
        }
    }

    #[test]
    fn settings_that_openrouter_or_the_terminal_cannot_take_are_refused() {
        for (settings, refused) in [
            (json!({}), false),
            (json!({ "limit": 25 }), false),
            (json!({ "limit": 0.01 }), false),
            (json!({ "limit": 999_999.99 }), false),
            (json!({ "limit": 25, "limit_reset": "daily" }), false),
            (json!({ "limit": 25, "limit_reset": "weekly" }), false),
            (json!({ "limit": 0 }), true),
            (json!({ "limit": -5 }), true),
            (json!({ "limit": 1_000_000 }), true),
            (json!({ "limit": 12.345 }), true),
            (json!({ "limit": "25" }), true),
            (json!({ "limit": null }), true),
            (json!({ "limit_reset": "monthly" }), true),
            (json!({ "limit": 25, "limit_reset": "hourly" }), true),
            (json!({ "limit": 25, "limit_reset": "Daily" }), true),
            (json!({ "limit": 25, "limit_reset": null }), true),
            (json!({ "label": "x" }), true),
            (
                json!({ "credential": { "secret": "openrouter/management" } }),
                false,
            ),
            (json!({ "credential": "openrouter/management" }), true),
            (json!({ "credential": null }), true),
        ] {
            let result = describe(&declaration(settings.clone()));

            assert_eq!(result.is_err(), refused, "{settings}");
        }
    }

    #[test]
    fn a_secret_name_that_openrouter_cannot_take_is_refused() {
        let declaration = declaration(json!({}));
        let settings = Settings::try_from(&declaration).unwrap();

        let longest = settings.describe(&"a".repeat(256).parse().unwrap(), None);
        let too_long = settings.describe(&"a".repeat(257).parse().unwrap(), None);

        assert!(longest.is_ok());
        assert!(too_long.is_err());
    }

    #[test]
    fn the_body_has_what_the_declaration_has_and_the_changes_clear_the_rest() {
        let name = "openrouter/acme".parse().unwrap();
        let full = Settings::try_from(&declaration(json!({ "limit": 75, "limit_reset": "daily" })))
            .unwrap();
        let bare = Settings::try_from(&declaration(json!({}))).unwrap();

        assert_eq!(
            serde_json::Value::Object(full.body(&name)),
            json!({ "name": "openrouter/acme", "limit": 75.0, "limit_reset": "daily" })
        );
        assert_eq!(
            serde_json::Value::Object(bare.body(&name)),
            json!({ "name": "openrouter/acme" })
        );
        assert_eq!(
            serde_json::Value::Object(bare.changes(&name)),
            json!({ "name": "openrouter/acme", "limit": null, "limit_reset": null })
        );
    }

    #[test]
    fn the_link_fills_the_name_the_limit_and_the_longest_expiry_that_the_page_has_up_to_the_days() {
        let name = "openrouter/acme".parse().unwrap();
        let settings = Settings::try_from(&declaration(
            json!({ "limit": 12.5, "limit_reset": "daily" }),
        ))
        .unwrap();
        let bare = Settings::try_from(&declaration(json!({}))).unwrap();
        let verifier = || Value::from(b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_vec());
        let page = "https://openrouter.ai/auth?code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&key_label=openrouter%2Facme";

        let exact = settings.link(&name, NonZeroU16::new(90), verifier());
        let shorter = settings.link(&name, NonZeroU16::new(45), verifier());
        let longer = bare.link(&name, NonZeroU16::new(400), verifier());
        let year = bare.link(&name, NonZeroU16::new(365), verifier());
        let day = bare.link(&name, NonZeroU16::new(1), verifier());
        let none = bare.link(&name, None, verifier());

        assert_eq!(exact.url, format!("{page}&limit=12.5&expiration=90-days"));
        assert_eq!(exact.note, None);
        assert_eq!(shorter.url, format!("{page}&limit=12.5&expiration=30-days"));
        assert_eq!(
            shorter.note.as_deref(),
            Some("The page has no expiry of 45 days. The link asks for 30 days instead.")
        );
        assert_eq!(longer.url, format!("{page}&expiration=1-year"));
        assert_eq!(
            longer.note.as_deref(),
            Some("The page has no expiry of 400 days. The link asks for 365 days instead.")
        );
        assert_eq!(
            (year.url, year.note),
            (format!("{page}&expiration=1-year"), None)
        );
        assert_eq!(
            (day.url, day.note),
            (format!("{page}&expiration=1-day"), None)
        );
        assert_eq!((none.url, none.note), (page.to_owned(), None));
        assert_eq!(exact.verifier.expose(), verifier().expose());
    }

    #[test]
    fn a_days_that_ends_after_the_year_9999_is_refused_and_is_no_panic() {
        let settings = Settings::try_from(&declaration(json!({}))).unwrap();
        let name = "openrouter/acme".parse().unwrap();
        let on = |today: &str, days| {
            settings.describe_on(today.parse().unwrap(), &name, NonZeroU16::new(days))
        };

        assert!(on("9999-11-01", 30).is_ok());
        assert!(matches!(on("9999-11-01", 90), Err(SettingsError::Days(90))));
        assert!(matches!(on("9999-12-01", 31), Err(SettingsError::Days(31))));
        assert_eq!(
            on("9999-12-01", 31).err().unwrap().to_string(),
            "days = 31 is out of range; sauce cannot store a date after the year 9999"
        );
    }
}
