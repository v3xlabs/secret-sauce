//! A long-lived access token of Home Assistant.
//!
//! The token is an HS256 JWT, and its `exp` claim is the expiry, which `sauce` reads with no network and no check of the signature.
//! The profile page of Home Assistant makes a token that lasts 3650 days, and it shows the token one time.

use crate::color::Brand;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sauce::format::{Date, Name, Value};
use serde::Deserialize;

use super::{Declaration, DeclarationError, Description, InputKey, Inputs, Plugin, Role};

/// The lifetime of a token from the profile page, which the frontend of Home Assistant sends as `lifespan`.
const DAYS: u16 = 3650;

const READS: [InputKey; 1] = [InputKey {
    key: "url",
    role: Role::Url,
}];

/// The length of an HMAC-SHA-256 signature.
const SIGNATURE_BYTES: usize = 32;

pub struct HomeAssistantToken;

#[derive(Debug, thiserror::Error)]
enum SettingsError {
    #[error(
        "it has no url = {{ secret = \"<name>\"; }}; add the secret that holds the address of Home Assistant"
    )]
    NoUrl,
    #[error("it has the key {0:?}; the plugin reads only url and days")]
    Unknown(String),
    #[error("days = {0} is out of range; Home Assistant makes tokens of {DAYS} days only")]
    Days(u16),
}

#[derive(Deserialize)]
struct Header {
    alg: String,
}

#[derive(Deserialize)]
struct Claims {
    exp: u64,
}

impl Plugin for HomeAssistantToken {
    fn r#type(&self) -> &'static str {
        "home-assistant-token"
    }

    fn brand(&self) -> Brand {
        Brand {
            rgb: [3, 143, 199],
            index: 31,
        }
    }

    fn reads(&self) -> &'static [InputKey] {
        &READS
    }

    fn describe(
        &self,
        name: &Name,
        declaration: &Declaration,
        inputs: &Inputs<'_>,
    ) -> Result<Description, DeclarationError> {
        describe(name, declaration, inputs).map_err(DeclarationError::new)
    }

    fn inspect(&self, value: &Value) -> Result<(), &'static str> {
        expiry(value.expose()).map(|_| ())
    }

    fn expires(&self, value: &Value) -> Option<Date> {
        expiry(value.expose()).ok()
    }
}

fn describe(
    name: &Name,
    declaration: &Declaration,
    inputs: &Inputs<'_>,
) -> Result<Description, SettingsError> {
    if let Some(key) = declaration.settings.keys().find(|key| *key != "url") {
        return Err(SettingsError::Unknown(key.clone()));
    }
    if !declaration
        .references()
        .iter()
        .any(|reference| reference.key == "url")
    {
        return Err(SettingsError::NoUrl);
    }
    if let Some(days) = declaration.days.map(u16::from).filter(|days| *days != DAYS) {
        return Err(SettingsError::Days(days));
    }
    let url = inputs
        .get("url")
        .map(|value| String::from_utf8_lossy(value.expose()));
    let (summary, page) = match url.as_deref().map(base) {
        Some(base) => (
            format!(
                "Home Assistant token, {}, {DAYS} days",
                base.trim_start_matches("https://")
                    .split('/')
                    .next()
                    .unwrap_or_default()
            ),
            format!("Open {base}/profile/security, the Security tab of your profile."),
        ),
        None => (
            format!("Home Assistant token, {DAYS} days"),
            String::from("Open the Security tab of your profile in Home Assistant."),
        ),
    };
    Ok(Description {
        summary,
        steps: vec![
            page,
            format!(
                "Under Long-lived access tokens, choose Create token, and name it {name} {}. Home Assistant refuses a name that another of your tokens has.",
                Date::today()
            ),
            String::from("The old token works until you delete it."),
            String::from("Copy the token. Home Assistant shows it one time only."),
        ],
        longest: None,
    })
}

/// The scheme, host, port and path of `url`, with no query, fragment or slash at the end, so that a path can follow it.
fn base(url: &str) -> &str {
    let end = url.find(['?', '#']).unwrap_or(url.len());
    url[..end].trim_end_matches('/')
}

/// The day of the `exp` claim of an HS256 JWT, with no check of its signature.
fn expiry(value: &[u8]) -> Result<Date, &'static str> {
    const NOT_A_JWT: &str =
        "is not a Home Assistant token; it is a JWT of three parts with a dot between them";
    let mut parts = value.split(|byte| *byte == b'.');
    let (Some(header), Some(claims), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(NOT_A_JWT);
    };
    let decode = |part: &[u8]| URL_SAFE_NO_PAD.decode(part).ok().ok_or(NOT_A_JWT);
    let header: Header = serde_json::from_slice(&decode(header)?)
        .ok()
        .ok_or(NOT_A_JWT)?;
    if header.alg != "HS256" {
        return Err("is a JWT that is not signed with HS256; Home Assistant signs with HS256");
    }
    if decode(signature)?.len() != SIGNATURE_BYTES {
        return Err("is a JWT with a signature that is not 32 bytes; HS256 gives 32 bytes");
    }
    let claims: Claims = serde_json::from_slice(&decode(claims)?)
        .ok()
        .ok_or("is a JWT with no exp; a Home Assistant token has one")?;
    Date::from_unix(claims.exp)
        .ok_or("is a JWT with an exp after the year 9999; sauce cannot store that date")
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use sauce::format::Value;

    use super::{Declaration, HomeAssistantToken, Inputs, Plugin as _};

    #[test]
    fn the_link_leaves_out_the_query_and_the_fragment() {
        let declaration: Declaration = serde_json::from_value(serde_json::json!({
            "type": "home-assistant-token",
            "url": { "secret": "home/url" }
        }))
        .unwrap();
        let url = Value::from(b"https://ha.example.org:8123/ha/?kiosk#dashboard".to_vec());
        let inputs = [("url", &url)].into_iter().collect::<Inputs<'_>>();

        let description = HomeAssistantToken
            .describe(&"home/token".parse().unwrap(), &declaration, &inputs)
            .unwrap();

        let link = &description.steps[0];
        assert!(link.starts_with("Open https://ha.example.org:8123/ha/profile/security"));
        assert!(!link.contains(['?', '#']));
    }

    fn jwt(header: &str, claims: &str, signature: &[u8]) -> Value {
        let [header, claims, signature] = [header.as_bytes(), claims.as_bytes(), signature]
            .map(|part| URL_SAFE_NO_PAD.encode(part));
        Value::from(format!("{header}.{claims}.{signature}").into_bytes())
    }

    #[test]
    fn the_expiry_is_the_day_of_exp() {
        let token = jwt(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"iss":"5d6f2a","iat":1764000000,"exp":2079360000}"#,
            &[7; 32],
        );

        assert!(HomeAssistantToken.inspect(&token).is_ok());
        assert_eq!(
            HomeAssistantToken.expires(&token).unwrap().to_string(),
            "2035-11-22"
        );
    }

    #[test]
    fn only_an_hs256_jwt_with_an_expiry_passes() {
        for (token, problem) in [
            (
                jwt(r#"{"alg":"RS256"}"#, r#"{"exp":1}"#, &[7; 32]),
                "is a JWT that is not signed with HS256; Home Assistant signs with HS256",
            ),
            (
                jwt(r#"{"alg":"HS256"}"#, r#"{"exp":1}"#, &[7; 16]),
                "is a JWT with a signature that is not 32 bytes; HS256 gives 32 bytes",
            ),
            (
                jwt(r#"{"alg":"HS256"}"#, r#"{"iss":"5d6f2a"}"#, &[7; 32]),
                "is a JWT with no exp; a Home Assistant token has one",
            ),
            (
                jwt(r#"{"alg":"HS256"}"#, r#"{"exp":253402300800}"#, &[7; 32]),
                "is a JWT with an exp after the year 9999; sauce cannot store that date",
            ),
            (
                Value::from(b"github_pat_11ABCDEFG".to_vec()),
                "is not a Home Assistant token; it is a JWT of three parts with a dot between them",
            ),
        ] {
            assert_eq!(HomeAssistantToken.inspect(&token), Err(problem));
        }
    }

    #[test]
    fn the_last_day_that_the_facts_hold_passes() {
        let token = jwt(r#"{"alg":"HS256"}"#, r#"{"exp":253402300799}"#, &[7; 32]);

        assert_eq!(
            HomeAssistantToken.expires(&token).unwrap().to_string(),
            "9999-12-31"
        );
    }
}
