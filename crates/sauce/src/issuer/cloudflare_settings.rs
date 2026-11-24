//! What the Cloudflare plugin reads from a declaration: the zones, the permissions and the IP ranges of the token.
//!
//! It also builds the link that makes the token by hand, as "User token URL format" says on
//! <https://developers.cloudflare.com/fundamentals/api/how-to/account-owned-token-template/>, and the body that makes it through the API.

use std::{net::IpAddr, num::NonZeroU16};

use sauce::format::{Date, Name};
use serde::Deserialize;
use serde_json::{Map, json};

use super::{
    Declaration, Description, RequestError, SecretSetting,
    cloudflare_api::{Group, HOST, is_id},
    http,
};

/// The page of the dashboard that makes a user token, and fills in what the link says.
const NEW_TOKEN: &str = "https://dash.cloudflare.com/profile/api-tokens";

/// The longest name of a token that Cloudflare takes, from the `maxLength` of `name` in the API docs.
const LONGEST_NAME: usize = 120;

/// The scope of a permission group that applies to a zone, and the start of the name of a zone in the resources of a policy.
const ZONE_SCOPE: &str = "com.cloudflare.api.account.zone";

/// The key of the client IP filter in the `condition` of a token, as "Create tokens via API" writes it.
const REQUEST_IP: &str = "request.ip";

#[derive(Debug, thiserror::Error)]
#[error("{0:?} is not an IP range such as 203.0.113.4/32")]
struct CidrError(String);

#[derive(Debug, thiserror::Error)]
#[error(
    "{0:?} is not a permission name; a name is two or more words of letters and digits that ends in Read, Write, Edit or Purge, such as DNS Write"
)]
struct PermissionError(String);

#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("{0}")]
    Shape(#[source] serde_json::Error),
    #[error("it has {0} = null; leave the key out instead")]
    Null(String),
    #[error("it has no {0}; the token needs at least one")]
    Empty(&'static str),
    #[error("it has ips = []; leave the key out instead")]
    NoIps,
    #[error("the secret name is {0} characters; Cloudflare token names are at most {LONGEST_NAME}")]
    Name(usize),
    #[error("days = {0} is out of range; sauce cannot store a date after the year 9999")]
    Days(u16),
}

#[derive(Debug, thiserror::Error)]
#[error("{0:?} is not a zone ID; a zone ID is 32 lowercase hex characters")]
struct ZoneError(String);

/// Cloudflare has no zone permission group of the name that the declaration asks for.
#[derive(Debug, thiserror::Error)]
#[error("{} has no permission named {:?}", HOST, .name)]
pub struct NoPermission {
    pub name: String,
}

/// An IP range in CIDR notation, such as `2001:db8::/48`.
#[derive(Deserialize)]
#[serde(try_from = "String")]
struct Cidr(String);

/// What a permission name gives, as the `type` of the link names it, because the link has `edit` where a name has `Write` or `Edit`.
#[derive(Clone, Copy)]
enum Access {
    Read,
    Edit,
    Purge,
}

/// The name of a zone permission group, such as `DNS Write`, with what the link needs of it.
#[derive(Deserialize)]
#[serde(try_from = "String")]
struct Permission {
    name: String,
    /// The name without its last word, in lowercase with `_` for each space.
    key: String,
    access: Access,
}

/// The settings of the plugin in the declaration.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    zones: Vec<ZoneId>,
    permissions: Vec<Permission>,
    ips: Option<Vec<Cidr>>,
    /// The secret that holds the credential, which the plugin gets as its `credential` input.
    #[serde(rename = "credential")]
    _credential: Option<SecretSetting>,
}

#[derive(Deserialize)]
#[serde(try_from = "String")]
struct ZoneId(String);

impl TryFrom<String> for Cidr {
    type Error = CidrError;

    fn try_from(text: String) -> Result<Self, CidrError> {
        let longest = |address: &IpAddr| if address.is_ipv4() { 32 } else { 128 };
        let valid = text.split_once('/').is_some_and(|(address, prefix)| {
            address.parse().is_ok_and(|address| {
                !prefix.is_empty()
                    && prefix.bytes().all(|byte| byte.is_ascii_digit())
                    && prefix
                        .parse::<u8>()
                        .is_ok_and(|prefix| prefix <= longest(&address))
            })
        });
        if valid {
            Ok(Self(text))
        } else {
            Err(CidrError(text))
        }
    }
}

impl Access {
    fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Edit => "edit",
            Self::Purge => "purge",
        }
    }
}

impl TryFrom<String> for Permission {
    type Error = PermissionError;

    fn try_from(name: String) -> Result<Self, PermissionError> {
        let words: Vec<&str> = name.split(' ').collect();
        let [key @ .., last] = words.as_slice() else {
            return Err(PermissionError(name));
        };
        let access = match *last {
            "Read" => Access::Read,
            "Write" | "Edit" => Access::Edit,
            "Purge" => Access::Purge,
            _ => return Err(PermissionError(name)),
        };
        let words_are_plain = words
            .iter()
            .all(|word| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        if words_are_plain && !key.is_empty() {
            Ok(Self {
                key: key.join("_").to_ascii_lowercase(),
                access,
                name,
            })
        } else {
            Err(PermissionError(name))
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
        if settings.zones.is_empty() {
            return Err(SettingsError::Empty("zones"));
        }
        if settings.permissions.is_empty() {
            return Err(SettingsError::Empty("permissions"));
        }
        if settings.ips.as_ref().is_some_and(Vec::is_empty) {
            return Err(SettingsError::NoIps);
        }
        Ok(settings)
    }
}

impl TryFrom<String> for ZoneId {
    type Error = ZoneError;

    fn try_from(text: String) -> Result<Self, ZoneError> {
        if is_id(&text) {
            Ok(Self(text))
        } else {
            Err(ZoneError(text))
        }
    }
}

impl Settings {
    /// The settings of a declaration that `describe` passed, which `sauce` asks for before it makes, changes or ends a token.
    pub fn checked(declaration: &Declaration) -> Self {
        Self::try_from(declaration)
            .expect("`describe` passed the declaration before sauce asked to make a token")
    }

    /// What the token is and how to make it in the dashboard.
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

        let keys: Vec<_> = self
            .permissions
            .iter()
            .map(|permission| json!({ "key": permission.key, "type": permission.access.as_str() }))
            .collect();
        let mut steps = vec![
            format!(
                "Open {NEW_TOKEN}?permissionGroupKeys={}&accountId=*&zoneId=all&name={}",
                http::encode(&json!(keys).to_string()),
                http::encode(name.as_str()),
            ),
            format!(
                "Check that Permissions is exactly {} (Cloudflare drops unknown permissions).",
                join(
                    self.permissions
                        .iter()
                        .map(|permission| permission.name.as_str())
                ),
            ),
            format!(
                "Zone Resources: include only {} {}.",
                if self.zones.len() == 1 {
                    "zone"
                } else {
                    "zones"
                },
                join(self.zones.iter().map(|zone| zone.0.as_str())),
            ),
        ];
        if let Some(ips) = &self.ips {
            steps.push(format!(
                "Client IP Address Filtering: include only {} {}.",
                if ips.len() == 1 { "ip" } else { "ips" },
                join(ips.iter().map(|ip| ip.0.as_str())),
            ));
        }
        if let Some(days) = days {
            let end = today
                .after(days.get())
                .ok_or(SettingsError::Days(days.get()))?;
            steps.push(format!("TTL end date: {end}."));
        }
        steps.push(String::from("Create and copy the token."));

        let zones = match self.zones.len() {
            1 => String::from("1 zone"),
            count => format!("{count} zones"),
        };
        let lifetime = match days.map(NonZeroU16::get) {
            Some(1) => String::from("1 day"),
            Some(days) => format!("{days} days"),
            None => String::from("no expiry"),
        };
        let (last, rest) = self
            .permissions
            .split_last()
            .expect("`Settings::try_from` rejects an empty permission list");
        let permissions = if rest.is_empty() {
            last.name.clone()
        } else {
            let rest: Vec<&str> = rest
                .iter()
                .map(|permission| permission.name.as_str())
                .collect();
            format!("{} and {}", rest.join(", "), last.name)
        };
        Ok(Description {
            summary: format!("Cloudflare token, {zones}, {permissions}, {lifetime}"),
            steps,
        })
    }

    /// The body that makes or changes the token of secret `name`, with no expiry, which `groups` gives the IDs of the permissions of.
    pub fn body(
        &self,
        name: &Name,
        groups: &[Group],
    ) -> Result<Map<String, serde_json::Value>, RequestError> {
        let permission_groups = self
            .permissions
            .iter()
            .map(|permission| {
                groups
                    .iter()
                    .find(|group| {
                        group.name == permission.name
                            && group.scopes.iter().any(|scope| scope == ZONE_SCOPE)
                    })
                    .map(|group| json!({ "id": group.id }))
                    .ok_or_else(|| {
                        RequestError::rule(NoPermission {
                            name: permission.name.clone(),
                        })
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let resources: Map<String, serde_json::Value> = self
            .zones
            .iter()
            .map(|zone| (format!("{ZONE_SCOPE}.{}", zone.0), json!("*")))
            .collect();

        let mut body = Map::new();
        body.insert("name".to_owned(), json!(name.as_str()));
        body.insert(
            "policies".to_owned(),
            json!([{
                "effect": "allow",
                "resources": resources,
                "permission_groups": permission_groups,
            }]),
        );
        if let Some(ips) = &self.ips {
            let ips: Vec<&str> = ips.iter().map(|ip| ip.0.as_str()).collect();
            body.insert("condition".to_owned(), json!({ REQUEST_IP: { "in": ips } }));
        }
        Ok(body)
    }
}

fn join<'a>(items: impl Iterator<Item = &'a str>) -> String {
    items.collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use sauce::format::Date;

    use super::{Declaration, Settings, SettingsError};

    fn declaration(extra: serde_json::Value) -> Declaration {
        let mut json = serde_json::json!({
            "type": "cloudflare-token",
            "zones": ["023e105f4ecef8ad9ca31a8372d0c353"],
            "permissions": ["Zone Read", "DNS Write"],
        });
        let serde_json::Value::Object(extra) = extra else {
            panic!("the extra settings are an object");
        };
        json.as_object_mut().unwrap().extend(extra);
        serde_json::from_value(json).unwrap()
    }

    fn describe(declaration: &Declaration) -> Result<super::Description, super::SettingsError> {
        Settings::try_from(declaration)?
            .describe(&"cloudflare/dns".parse().unwrap(), declaration.days)
    }

    #[test]
    fn the_link_and_the_steps_follow_the_declaration() {
        let declaration = declaration(serde_json::json!({
            "zones": [
                "023e105f4ecef8ad9ca31a8372d0c353",
                "a1b2c3d4e5f60718293a4b5c6d7e8f90"
            ],
            "permissions": ["Zone Read", "SSL and Certificates Write", "Cache Purge"],
            "ips": ["203.0.113.4/32", "2001:db8::/48"],
            "days": 90
        }));

        let description = describe(&declaration).unwrap();

        let end = Date::today().after(90).unwrap();
        let steps = &description.steps;
        assert_eq!(
            steps[0],
            "Open https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22ssl_and_certificates%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22cache%22%2C%22type%22%3A%22purge%22%7D%5D&accountId=*&zoneId=all&name=cloudflare%2Fdns"
        );
        for choice in [
            "Zone Read, SSL and Certificates Write, Cache Purge",
            "023e105f4ecef8ad9ca31a8372d0c353, a1b2c3d4e5f60718293a4b5c6d7e8f90",
            "203.0.113.4/32, 2001:db8::/48",
            &end.to_string(),
        ] {
            assert!(steps.iter().any(|step| step.contains(choice)), "{choice}");
        }
    }

    #[test]
    fn a_token_with_no_days_has_no_expiry_and_no_ttl_step() {
        let description = describe(&declaration(serde_json::json!({}))).unwrap();

        let steps = description.steps;
        assert!(!steps.iter().any(|step| step.contains("TTL")));
    }

    #[test]
    fn settings_that_cloudflare_or_the_terminal_cannot_take_are_refused() {
        for (settings, refused) in [
            (serde_json::json!({}), false),
            (
                serde_json::json!({ "zones": ["023E105F4ECEF8AD9CA31A8372D0C353"] }),
                true,
            ),
            (
                serde_json::json!({ "zones": ["023e105f4ecef8ad9ca31a8372d0c35"] }),
                true,
            ),
            (serde_json::json!({ "zones": [] }), true),
            (serde_json::json!({ "permissions": [] }), true),
            (serde_json::json!({ "permissions": ["Zone Reads"] }), true),
            (serde_json::json!({ "permissions": ["Read"] }), true),
            (serde_json::json!({ "permissions": ["Zone  Read"] }), true),
            (serde_json::json!({ "permissions": ["Zone Read\n"] }), true),
            (serde_json::json!({ "permissions": ["Zone: Read"] }), true),
            (serde_json::json!({ "permissions": ["Zone Write"] }), false),
            (serde_json::json!({ "ips": ["203.0.113.4/32"] }), false),
            (serde_json::json!({ "ips": ["2001:db8::/48"] }), false),
            (serde_json::json!({ "ips": ["203.0.113.4/33"] }), true),
            (serde_json::json!({ "ips": ["2001:db8::/129"] }), true),
            (serde_json::json!({ "ips": ["203.0.113.4"] }), true),
            (serde_json::json!({ "ips": ["203.0.113.4/+8"] }), true),
            (serde_json::json!({ "ips": ["example.com/24"] }), true),
            (serde_json::json!({ "ips": [] }), true),
            (serde_json::json!({ "ips": null }), true),
            (serde_json::json!({ "region": "eu" }), true),
        ] {
            let result = describe(&declaration(settings.clone()));

            assert_eq!(result.is_err(), refused, "{settings}");
        }
    }

    #[test]
    fn a_secret_name_that_cloudflare_cannot_take_is_refused() {
        let declaration = declaration(serde_json::json!({}));
        let settings = Settings::try_from(&declaration).unwrap();

        let longest = settings.describe(&"a".repeat(120).parse().unwrap(), None);
        let too_long = settings.describe(&"a".repeat(121).parse().unwrap(), None);

        assert!(longest.is_ok());
        assert!(too_long.is_err());
    }

    #[test]
    fn a_days_that_ends_after_the_year_9999_is_refused_and_is_no_panic() {
        let declaration = declaration(serde_json::json!({}));
        let settings = Settings::try_from(&declaration).unwrap();
        let name = "cloudflare/dns".parse().unwrap();
        let on = |today: &str, days| {
            settings.describe_on(today.parse().unwrap(), &name, NonZeroU16::new(days))
        };

        assert!(on("9999-11-01", 30).is_ok());
        assert!(matches!(on("9999-11-01", 90), Err(SettingsError::Days(90))));
        assert_eq!(
            on("9999-12-01", 31).err().unwrap().to_string(),
            "days = 31 is out of range; sauce cannot store a date after the year 9999"
        );
    }
}
