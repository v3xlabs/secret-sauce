use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::format::{Date, Name, Value};
use crate::issuer::{
    Action, Address, Brand, Check, Credential, Declaration, DeclarationError, Description,
    InputKey, Inputs, Made, Plugin, RequestError, Role, SecretSetting, UrlCheck,
    http::{self, Fault, agent, bearer},
    timestamp::UnixSecond,
};

const CREDENTIAL: Credential = Credential {
    label: "Mattermost access token",
    kind: "a personal access token of a System Admin",
    page: None,
};

const READS: [InputKey; 2] = [
    InputKey {
        key: "url",
        role: Role::Url,
    },
    InputKey {
        key: "credential",
        role: Role::Credential,
    },
];

const CREATE_REQUEST: &str = "POST /api/v4/users/{user_id}/tokens";

const ROTATE_REQUEST: &str = "POST /api/v4/users/tokens/rotate";

const ID_LENGTH: usize = 26;

const FIRST_WITH_EXPIRES_AT: Version = Version {
    major: 11,
    minor: 9,
    patch: 0,
};

const FIRST_WITH_ROTATE: Version = Version {
    major: 11,
    minor: 10,
    patch: 0,
};

const VERSION_HEADER: &str = "x-version-id";

pub struct MattermostToken;

#[derive(Debug, thiserror::Error)]
enum SettingsError {
    #[error("{0}")]
    Shape(#[source] serde_json::Error),
    #[error(
        "it has the bot {0:?}; a Mattermost username is 3 to 22 characters of `a-z`, `0-9`, `.`, `-` and `_` that start with `a-z`"
    )]
    Bot(String),
    #[error("days = {0} is out of range; sauce cannot store a date after the year 9999")]
    Days(u16),
}

#[derive(Debug, thiserror::Error)]
#[error("{username} is a person at {host}, not a bot; sauce makes tokens only for bots")]
struct NotBot {
    host: String,
    /// The bot is the declared name, never a name from a reply.
    username: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(rename = "url")]
    _url: SecretSetting,
    #[serde(rename = "credential")]
    _credential: Option<SecretSetting>,
    bot: Option<String>,
}

#[derive(Deserialize)]
struct User {
    id: String,
    #[serde(rename = "username")]
    _username: String,
    /// Mattermost omits this for a person.
    #[serde(default)]
    is_bot: bool,
}

#[derive(Deserialize)]
struct AccessToken {
    id: String,
    token: String,
    /// Unix milliseconds; 0 or none means no expiry.
    #[serde(default)]
    expires_at: u64,
}

#[derive(Serialize)]
#[serde(transparent)]
struct Label(String);

struct Id<'a>(&'a str);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Version {
    major: u32,
    minor: u32,
    patch: u32,
}

struct Api<'a> {
    agent: ureq::Agent,
    host: &'a str,
    base: &'a str,
}

impl Plugin for MattermostToken {
    fn r#type(&self) -> &'static str {
        "mattermost-token"
    }

    fn brand(&self) -> Brand {
        Brand {
            rgb: [28, 88, 217],
            index: 26,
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
        let settings = Settings::try_from(declaration).map_err(DeclarationError::new)?;
        if let Some(days) = declaration.days
            && Date::today().after(days.get()).is_none()
        {
            return Err(DeclarationError::new(SettingsError::Days(days.get())));
        }
        let address = inputs.address("url");
        let at = address
            .as_ref()
            .map(|address| format!(" at {}", address.base()))
            .unwrap_or_default();
        let server = address
            .map(|address| format!(", {}", address.base()))
            .unwrap_or_default();
        let days = declaration.days.map_or_else(
            || String::from(", no expiry"),
            |days| format!(", {days} days"),
        );
        let label = Label::new(name);
        let (summary, steps) = match &settings.bot {
            Some(bot) => (
                format!("Mattermost bot token, {bot}{server}{days}"),
                vec![
                    format!("In Mattermost{at}, open Integrations, then Bot Accounts."),
                    format!("At {bot}, choose Create New Token, with the description {label}."),
                ],
            ),
            None => (
                format!("Mattermost personal access token{server}{days}"),
                vec![
                    format!(
                        "In Mattermost{at}, open Profile, then Security, then Personal Access Tokens."
                    ),
                    format!("Choose Create Token, with the description {label}."),
                ],
            ),
        };
        let mut steps = steps;
        steps.push(String::from(
            "Copy the access token. Mattermost shows it one time only.",
        ));
        Ok(Description { summary, steps })
    }

    fn inspect(&self, value: &Value) -> Result<(), &'static str> {
        match std::str::from_utf8(value.expose()).ok().and_then(Id::new) {
            Some(_) => Ok(()),
            None => Err("is not a Mattermost token; it is 26 characters of `a-z` and `0-9`"),
        }
    }

    fn requests(&self, action: Action) -> &'static [&'static str] {
        match action {
            Action::Check => &["token check"],
            Action::CheckUrl => &["ping"],
            Action::Make => &["version", "owner lookup", "create"],
            Action::Redeem => &[],
        }
    }

    fn host(&self, inputs: &Inputs<'_>) -> Option<String> {
        Some(inputs.address("url")?.host().to_owned())
    }

    fn base(&self, inputs: &Inputs<'_>) -> Option<String> {
        Some(inputs.address("url")?.base().to_owned())
    }

    fn checks(&self) -> bool {
        true
    }

    /// `GET /api/v4/users/me` answers 401 for a token that does not work.
    fn check(&self, value: &Value, inputs: &Inputs<'_>) -> Result<Check, RequestError> {
        Api::from_inputs(inputs).check(value)
    }

    /// `GET /api/v4/system/ping` needs no login and gives the version in `X-Version-Id`.
    fn check_url(&self) -> Option<UrlCheck> {
        Some(|address| {
            Api::new(agent(), address)
                .version()
                .map(|version| match version {
                    Some(version) => format!("Mattermost {version}"),
                    None => String::from("a Mattermost server that gives no version"),
                })
        })
    }

    fn credential(&self) -> Option<Credential> {
        Some(CREDENTIAL)
    }

    fn longest(&self) -> Option<usize> {
        Some(ID_LENGTH)
    }

    fn make(
        &self,
        credential: &Value,
        name: &Name,
        declaration: &Declaration,
        inputs: &Inputs<'_>,
    ) -> Result<Made, RequestError> {
        Api::from_inputs(inputs).make(credential, name, declaration)
    }

    fn can_roll(&self, inputs: &Inputs<'_>) -> Result<bool, RequestError> {
        let version = Api::from_inputs(inputs).version()?;
        Ok(version.is_some_and(|version| version >= FIRST_WITH_ROTATE))
    }

    fn roll(
        &self,
        credential: &Value,
        reference: &str,
        declaration: &Declaration,
        inputs: &Inputs<'_>,
    ) -> Result<Made, RequestError> {
        Api::from_inputs(inputs).roll(credential, reference, declaration)
    }

    fn revoke(
        &self,
        credential: &Value,
        reference: &str,
        inputs: &Inputs<'_>,
    ) -> Result<(), RequestError> {
        Api::from_inputs(inputs).revoke(credential, reference)
    }
}

impl TryFrom<&Declaration> for Settings {
    type Error = SettingsError;

    fn try_from(declaration: &Declaration) -> Result<Self, SettingsError> {
        let settings = Self::deserialize(&declaration.settings).map_err(SettingsError::Shape)?;
        if let Some(bot) = &settings.bot
            && !((3..=22).contains(&bot.len())
                && bot.as_bytes()[0].is_ascii_lowercase()
                && bot.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-_".contains(&byte)
                }))
        {
            return Err(SettingsError::Bot(bot.clone()));
        }
        Ok(settings)
    }
}

impl Label {
    fn new(name: &Name) -> Self {
        Self(format!("{name} {}", Date::today()))
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'a> Id<'a> {
    fn new(text: &'a str) -> Option<Self> {
        (text.len() == ID_LENGTH
            && text
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()))
        .then_some(Self(text))
    }

    fn as_str(&self) -> &'a str {
        self.0
    }
}

impl Version {
    fn from_header(header: &str) -> Option<Self> {
        let mut numbers = header.split('.').map(str::parse::<u32>);
        Some(Self {
            major: numbers.next()?.ok()?,
            minor: numbers.next()?.ok()?,
            patch: numbers.next()?.ok()?,
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl<'a> Api<'a> {
    fn new(agent: ureq::Agent, address: &Address<'a>) -> Self {
        Self {
            agent,
            host: address.host(),
            base: address.base(),
        }
    }

    fn from_inputs(inputs: &Inputs<'a>) -> Self {
        let address = inputs
            .address("url")
            .expect("sauce gives the inputs of a declaration that describe passed");
        Self::new(agent(), &address)
    }

    fn version(&self) -> Result<Option<Version>, RequestError> {
        let reply = self
            .agent
            .get(format!("{}/api/v4/system/ping", self.base))
            .call()
            .map_err(|source| RequestError::reach(self.host, source))?;
        if reply.status().as_u16() != 200 {
            return Err(RequestError::Status {
                host: self.host.to_owned(),
                status: reply.status().as_u16(),
            });
        }
        Ok(reply
            .headers()
            .get(VERSION_HEADER)
            .and_then(|header| header.to_str().ok())
            .and_then(Version::from_header))
    }

    fn check(&self, value: &Value) -> Result<Check, RequestError> {
        let (status, body) = http::read(
            self.host,
            self.agent
                .get(format!("{}/api/v4/users/me", self.base))
                .header("Authorization", bearer(value))
                .call(),
        )?;
        match status {
            200 => {
                self.parse::<User>("GET /api/v4/users/me", status, &body)?;
                Ok(Check::Works {
                    expires: None,
                    reference: None,
                })
            }
            401 => Ok(Check::Refused),
            status => Err(RequestError::Status {
                host: self.host.to_owned(),
                status,
            }),
        }
    }

    fn make(
        &self,
        credential: &Value,
        name: &Name,
        declaration: &Declaration,
    ) -> Result<Made, RequestError> {
        let version = self.version().map_err(RequestError::unsent)?;
        let settings = Settings::try_from(declaration)
            .expect("`describe` passed the declaration before sauce asked to make a token");
        let user = self
            .owner(credential, settings.bot)
            .map_err(RequestError::unsent)?;
        let mut request = json!({ "description": Label::new(name) });
        if let (Some(version), Some(days)) = (version, declaration.days)
            && version >= FIRST_WITH_EXPIRES_AT
        {
            request["expires_at"] = UnixSecond::later(self.host, days)?.millis().into();
        }
        let (status, body) = http::read(
            self.host,
            self.agent
                .post(format!("{}/api/v4/users/{}/tokens", self.base, user.id))
                .header("Authorization", bearer(credential))
                .content_type("application/json")
                .send(request.to_string()),
        )?;
        // 11.10.1 writes the token with status 200; the reference says 201, so both count.
        self.require_status(status, &[200, 201])?;
        self.read_token(CREATE_REQUEST, status, &body)
    }

    fn owner(&self, credential: &Value, bot: Option<String>) -> Result<User, RequestError> {
        let base = self.base;
        let (user, user_request) = match &bot {
            Some(bot) => (
                format!("{base}/api/v4/users/username/{bot}"),
                "GET /api/v4/users/username/{username}",
            ),
            None => (format!("{base}/api/v4/users/me"), "GET /api/v4/users/me"),
        };
        let (status, body) = http::read(
            self.host,
            self.agent
                .get(user)
                .header("Authorization", bearer(credential))
                .call(),
        )?;
        self.require_status(status, &[200])?;
        let user = self.parse::<User>(user_request, status, &body)?;
        if let Some(bot) = bot.filter(|_| !user.is_bot) {
            return Err(RequestError::rule(NotBot {
                host: self.host.to_owned(),
                username: bot,
            }));
        }
        if Id::new(&user.id).is_none() {
            return Err(self.malformed(user_request, status, "id"));
        }
        Ok(user)
    }

    fn roll(
        &self,
        credential: &Value,
        reference: &str,
        declaration: &Declaration,
    ) -> Result<Made, RequestError> {
        let reference = self.token_id(reference)?;
        let mut request = json!({ "token_id": reference.as_str() });
        if let Some(days) = declaration.days {
            // Servers past 11.9 send the expiry.
            request["expires_at"] = UnixSecond::later(self.host, days)?.millis().into();
        }
        let (status, body) = http::read(
            self.host,
            self.agent
                .post(format!("{}/api/v4/users/tokens/rotate", self.base))
                .header("Authorization", bearer(credential))
                .content_type("application/json")
                .send(request.to_string()),
        )?;
        self.require_status(status, &[200])?;
        self.read_token(ROTATE_REQUEST, status, &body)
    }

    fn revoke(&self, credential: &Value, reference: &str) -> Result<(), RequestError> {
        let request = json!({ "token_id": self.token_id(reference)?.as_str() });
        let (status, _) = http::read(
            self.host,
            self.agent
                .post(format!("{}/api/v4/users/tokens/revoke", self.base))
                .header("Authorization", bearer(credential))
                .content_type("application/json")
                .send(request.to_string()),
        )?;
        self.require_status(status, &[200])
    }

    fn read_token(
        &self,
        request: &'static str,
        status: u16,
        body: &str,
    ) -> Result<Made, RequestError> {
        let token = self.parse::<AccessToken>(request, status, body)?;
        if Id::new(&token.token).is_none() {
            return Err(self.malformed(request, status, "token"));
        }
        if Id::new(&token.id).is_none() {
            return Err(self.malformed(request, status, "id"));
        }
        Ok(Made {
            value: Value::from(token.token.into_bytes()),
            reference: token.id,
            expires: (token.expires_at > 0)
                .then(|| Date::from_unix(token.expires_at / 1000))
                .flatten(),
        })
    }

    fn token_id<'r>(&self, reference: &'r str) -> Result<Id<'r>, RequestError> {
        Id::new(reference).ok_or_else(|| RequestError::Reference {
            host: self.host.to_owned(),
            reference: reference.to_owned(),
        })
    }

    fn malformed(&self, request: &'static str, status: u16, field: &'static str) -> RequestError {
        RequestError::Reply {
            host: self.host.to_owned(),
            request,
            status,
            fault: Fault::Form(field),
        }
    }

    // Error text can quote the request, so only the status is kept.
    fn require_status(&self, status: u16, wanted: &[u16]) -> Result<(), RequestError> {
        match status {
            status if wanted.contains(&status) => Ok(()),
            400 | 401 | 403 | 404 => Err(RequestError::Refused {
                host: self.host.to_owned(),
                status,
                codes: Vec::new(),
            }),
            status => Err(RequestError::Status {
                host: self.host.to_owned(),
                status,
            }),
        }
    }

    fn parse<'b, T: Deserialize<'b>>(
        &self,
        request: &'static str,
        status: u16,
        body: &'b str,
    ) -> Result<T, RequestError> {
        http::reply(self.host, request, status, body)
    }
}

#[cfg(test)]
mod tests {
    use crate::format::{Name, Value};

    use super::{Address, Api, Declaration, Inputs, MattermostToken, NotBot, Plugin, RequestError};
    use crate::issuer::http::{
        Fault,
        testing::{Server, agent},
    };

    const BOT_ID: &str = "b0tb0tb0tb0tb0tb0tb0tb0tb0";
    const TOKEN_ID: &str = "t0k3nidt0k3nidt0k3nidt0k3n";
    const TOKEN: &str = "s3cr3ts3cr3ts3cr3ts3cr3ts3";

    fn declaration(days: Option<u16>) -> Declaration {
        let mut json = serde_json::json!({
            "type": "mattermost-token",
            "url": { "secret": "mattermost/url" },
            "credential": { "secret": "mattermost/admin-token" },
            "bot": "teapot"
        });
        if let Some(days) = days {
            json["days"] = days.into();
        }
        serde_json::from_value(json).unwrap()
    }

    fn reply(status: &str, version: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nx-version-id: {version}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn url(base: &str) -> Value {
        Value::from(base.as_bytes().to_vec())
    }

    fn name() -> Name {
        "teapot_mattermost_token".parse().unwrap()
    }

    fn credential() -> Value {
        Value::from(b"m4k3rm4k3rm4k3rm4k3rm4k3r".to_vec())
    }

    fn token(expires_at: u64) -> String {
        format!(
            r#"{{"id":"{TOKEN_ID}","token":"{TOKEN}","user_id":"{BOT_ID}","description":"teapot_mattermost_token 2026-11-24","is_active":true,"expires_at":{expires_at}}}"#
        )
    }

    #[test]
    fn a_server_from_11_9_gets_an_expiry_and_an_older_one_none() {
        for (version, expiry) in [("11.10.0.1.abc.false", true), ("11.8.2.1.abc.false", false)] {
            let server = Server::start([
                reply("200 OK", version, r#"{"status":"OK"}"#),
                reply(
                    "200 OK",
                    version,
                    &format!(r#"{{"id":"{BOT_ID}","username":"teapot","is_bot":true}}"#),
                ),
                reply(
                    "200 OK",
                    version,
                    &token(if expiry { 2_079_360_000_000 } else { 0 }),
                ),
            ]);

            let made = Api::new(agent(), &Address::try_from(&url(server.base())).unwrap())
                .make(&credential(), &name(), &declaration(Some(90)))
                .unwrap();

            let requests = server.finish();
            assert_eq!(
                requests[1].line,
                "GET /api/v4/users/username/teapot HTTP/1.1"
            );
            assert_eq!(
                requests[2].line,
                format!("POST /api/v4/users/{BOT_ID}/tokens HTTP/1.1")
            );
            assert_eq!(requests[2].body.contains("expires_at"), expiry, "{version}");
            assert_eq!(made.reference, TOKEN_ID);
            assert_eq!(made.value.expose(), TOKEN.as_bytes());
            assert_eq!(
                made.expires.map(|date| date.to_string()),
                expiry.then(|| String::from("2035-11-22"))
            );
        }
    }

    #[test]
    fn a_server_before_11_10_rolls_nothing_and_a_later_one_rotates_in_place() {
        let older = Server::start([reply("200 OK", "11.9.0.1.abc.false", r#"{"status":"OK"}"#)]);
        let older_url = url(older.base());
        let inputs: Inputs<'_> = [("url", &older_url)].into_iter().collect();
        assert!(!MattermostToken.can_roll(&inputs).unwrap());
        assert_eq!(older.finish().len(), 1);

        let newer = Server::start([reply("200 OK", "11.10.0.1.abc.false", &token(0))]);
        let rolled = Api::new(agent(), &Address::try_from(&url(newer.base())).unwrap())
            .roll(&credential(), TOKEN_ID, &declaration(None))
            .unwrap();
        let requests = newer.finish();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].line,
            "POST /api/v4/users/tokens/rotate HTTP/1.1"
        );
        assert_eq!(requests[0].body, format!(r#"{{"token_id":"{TOKEN_ID}"}}"#));
        assert_eq!(rolled.reference, TOKEN_ID);
    }

    #[test]
    fn a_person_never_gets_a_bot_token() {
        let server = Server::start([
            reply("200 OK", "11.10.1.1.abc.false", r#"{"status":"OK"}"#),
            reply(
                "200 OK",
                "11.10.1.1.abc.false",
                &format!(r#"{{"id":"{BOT_ID}","username":"teapot"}}"#),
            ),
        ]);

        let made = Api::new(agent(), &Address::try_from(&url(server.base())).unwrap()).make(
            &credential(),
            &name(),
            &declaration(None),
        );

        assert!(made.is_err());
        assert_eq!(server.finish().len(), 2);
    }

    #[test]
    fn an_error_about_a_reply_names_the_request_and_never_a_value_of_it() {
        let version = "11.10.1.1.abc.false";
        let ping = || reply("200 OK", version, r#"{"status":"OK"}"#);
        let server = Server::start([
            ping(),
            reply(
                "200 OK",
                version,
                &format!(r#"{{"id":"{BOT_ID}","username":"teapot","is_bot":"{TOKEN}"}}"#),
            ),
            ping(),
            reply(
                "200 OK",
                version,
                &format!(r#"{{"id":"{TOKEN}-too-long","username":"{TOKEN}","is_bot":true}}"#),
            ),
            ping(),
            reply(
                "200 OK",
                version,
                &format!(r#"{{"id":"{BOT_ID}","username":"{TOKEN}"}}"#),
            ),
            ping(),
            reply("200 OK", version, r#"{"id":"x"}"#),
        ]);
        let make = |declaration: &Declaration| {
            Api::new(agent(), &Address::try_from(&url(server.base())).unwrap())
                .make(&credential(), &name(), declaration)
                .err()
                .unwrap()
        };

        let wrong_type = make(&declaration(None));
        let bad_id = make(&declaration(None));
        let person = make(&declaration(None));
        let missing = make(&declaration(None));

        server.finish();
        assert!(
            matches!(
                wrong_type.cause(),
                RequestError::Reply {
                    request: "GET /api/v4/users/username/{username}",
                    status: 200,
                    fault: Fault::Type { .. },
                    ..
                }
            ),
            "{wrong_type:?}"
        );
        assert!(
            matches!(
                bad_id.cause(),
                RequestError::Reply {
                    request: "GET /api/v4/users/username/{username}",
                    status: 200,
                    fault: Fault::Form("id"),
                    ..
                }
            ),
            "{bad_id:?}"
        );
        assert!(
            matches!(
                person.cause(),
                RequestError::Rule(rule)
                    if rule.downcast_ref::<NotBot>().is_some_and(|rule| rule.username == "teapot")
            ),
            "{person:?}"
        );
        assert!(
            matches!(
                missing.cause(),
                RequestError::Reply { fault: Fault::Missing(field), .. } if field == "username"
            ),
            "{missing:?}"
        );
        for error in [wrong_type, bad_id, person, missing] {
            assert!(error.changed_nothing(), "{error:?}");
            assert!(!error.to_string().contains(TOKEN), "{error:?}");
        }
    }

    #[test]
    fn a_ref_that_is_not_an_id_never_reaches_the_server() {
        let server = Server::start(Vec::<String>::new());

        let ended = Api::new(agent(), &Address::try_from(&url(server.base())).unwrap())
            .revoke(&credential(), "../users/me");

        assert!(ended.is_err());
        assert!(server.finish().is_empty());
    }
}
