//! A personal access token of Mattermost, of a bot or of the user of the credential, at the server in the `url` input.
//!
//! The requests are those of the Mattermost API reference at developers.mattermost.com/api-documentation.
//! A token is the 26 characters of a Mattermost ID, and so is the ID of the token, which the facts keep as the `ref`.

use crate::color::Brand;

use sauce::format::{Date, Name, Value};
use serde::Deserialize;
use serde_json::json;

use super::{
    Address, Check, Credential, Declaration, DeclarationError, Description, InputKey, Inputs, Made,
    Plugin, RequestError, Role, SecretSetting, UrlCheck,
    http::{self, Fault, agent, bearer},
    timestamp,
};

/// The credential in the words of "Personal access tokens" of the Mattermost docs, where a System Admin makes tokens for bots and other users.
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

/// The request that makes a token, which the errors about its reply name.
const CREATE_REQUEST: &str = "POST /api/v4/users/{user_id}/tokens";

/// The request that rolls a token, which the errors about its reply name.
const ROTATE_REQUEST: &str = "POST /api/v4/users/tokens/rotate";

/// The length of a Mattermost ID, which a token and the ID of a token both are.
const ID_LENGTH: usize = 26;

/// The first server version whose `POST /users/{user_id}/tokens` takes `expires_at`.
const EXPIRY_VERSION: (u32, u32) = (11, 9);

/// The first server version with `POST /users/tokens/rotate`.
const ROTATE_VERSION: (u32, u32) = (11, 10);

/// The header of every reply where the server gives its version, such as `11.10.0.12345.0a1b2c.false`.
const VERSION: &str = "x-version-id";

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

/// The account that the declaration names as a bot is a person, so the server would make a token that acts as that person.
///
/// `username` is the bot that the declaration names, never a name from a reply.
#[derive(Debug, thiserror::Error)]
#[error("{username} is a person at {host}, not a bot; sauce makes tokens only for bots")]
struct NotBot {
    host: String,
    username: String,
}

/// The settings of the plugin in the declaration.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// The secret that holds the address of the server.
    #[serde(rename = "url")]
    _url: SecretSetting,
    /// The secret that holds the credential.
    #[serde(rename = "credential")]
    _credential: Option<SecretSetting>,
    /// The username of the bot that owns the token, and with none the user of the credential.
    bot: Option<String>,
}

/// The part of a user that the plugin reads.
#[derive(Deserialize)]
struct User {
    id: String,
    #[serde(rename = "username")]
    _username: String,
    /// The server leaves it out for a person.
    #[serde(default)]
    is_bot: bool,
}

/// The reply to a request that makes or rolls a token.
#[derive(Deserialize)]
struct AccessToken {
    id: String,
    token: String,
    /// Unix milliseconds, and 0 or none for a token with no expiry.
    #[serde(default)]
    expires_at: u64,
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
        describe(name, declaration, inputs).map_err(DeclarationError::new)
    }

    fn inspect(&self, value: &Value) -> Result<(), &'static str> {
        if is_id(value.expose()) {
            Ok(())
        } else {
            Err("is not a Mattermost token; it is 26 characters of `a-z` and `0-9`")
        }
    }

    /// The host and port of the `url` input, which passed the check of its role.
    fn host(&self, inputs: &Inputs<'_>) -> Option<String> {
        Some(inputs.address("url")?.host().to_owned())
    }

    /// The address of the server with its path, because two servers can share a host under two paths.
    fn base(&self, inputs: &Inputs<'_>) -> Option<String> {
        Some(inputs.address("url")?.base().to_owned())
    }

    fn checks(&self) -> bool {
        true
    }

    /// `GET /api/v4/users/me` answers 401 for a token that does not work, and names the user of one that works.
    fn check(&self, value: &Value, inputs: &Inputs<'_>) -> Result<Check, RequestError> {
        check_at(&agent(), &address(inputs), value)
    }

    /// `GET /api/v4/system/ping` needs no login, and its reply gives the version of the server in `X-Version-Id`.
    fn check_url(&self) -> Option<UrlCheck> {
        Some(|address| {
            version_at(&agent(), address).map(|version| match version {
                Some((major, minor, patch)) => format!("Mattermost {major}.{minor}.{patch}"),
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
        make_at(&agent(), &address(inputs), credential, name, declaration)
    }

    /// From server 11.10 on, which has `POST /api/v4/users/tokens/rotate`.
    fn can_roll(&self, inputs: &Inputs<'_>) -> Result<bool, RequestError> {
        let version = version_at(&agent(), &address(inputs))?;
        Ok(version.is_some_and(|(major, minor, _)| (major, minor) >= ROTATE_VERSION))
    }

    fn roll(
        &self,
        credential: &Value,
        reference: &str,
        declaration: &Declaration,
        inputs: &Inputs<'_>,
    ) -> Result<Made, RequestError> {
        roll_at(
            &agent(),
            &address(inputs),
            credential,
            reference,
            declaration,
        )
    }

    fn revoke(
        &self,
        credential: &Value,
        reference: &str,
        inputs: &Inputs<'_>,
    ) -> Result<(), RequestError> {
        revoke_at(&agent(), &address(inputs), credential, reference)
    }
}

/// The address of the server, which every request needs and `sauce` gives after the check of its shape.
fn address<'a>(inputs: &Inputs<'a>) -> Address<'a> {
    inputs
        .address("url")
        .expect("sauce gives the inputs of a declaration that describe passed")
}

fn settings(declaration: &Declaration) -> Result<Settings, SettingsError> {
    let settings = Settings::deserialize(&declaration.settings).map_err(SettingsError::Shape)?;
    if let Some(bot) = settings.bot.as_ref().filter(|bot| !is_username(bot)) {
        return Err(SettingsError::Bot(bot.clone()));
    }
    Ok(settings)
}

fn describe(
    name: &Name,
    declaration: &Declaration,
    inputs: &Inputs<'_>,
) -> Result<Description, SettingsError> {
    let settings = settings(declaration)?;
    if let Some(days) = declaration.days
        && Date::today().after(days.get()).is_none()
    {
        return Err(SettingsError::Days(days.get()));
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
    let label = label(name);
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

/// The description of a new token: the name of the secret and the day, so that the tokens of one secret tell apart on the page.
fn label(name: &Name) -> String {
    format!("{name} {}", Date::today())
}

fn is_id(text: &[u8]) -> bool {
    text.len() == ID_LENGTH
        && text
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

fn is_username(text: &str) -> bool {
    (3..=22).contains(&text.len())
        && text.as_bytes()[0].is_ascii_lowercase()
        && text.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-_".contains(&byte)
        })
}

/// The version of the server at `address` from the reply of `GET /api/v4/system/ping`, as its first three numbers, or `None` when the reply has none.
fn version_at(
    agent: &ureq::Agent,
    address: &Address,
) -> Result<Option<(u32, u32, u32)>, RequestError> {
    let reply = agent
        .get(format!("{}/api/v4/system/ping", address.base()))
        .call()
        .map_err(|source| http::reach(address.host(), source))?;
    if reply.status().as_u16() != 200 {
        return Err(RequestError::Status {
            host: address.host().to_owned(),
            status: reply.status().as_u16(),
        });
    }
    let version = reply
        .headers()
        .get(VERSION)
        .and_then(|header| header.to_str().ok())
        .and_then(|header| {
            let mut numbers = header.split('.').map(str::parse::<u32>);
            Some((
                numbers.next()?.ok()?,
                numbers.next()?.ok()?,
                numbers.next()?.ok()?,
            ))
        });
    Ok(version)
}

fn check_at(agent: &ureq::Agent, address: &Address, value: &Value) -> Result<Check, RequestError> {
    let (status, body) = http::read(
        address.host(),
        agent
            .get(format!("{}/api/v4/users/me", address.base()))
            .header("Authorization", bearer(value))
            .call(),
    )?;
    match status {
        200 => {
            parse::<User>(address, "GET /api/v4/users/me", status, &body)?;
            Ok(Check::Works {
                expires: None,
                reference: None,
            })
        }
        401 => Ok(Check::Refused),
        status => Err(RequestError::Status {
            host: address.host().to_owned(),
            status,
        }),
    }
}

/// Makes a token for the bot of the declaration, or for the user of `credential`, with an expiry from server 11.9 on.
fn make_at(
    agent: &ureq::Agent,
    address: &Address,
    credential: &Value,
    name: &Name,
    declaration: &Declaration,
) -> Result<Made, RequestError> {
    let version = version_at(agent, address).map_err(RequestError::unsent)?;
    let settings = settings(declaration)
        .expect("`describe` passed the declaration before sauce asked to make a token");
    let user = owner_at(agent, address, credential, settings.bot).map_err(RequestError::unsent)?;
    let mut request = json!({ "description": label(name) });
    if let Some(expires_at) = expires_at(address, version, declaration)? {
        request["expires_at"] = expires_at.into();
    }
    let (status, body) = http::read(
        address.host(),
        agent
            .post(format!(
                "{}/api/v4/users/{}/tokens",
                address.base(),
                user.id
            ))
            .header("Authorization", bearer(credential))
            .content_type("application/json")
            .send(request.to_string()),
    )?;
    // The 11.10.1 handler writes the token with no status, which is 200, and the API reference names 201, so both count.
    expect(address, status, &[200, 201])?;
    made(address, CREATE_REQUEST, status, &body)
}

/// The bot `bot`, or the user of `credential` with no bot, which owns the token that `make_at` makes.
fn owner_at(
    agent: &ureq::Agent,
    address: &Address,
    credential: &Value,
    bot: Option<String>,
) -> Result<User, RequestError> {
    let base = address.base();
    let (user, user_request) = match &bot {
        Some(bot) => (
            format!("{base}/api/v4/users/username/{bot}"),
            "GET /api/v4/users/username/{username}",
        ),
        None => (format!("{base}/api/v4/users/me"), "GET /api/v4/users/me"),
    };
    let (status, body) = http::read(
        address.host(),
        agent
            .get(user)
            .header("Authorization", bearer(credential))
            .call(),
    )?;
    expect(address, status, &[200])?;
    let user = parse::<User>(address, user_request, status, &body)?;
    if let Some(bot) = bot.filter(|_| !user.is_bot) {
        return Err(RequestError::rule(NotBot {
            host: address.host().to_owned(),
            // The declaration names the bot, and the reply of the server is never quoted.
            username: bot,
        }));
    }
    if !is_id(user.id.as_bytes()) {
        return Err(malformed(address, user_request, status, "id"));
    }
    Ok(user)
}

/// Gives the token `reference` a new value with `POST /api/v4/users/tokens/rotate`, which a server of 11.10 or later has.
///
/// A server that rolls is past 11.9, so the request has the expiry whenever the declaration has days.
fn roll_at(
    agent: &ureq::Agent,
    address: &Address,
    credential: &Value,
    reference: &str,
    declaration: &Declaration,
) -> Result<Made, RequestError> {
    let reference = token_id(address, reference)?;
    let mut request = json!({ "token_id": reference });
    if let Some(days) = declaration.days {
        request["expires_at"] = (timestamp::end(address.host(), days)? * 1000).into();
    }
    let (status, body) = http::read(
        address.host(),
        agent
            .post(format!("{}/api/v4/users/tokens/rotate", address.base()))
            .header("Authorization", bearer(credential))
            .content_type("application/json")
            .send(request.to_string()),
    )?;
    expect(address, status, &[200])?;
    made(address, ROTATE_REQUEST, status, &body)
}

/// Ends the token `reference` with `POST /api/v4/users/tokens/revoke`.
fn revoke_at(
    agent: &ureq::Agent,
    address: &Address,
    credential: &Value,
    reference: &str,
) -> Result<(), RequestError> {
    let request = json!({ "token_id": token_id(address, reference)? });
    let (status, _) = http::read(
        address.host(),
        agent
            .post(format!("{}/api/v4/users/tokens/revoke", address.base()))
            .header("Authorization", bearer(credential))
            .content_type("application/json")
            .send(request.to_string()),
    )?;
    expect(address, status, &[200])
}

/// The expiry in Unix milliseconds `days` from now, for a server of at least version `EXPIRY_VERSION`.
fn expires_at(
    address: &Address,
    version: Option<(u32, u32, u32)>,
    declaration: &Declaration,
) -> Result<Option<u64>, RequestError> {
    let (Some((major, minor, _)), Some(days)) = (version, declaration.days) else {
        return Ok(None);
    };
    if (major, minor) < EXPIRY_VERSION {
        return Ok(None);
    }
    Ok(Some(timestamp::end(address.host(), days)? * 1000))
}

fn made(
    address: &Address,
    request: &'static str,
    status: u16,
    body: &str,
) -> Result<Made, RequestError> {
    let token = parse::<AccessToken>(address, request, status, body)?;
    if !is_id(token.token.as_bytes()) {
        return Err(malformed(address, request, status, "token"));
    }
    if !is_id(token.id.as_bytes()) {
        return Err(malformed(address, request, status, "id"));
    }
    Ok(Made {
        value: Value::from(token.token.into_bytes()),
        reference: token.id,
        expires: (token.expires_at > 0)
            .then(|| Date::from_unix(token.expires_at / 1000))
            .flatten(),
    })
}

/// A `ref` that is a Mattermost ID, which is the only text that goes into a request.
fn token_id<'a>(address: &Address, reference: &'a str) -> Result<&'a str, RequestError> {
    if is_id(reference.as_bytes()) {
        Ok(reference)
    } else {
        Err(RequestError::Reference {
            host: address.host().to_owned(),
            reference: reference.to_owned(),
        })
    }
}

/// The error for the reply to `request` with `status` whose `field` is not a Mattermost ID.
fn malformed(
    address: &Address,
    request: &'static str,
    status: u16,
    field: &'static str,
) -> RequestError {
    RequestError::Reply {
        host: address.host().to_owned(),
        request,
        status,
        fault: Fault::Form(field),
    }
}

/// Refuses a reply whose status is none of `wanted`.
///
/// A Mattermost error names a text ID and no number, and its message can quote the request, so the error keeps the status only.
fn expect(address: &Address, status: u16, wanted: &[u16]) -> Result<(), RequestError> {
    match status {
        status if wanted.contains(&status) => Ok(()),
        400 | 401 | 403 | 404 => Err(RequestError::Refused {
            host: address.host().to_owned(),
            status,
            codes: Vec::new(),
        }),
        status => Err(RequestError::Status {
            host: address.host().to_owned(),
            status,
        }),
    }
}

/// `body`, the reply to `request` with `status`, read as `T`; its error names the request and what is wrong, and never a value of the reply.
fn parse<'a, T: Deserialize<'a>>(
    address: &Address,
    request: &'static str,
    status: u16,
    body: &'a str,
) -> Result<T, RequestError> {
    http::reply(address.host(), request, status, body)
}

#[cfg(test)]
mod tests {
    use sauce::format::{Name, Value};

    use super::{
        Address, Declaration, Inputs, MattermostToken, NotBot, Plugin, RequestError, make_at,
        revoke_at, roll_at,
    };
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

            let made = make_at(
                &agent(),
                &Address::try_from(&url(server.base())).unwrap(),
                &credential(),
                &name(),
                &declaration(Some(90)),
            )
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
        let rolled = roll_at(
            &agent(),
            &Address::try_from(&url(newer.base())).unwrap(),
            &credential(),
            TOKEN_ID,
            &declaration(None),
        )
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

        let made = make_at(
            &agent(),
            &Address::try_from(&url(server.base())).unwrap(),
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
            make_at(
                &agent(),
                &Address::try_from(&url(server.base())).unwrap(),
                &credential(),
                &name(),
                declaration,
            )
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
            // Each one fails before the request that makes the token.
            assert!(error.changed_nothing(), "{error:?}");
            assert!(!error.to_string().contains(TOKEN), "{error:?}");
        }
    }

    #[test]
    fn a_ref_that_is_not_an_id_never_reaches_the_server() {
        let server = Server::start(Vec::<String>::new());

        let ended = revoke_at(
            &agent(),
            &Address::try_from(&url(server.base())).unwrap(),
            &credential(),
            "../users/me",
        );

        assert!(ended.is_err());
        assert!(server.finish().is_empty());
    }
}
