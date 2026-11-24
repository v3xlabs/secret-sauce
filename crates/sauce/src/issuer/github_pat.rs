//! A fine-grained GitHub personal access token.
//!
//! GitHub has no API that makes one, so the plugin prints a link to the page that makes it, with every field but the repositories filled in.
//! The parameters of the link are in "Pre-filling fine-grained personal access token details using URL parameters" of the GitHub docs.

use crate::color::Brand;
use std::{collections::BTreeMap, fmt::Write as _};

use sauce::format::{Date, Name, Value};
use serde::Deserialize;

use super::{
    Check, Declaration, DeclarationError, Description, Inputs, Plugin, RequestError, http,
};

/// The host of the GitHub API, the only host that gets the token.
const HOST: &str = "api.github.com";

/// The address that names the user of the token, which a fine-grained token reads with no permission.
const USER: &str = "https://api.github.com/user";

/// The header where GitHub gives the expiry of the token of the request, such as `2027-02-22 10:15:00 UTC`.
const EXPIRATION: &str = "github-authentication-token-expiration";

/// The version of the REST API whose replies `check` reads.
const API_VERSION: &str = "2022-11-28";

/// The request of `check`, which the errors about its reply name.
const REQUEST: &str = "GET /user";

const NEW_TOKEN: &str = "https://github.com/settings/personal-access-tokens/new";

/// The longest name of a token that GitHub takes.
const LONGEST_NAME: usize = 40;

/// The longest lifetime that GitHub takes in `expires_in`.
const LONGEST_DAYS: u16 = 366;

/// The longest description that the link takes, in characters.
const LONGEST_DESCRIPTION: usize = 1024;

const PREFIX: &str = "github_pat_";

/// The longest name of a GitHub user or organization.
const LONGEST_ACCOUNT: usize = 39;

const READ: &[Access] = &[Access::Read];
const WRITE: &[Access] = &[Access::Write];
const READ_WRITE: &[Access] = &[Access::Read, Access::Write];
const ALL: &[Access] = &[Access::Read, Access::Write, Access::Admin];

/// Each permission that the link takes and its access levels, from the tables of the GitHub docs on 2026-11-24.
///
/// A name that is not here is refused, so a permission that GitHub adds later needs a line here.
const PERMISSIONS: &[(&str, &[Access])] = &[
    ("actions", READ_WRITE),
    ("actions_variables", READ_WRITE),
    ("administration", READ_WRITE),
    ("artifact_metadata", READ_WRITE),
    ("attestations", READ_WRITE),
    ("blocking", READ_WRITE),
    ("code_quality", READ_WRITE),
    ("codespaces", READ_WRITE),
    ("codespaces_lifecycle_admin", READ_WRITE),
    ("codespaces_metadata", READ),
    ("codespaces_secrets", WRITE),
    ("codespaces_user_secrets", READ_WRITE),
    ("contents", READ_WRITE),
    ("copilot_editor_context", READ),
    ("copilot_messages", READ),
    ("copilot_requests", WRITE),
    ("dependabot_secrets", READ_WRITE),
    ("deployments", READ_WRITE),
    ("discussions", READ_WRITE),
    ("emails", READ_WRITE),
    ("environments", READ_WRITE),
    ("followers", READ_WRITE),
    ("gists", WRITE),
    ("git_signing_ssh_public_keys", READ_WRITE),
    ("gpg_keys", READ_WRITE),
    ("interaction_limits", READ_WRITE),
    ("issue_types", READ_WRITE),
    ("issues", READ_WRITE),
    ("keys", READ_WRITE),
    ("knowledge_bases", READ_WRITE),
    ("members", READ_WRITE),
    ("merge_queues", READ_WRITE),
    ("metadata", READ),
    ("organization_actions_variables", READ_WRITE),
    ("organization_administration", READ_WRITE),
    ("organization_announcement_banners", READ_WRITE),
    ("organization_api_insights", READ),
    ("organization_campaigns", READ_WRITE),
    ("organization_code_scanning_dismissal_requests", READ_WRITE),
    ("organization_codespaces", READ_WRITE),
    ("organization_codespaces_secrets", READ_WRITE),
    ("organization_codespaces_settings", READ_WRITE),
    ("organization_copilot_seat_management", READ_WRITE),
    ("organization_custom_org_roles", READ_WRITE),
    ("organization_custom_properties", ALL),
    ("organization_custom_roles", READ_WRITE),
    ("organization_dependabot_secrets", READ_WRITE),
    ("organization_events", READ),
    ("organization_hooks", READ_WRITE),
    ("organization_knowledge_bases", READ_WRITE),
    ("organization_models", READ),
    ("organization_network_configurations", READ_WRITE),
    ("organization_plan", READ),
    ("organization_private_registries", READ_WRITE),
    ("organization_projects", ALL),
    ("organization_secrets", READ_WRITE),
    ("organization_self_hosted_runners", READ_WRITE),
    ("organization_user_blocking", READ_WRITE),
    ("pages", READ_WRITE),
    ("plan", READ),
    ("private_repository_invitations", READ),
    ("profile", WRITE),
    ("pull_requests", READ_WRITE),
    ("repository_advisories", READ_WRITE),
    ("repository_custom_properties", READ_WRITE),
    ("repository_hooks", READ_WRITE),
    ("secret_scanning_alerts", READ_WRITE),
    ("secrets", READ_WRITE),
    ("security_events", READ_WRITE),
    ("starring", READ_WRITE),
    ("statuses", READ_WRITE),
    ("team_discussions", READ_WRITE),
    ("user_events", READ),
    ("user_models", READ),
    ("vulnerability_alerts", READ_WRITE),
    ("watching", READ_WRITE),
    ("workflows", WRITE),
];

#[derive(Debug, thiserror::Error)]
enum SettingsError {
    #[error("{0}")]
    Shape(#[source] serde_json::Error),
    #[error("it has {0} = null; leave the key out instead")]
    Null(String),
    #[error("its description is {0} characters; GitHub takes at most {LONGEST_DESCRIPTION}")]
    Description(usize),
    #[error("it has no days; set days to 1 to {LONGEST_DAYS}")]
    NoDays,
    #[error("days = {0} is out of range; GitHub takes 1 to {LONGEST_DAYS}")]
    Days(u16),
    #[error("it has the permission {0:?}; sauce does not know this GitHub permission")]
    Permission(String),
    #[error("it has {permission} = {access:?}; GitHub takes {permission} at {levels}")]
    Access {
        permission: String,
        access: &'static str,
        levels: String,
    },
    #[error(
        "it has the account {0:?}; a GitHub account is 1 to {LONGEST_ACCOUNT} letters, digits and `-`"
    )]
    Account(String),
    #[error(
        "it has the repository {0:?}; a GitHub repository name is letters, digits, `.`, `_` and `-`"
    )]
    Repository(String),
}

pub struct GithubPat;

/// The settings of the plugin in the declaration.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// The user or organization that owns the repositories, and the account of the user when it is not set.
    account: Option<String>,
    description: Option<String>,
    #[serde(default)]
    permissions: BTreeMap<String, Access>,
    /// The repositories to pick on the page, because the link cannot select them.
    repositories: Option<Vec<String>>,
}

/// The part of the reply of `GET /user` that `check` validates.
#[derive(Deserialize)]
struct User {
    #[serde(rename = "login")]
    _login: String,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Access {
    Read,
    Write,
    Admin,
}

impl Access {
    fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Admin => "admin",
        }
    }
}

impl Plugin for GithubPat {
    fn r#type(&self) -> &'static str {
        "github-pat"
    }

    fn brand(&self) -> Brand {
        Brand {
            rgb: [130, 80, 223],
            index: 98,
        }
    }

    fn describe(
        &self,
        name: &Name,
        declaration: &Declaration,
        _: &Inputs<'_>,
    ) -> Result<Description, DeclarationError> {
        describe(name, declaration).map_err(DeclarationError::new)
    }

    fn inspect(&self, value: &Value) -> Result<(), &'static str> {
        inspect(value)
    }

    fn host(&self, _: &Inputs<'_>) -> Option<String> {
        Some(HOST.to_owned())
    }

    fn checks(&self) -> bool {
        true
    }

    /// GitHub answers 401 for a token that does not work, and gives the expiry of one that works in a header.
    fn check(&self, value: &Value, _: &Inputs<'_>) -> Result<Check, RequestError> {
        check_at(
            &ureq::Agent::new_with_config(http::config().build()),
            USER,
            value,
        )
    }
}

fn describe(name: &Name, declaration: &Declaration) -> Result<Description, SettingsError> {
    if let Some(key) = declaration
        .settings
        .iter()
        .find_map(|(key, value)| value.is_null().then_some(key))
    {
        return Err(SettingsError::Null(key.clone()));
    }
    let settings: Settings =
        serde_json::from_value(serde_json::Value::Object(declaration.settings.clone()))
            .map_err(SettingsError::Shape)?;
    if let Some(length) = settings
        .description
        .as_ref()
        .map(|description| description.chars().count())
        .filter(|length| *length > LONGEST_DESCRIPTION)
    {
        return Err(SettingsError::Description(length));
    }
    let days = declaration.days.ok_or(SettingsError::NoDays)?.get();
    if days > LONGEST_DAYS {
        return Err(SettingsError::Days(days));
    }
    for (permission, access) in &settings.permissions {
        let (_, levels) = PERMISSIONS
            .iter()
            .find(|(known, _)| known == permission)
            .ok_or_else(|| SettingsError::Permission(permission.clone()))?;
        if !levels.contains(access) {
            return Err(SettingsError::Access {
                permission: permission.clone(),
                access: access.as_str(),
                levels: levels
                    .iter()
                    .map(|level| level.as_str())
                    .collect::<Vec<_>>()
                    .join(" or "),
            });
        }
    }
    if let Some(account) = settings.account.as_ref().filter(|account| {
        !(1..=LONGEST_ACCOUNT).contains(&account.len())
            || !account
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return Err(SettingsError::Account(account.clone()));
    }
    if let Some(repository) = settings.repositories.iter().flatten().find(|repository| {
        repository.is_empty()
            || !repository
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    }) {
        return Err(SettingsError::Repository(repository.clone()));
    }

    let token_name: String = name.as_str().chars().take(LONGEST_NAME).collect();
    let mut link = format!("{NEW_TOKEN}?name={}", http::encode(&token_name));
    if let Some(description) = &settings.description {
        write!(link, "&description={}", http::encode(description))
            .expect("a String takes any text");
    }
    if let Some(account) = &settings.account {
        write!(link, "&target_name={}", http::encode(account)).expect("a String takes any text");
    }
    write!(link, "&expires_in={days}").expect("a String takes any text");
    for (permission, access) in &settings.permissions {
        write!(link, "&{permission}={}", access.as_str()).expect("a String takes any text");
    }

    let mut steps = vec![format!("Open {link}")];
    if let Some(repositories) = settings.repositories.filter(|list| !list.is_empty()) {
        steps.push(format!(
            "Under Repository access, choose Only select repositories, and pick {}.",
            repositories.join(", ")
        ));
    }
    steps.push(String::from("Generate the token and copy it."));
    let owner = settings
        .account
        .unwrap_or_else(|| String::from("your account"));
    Ok(Description {
        summary: format!("fine-grained GitHub token, {owner}, {days} days"),
        steps,
        longest: None,
    })
}

fn inspect(value: &Value) -> Result<(), &'static str> {
    let value = value.expose();
    match value.strip_prefix(PREFIX.as_bytes()) {
        Some(rest)
            if !rest.is_empty()
                && rest
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_') =>
        {
            Ok(())
        }
        _ if value.starts_with(b"ghp_") => Err(
            "is a classic GitHub token; this declaration needs a fine-grained token, which starts with github_pat_",
        ),
        _ => Err("is not a fine-grained GitHub token; it starts with github_pat_"),
    }
}

/// The check of [`GithubPat`] with `agent` at the address of `GET /user`, which only a test changes.
fn check_at(agent: &ureq::Agent, user: &str, value: &Value) -> Result<Check, RequestError> {
    let reach = |source| RequestError::Reach {
        host: HOST.into(),
        source,
    };
    let token = std::str::from_utf8(value.expose())
        .expect("`inspect` passes only ASCII letters, digits and `_`");
    let mut reply = agent
        .get(user)
        .header("Accept", "application/vnd.github+json")
        .header("Authorization", format!("Bearer {token}"))
        .header("X-GitHub-Api-Version", API_VERSION)
        .call()
        .map_err(reach)?;
    let status = reply.status().as_u16();
    match status {
        200 => {}
        401 => return Ok(Check::Refused),
        status => {
            return Err(RequestError::Status {
                host: HOST.into(),
                status,
            });
        }
    }
    let expires = reply
        .headers()
        .get(EXPIRATION)
        .map(|header| {
            expiry(header.as_bytes()).ok_or(RequestError::Expiry {
                host: HOST.into(),
                request: REQUEST,
                status,
            })
        })
        .transpose()?;
    let body = reply.body_mut().read_to_string().map_err(reach)?;
    http::reply::<User>(HOST, REQUEST, status, &body)?;
    Ok(Check::Works {
        expires,
        reference: None,
    })
}

/// The date of an expiry header, in the zone that the header names.
fn expiry(header: &[u8]) -> Option<Date> {
    std::str::from_utf8(header)
        .ok()
        .and_then(|text| text.split(' ').next()?.parse().ok())
}

#[cfg(test)]
mod tests {
    use sauce::format::Value;

    use super::{
        Check, Declaration, RequestError, check_at, describe,
        http::{
            Fault,
            testing::{Server, agent, reply},
        },
        inspect,
    };

    const TOKEN: &str = "github_pat_11ABCDEFG0aBcD_eFgH";

    fn declaration(json: serde_json::Value) -> Declaration {
        serde_json::from_value(json).unwrap()
    }

    fn token() -> Value {
        Value::from(TOKEN.as_bytes().to_vec())
    }

    #[test]
    fn a_token_that_github_takes_works_until_the_date_of_the_header() {
        let server = Server::start([
            "HTTP/1.1 200 OK\r\ngithub-authentication-token-expiration: 2027-02-22 10:15:00 UTC\r\ncontent-type: application/json\r\ncontent-length: 25\r\nconnection: close\r\n\r\n{\"login\":\"luc\",\"id\":1234}",
        ]);
        let user = format!("{}/user", server.base());

        let reply = check_at(&agent(), &user, &token()).unwrap();

        let request = server.finish();
        assert_eq!(request[0].line, "GET /user HTTP/1.1");
        assert_eq!(
            request[0].header("authorization"),
            Some(format!("Bearer {TOKEN}").as_str())
        );
        let Check::Works { expires, .. } = reply else {
            panic!("GitHub took the token");
        };
        assert_eq!(expires, Some("2027-02-22".parse().unwrap()));
    }

    #[test]
    fn a_token_that_github_refuses_does_not_work() {
        let server = Server::start([
            "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
        ]);
        let user = format!("{}/user", server.base());

        let reply = check_at(&agent(), &user, &token()).unwrap();

        server.finish();
        assert!(matches!(reply, Check::Refused));
    }

    #[test]
    fn a_redirect_is_not_followed() {
        let server = Server::start([
            "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:9/user\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        ]);
        let user = format!("{}/user", server.base());

        let reply = check_at(&agent(), &user, &token());

        server.finish();
        assert!(
            matches!(reply, Err(RequestError::Status { status: 302, .. })),
            "{reply:?}"
        );
    }

    #[test]
    fn a_reply_or_an_expiry_of_another_shape_names_the_request_and_never_a_value() {
        let server = Server::start([
            reply("200 OK", r#""github_pat_SECRETSECRET""#),
            "HTTP/1.1 200 OK\r\ngithub-authentication-token-expiration: github_pat_SECRETSECRET\r\ncontent-type: application/json\r\ncontent-length: 15\r\nconnection: close\r\n\r\n{\"login\":\"luc\"}".to_owned(),
        ]);
        let user = format!("{}/user", server.base());

        let wrong = check_at(&agent(), &user, &token());
        let expiry = check_at(&agent(), &user, &token());

        server.finish();
        let (Err(wrong), Err(expiry)) = (wrong, expiry) else {
            panic!("neither reply is what the plugin reads");
        };
        assert!(
            matches!(
                &wrong,
                RequestError::Reply {
                    request: "GET /user",
                    status: 200,
                    fault: Fault::Type { .. },
                    ..
                }
            ),
            "{wrong:?}"
        );
        assert!(
            matches!(
                &expiry,
                RequestError::Expiry { host, request: "GET /user", status: 200 }
                    if host == "api.github.com"
            ),
            "{expiry:?}"
        );
        for error in [wrong, expiry] {
            assert!(!error.to_string().contains("SECRET"), "{error:?}");
        }
    }

    #[test]
    fn link_fills_every_declared_field() {
        let declaration = declaration(serde_json::json!({
            "type": "github-pat",
            "account": "v3xlabs",
            "description": "Teapot reads & writes",
            "permissions": { "contents": "read", "pull_requests": "write" },
            "repositories": ["teapot"],
            "days": 90
        }));

        let description = describe(&"github/pat".parse().unwrap(), &declaration).unwrap();

        assert_eq!(
            description.steps[0],
            "Open https://github.com/settings/personal-access-tokens/new?name=github%2Fpat&description=Teapot%20reads%20%26%20writes&target_name=v3xlabs&expires_in=90&contents=read&pull_requests=write"
        );
        assert!(description.steps[1].contains("teapot"));
    }

    #[test]
    fn days_outside_what_github_takes_are_refused() {
        for (days, refused) in [(None, true), (Some(366), false), (Some(367), true)] {
            let mut json = serde_json::json!({ "type": "github-pat" });
            if let Some(days) = days {
                json["days"] = days.into();
            }

            let result = describe(&"github/pat".parse().unwrap(), &declaration(json));

            assert_eq!(result.is_err(), refused, "{days:?}");
        }
    }

    #[test]
    fn settings_that_github_or_the_terminal_cannot_take_are_refused() {
        for (settings, refused) in [
            (
                serde_json::json!({ "permissions": { "metadata": "read" } }),
                false,
            ),
            (
                serde_json::json!({ "permissions": { "metadata": "write" } }),
                true,
            ),
            (
                serde_json::json!({ "permissions": { "workflows": "write" } }),
                false,
            ),
            (
                serde_json::json!({ "permissions": { "expires_in": "read" } }),
                true,
            ),
            (
                serde_json::json!({ "permissions": { "organization_projects": "admin" } }),
                false,
            ),
            (serde_json::json!({ "account": "v3x-labs" }), false),
            (
                serde_json::json!({ "account": "v3xlabs\n  4. Paste" }),
                true,
            ),
            (
                serde_json::json!({ "repositories": ["secret-sauce", "a.b_c"] }),
                false,
            ),
            (
                serde_json::json!({ "repositories": ["teapot\u{1b}[2K"] }),
                true,
            ),
            (serde_json::json!({ "account": null }), true),
            (
                serde_json::json!({ "description": "d".repeat(1024) }),
                false,
            ),
            (serde_json::json!({ "description": "d".repeat(1025) }), true),
        ] {
            let mut json = serde_json::json!({ "type": "github-pat", "days": 30 });
            json.as_object_mut()
                .unwrap()
                .extend(settings.as_object().unwrap().clone());

            let result = describe(&"github/pat".parse().unwrap(), &declaration(json));

            assert_eq!(result.is_err(), refused, "{settings}");
        }
    }

    #[test]
    fn only_a_fine_grained_token_passes() {
        for (value, passes) in [
            ("github_pat_11ABCDEFG0aBcD_eFgH", true),
            ("github_pat_", false),
            ("github_pat_abc def", false),
            ("ghp_abcdef0123456789", false),
            ("https://github.com", false),
        ] {
            let result = inspect(&Value::from(value.as_bytes().to_vec()));

            assert_eq!(result.is_ok(), passes, "{value}");
        }
    }
}
