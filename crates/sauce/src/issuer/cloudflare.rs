//! A Cloudflare user API token, which Cloudflare scopes to zones with the permission groups of a policy.
//!
//! Without a credential the plugin prints a link to the dashboard page that makes the token, with every field filled in.
//! With one, it makes, changes and revokes the token through the API, as "Create tokens via API" of the Cloudflare docs says.
//! The shapes of a token are on "Token formats" there.

use crate::color::Brand;
use sauce::format::{Date, Name, Value};
use serde_json::json;

use super::{
    Check, Credential, Declaration, DeclarationError, Description, InputKey, Inputs, Made, Plan,
    Plugin, RequestError, Role,
    cloudflare_api::{Api, BASE, HOST, LONGEST_TOKEN, TokenId, Verified},
    cloudflare_settings::Settings,
    http::agent,
    timestamp::{self, later},
};

/// The credential in the words of "Create tokens via API" of the Cloudflare docs, where the "Create additional tokens" template is the only place that gives User > API Tokens > Edit.
const CREDENTIAL: Credential = Credential {
    label: "Cloudflare API token",
    kind: "an API Tokens Edit token (template: \"Create additional tokens\")",
    page: Some("https://dash.cloudflare.com/profile/api-tokens"),
};

/// The start of a user API token that Cloudflare makes since 2026, which a checksum ends.
const USER_PREFIX: &[u8] = b"cfut_";

/// The start of an account API token, which `GET /user/tokens/verify` does not know.
const ACCOUNT_PREFIX: &[u8] = b"cfat_";

/// The start of a global API key, which is no token.
const KEY_PREFIX: &[u8] = b"cfk_";

/// The characters of a user API token before the checksum, and all the characters of one that Cloudflare made before 2026.
const BODY_LENGTH: usize = 40;

pub struct CloudflareToken;

impl Plugin for CloudflareToken {
    fn r#type(&self) -> &'static str {
        "cloudflare-token"
    }

    fn brand(&self) -> Brand {
        Brand {
            rgb: [224, 109, 16],
            index: 166,
        }
    }

    fn reads(&self) -> &'static [InputKey] {
        &[InputKey {
            key: "credential",
            role: Role::Credential,
        }]
    }

    fn describe(
        &self,
        name: &Name,
        declaration: &Declaration,
        _inputs: &Inputs<'_>,
    ) -> Result<Description, DeclarationError> {
        Settings::try_from(declaration)
            .and_then(|settings| settings.describe(name, declaration.days))
            .map_err(DeclarationError::new)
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

    /// Cloudflare answers 401 for a token that it does not know, and gives the status and the expiry of one that it does.
    fn check(&self, value: &Value, _: &Inputs<'_>) -> Result<Check, RequestError> {
        check_at(&agent(), BASE, value)
    }

    fn credential(&self) -> Option<Credential> {
        Some(CREDENTIAL)
    }

    fn longest(&self) -> Option<usize> {
        Some(LONGEST_TOKEN)
    }

    fn make(
        &self,
        credential: &Value,
        name: &Name,
        declaration: &Declaration,
        _: &Inputs<'_>,
    ) -> Result<Made, RequestError> {
        make_at(&agent(), BASE, credential, name, declaration)
    }

    fn plan(&self, renew: bool) -> Plan {
        Plan::Api { renew }
    }

    fn update(
        &self,
        credential: &Value,
        reference: &str,
        name: &Name,
        declaration: &Declaration,
        renew: bool,
        _: &Inputs<'_>,
    ) -> Result<Option<Date>, RequestError> {
        update_at(
            &agent(),
            BASE,
            credential,
            reference,
            name,
            declaration,
            renew,
        )
    }

    fn revoke(
        &self,
        credential: &Value,
        reference: &str,
        _: &Inputs<'_>,
    ) -> Result<(), RequestError> {
        revoke_at(&agent(), BASE, credential, reference)
    }
}

/// The characters of a token, which has no whitespace.
fn is_token_text(text: &[u8]) -> bool {
    text.iter()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(byte))
}

fn inspect(value: &Value) -> Result<(), &'static str> {
    let value = value.expose();
    match value.strip_prefix(USER_PREFIX) {
        Some(rest)
            if rest.len() > BODY_LENGTH && value.len() <= LONGEST_TOKEN && is_token_text(rest) =>
        {
            Ok(())
        }
        _ if value.len() == BODY_LENGTH && is_token_text(value) => Ok(()),
        _ if value.starts_with(ACCOUNT_PREFIX) => Err(
            "is an account API token; this declaration needs a user API token, which starts with cfut_",
        ),
        _ if value.starts_with(KEY_PREFIX) => Err(
            "is a global API key; this declaration needs a user API token, which starts with cfut_",
        ),
        _ => Err(
            "is not a Cloudflare user API token; it starts with cfut_, or is 40 letters, digits, `-` and `_`",
        ),
    }
}

/// The check of [`CloudflareToken`] with `agent` at the address `base` of the API, which only a test changes.
fn check_at(agent: &ureq::Agent, base: &str, value: &Value) -> Result<Check, RequestError> {
    let Some(token) = Api::new(agent, base)
        .verify(value)?
        .filter(Verified::active)
    else {
        return Ok(Check::Refused);
    };
    Ok(Check::Works {
        expires: token.expires,
        reference: Some(token.id),
    })
}

/// The make of [`CloudflareToken`] with `agent` at the address `base` of the API, which only a test changes.
fn make_at(
    agent: &ureq::Agent,
    base: &str,
    credential: &Value,
    name: &Name,
    declaration: &Declaration,
) -> Result<Made, RequestError> {
    let api = Api::new(agent, base);
    let groups = api
        .permission_groups(credential)
        .map_err(RequestError::unsent)?;
    let mut body = Settings::checked(declaration).body(name, &groups)?;
    if let Some(days) = declaration.days {
        body.insert("expires_on".to_owned(), json!(later(HOST, days)?));
    }
    let created = api.create(credential, &body)?;
    Ok(Made {
        // The token exists at Cloudflare now, so an expiry that does not parse must not lose its value; the record keeps no expiry then.
        expires: created.expires_on.as_deref().and_then(timestamp::date),
        value: Value::from(created.value.into_bytes()),
        reference: created.id,
    })
}

/// The update of [`CloudflareToken`] with `agent` at the address `base` of the API, which only a test changes.
///
/// A `PUT` of Cloudflare takes the whole token, so the body is the one that `make` sends, with the status and the exact expiry that the token has.
/// With `renew` the expiry is the days from now, or none when the declaration has no `days`.
fn update_at(
    agent: &ureq::Agent,
    base: &str,
    credential: &Value,
    reference: &str,
    name: &Name,
    declaration: &Declaration,
    renew: bool,
) -> Result<Option<Date>, RequestError> {
    let id = TokenId::try_from(reference)?;
    let api = Api::new(agent, base);
    let details = api.details(credential, &id).map_err(RequestError::unsent)?;
    let groups = api
        .permission_groups(credential)
        .map_err(RequestError::unsent)?;
    let mut body = Settings::checked(declaration).body(name, &groups)?;
    body.insert("status".to_owned(), json!(details.status));
    let expires_on = if renew {
        declaration.days.map(|days| later(HOST, days)).transpose()?
    } else {
        details.expires_on
    };
    if let Some(expires_on) = &expires_on {
        body.insert("expires_on".to_owned(), json!(expires_on));
    }
    api.update(credential, &id, &body)?;
    // The token changed at Cloudflare now, so an expiry that does not parse must not hide that; the record keeps no date then.
    Ok(expires_on.as_deref().and_then(timestamp::date))
}

/// The end of [`CloudflareToken`] with `agent` at the address `base` of the API, which only a test changes.
fn revoke_at(
    agent: &ureq::Agent,
    base: &str,
    credential: &Value,
    reference: &str,
) -> Result<(), RequestError> {
    Api::new(agent, base).delete(credential, &TokenId::try_from(reference)?)
}

#[cfg(test)]
mod tests {
    use sauce::format::{Date, Value};
    use serde_json::json;

    use super::{
        Check, Declaration, RequestError, check_at, inspect, make_at, revoke_at, update_at,
    };
    use crate::issuer::{
        cloudflare_settings::NoPermission,
        http::testing::{Server, agent, reply},
    };

    const ZONE: &str = "023e105f4ecef8ad9ca31a8372d0c353";
    const OTHER_ZONE: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    const ID: &str = "ed17574386854bf78a67040be0a770b0";
    const CREDENTIAL: &str = "cfut_makerMAKERmakerMAKERmakerMAKERmakerMAKER0123abcd";
    const ZONE_SCOPE: &str = "com.cloudflare.api.account.zone";

    fn declaration(extra: serde_json::Value) -> Declaration {
        let mut json = json!({
            "type": "cloudflare-token",
            "zones": [ZONE],
            "permissions": ["Zone Read", "DNS Write"],
        });
        let serde_json::Value::Object(extra) = extra else {
            panic!("the extra settings are an object");
        };
        json.as_object_mut().unwrap().extend(extra);
        serde_json::from_value(json).unwrap()
    }

    fn credential() -> Value {
        Value::from(CREDENTIAL.as_bytes().to_vec())
    }

    fn name() -> sauce::format::Name {
        "cloudflare/dns".parse().unwrap()
    }

    /// The permission groups that Cloudflare lists, with an account group named like a zone group before the zone group.
    fn groups() -> String {
        json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": [
                { "id": "00000000000000000000000000000001", "name": "DNS Write", "scopes": ["com.cloudflare.api.account"] },
                { "id": "c8fed203ed3043cba015a93ad1616f1f", "name": "Zone Read", "scopes": [ZONE_SCOPE] },
                { "id": "82e64a83756745bbbb1c9c2701bf816b", "name": "DNS Write", "scopes": [ZONE_SCOPE] },
            ]
        })
        .to_string()
    }

    fn success(result: &serde_json::Value) -> String {
        json!({ "success": true, "errors": [], "messages": [], "result": result }).to_string()
    }

    fn token(reply: &str) -> Value {
        Value::from(reply.as_bytes().to_vec())
    }

    #[test]
    fn make_looks_up_the_groups_and_posts_the_token() {
        let server = Server::start([
            reply("200 OK", &groups()),
            reply(
                "200 OK",
                &success(&json!({
                    "id": ID,
                    "name": "cloudflare/dns",
                    "status": "active",
                    "expires_on": "2027-02-22T00:00:00Z",
                    "value": "cfut_made",
                })),
            ),
        ]);
        let base = format!("{}/client/v4", server.base());
        let declaration = declaration(json!({
            "zones": [ZONE, OTHER_ZONE],
            "ips": ["203.0.113.4/32", "2001:db8::/48"],
            "days": 90,
        }));

        let made = make_at(&agent(), &base, &credential(), &name(), &declaration).unwrap();

        let requests = server.finish();
        assert_eq!(
            requests[0].line,
            "GET /client/v4/user/tokens/permission_groups HTTP/1.1"
        );
        assert_eq!(requests[1].line, "POST /client/v4/user/tokens HTTP/1.1");
        for request in &requests {
            assert_eq!(
                request.header("authorization"),
                Some(format!("Bearer {CREDENTIAL}").as_str())
            );
        }
        assert_eq!(requests[1].header("content-type"), Some("application/json"));
        let mut body: serde_json::Value = serde_json::from_str(&requests[1].body).unwrap();
        let expires_on = body.as_object_mut().unwrap().remove("expires_on").unwrap();
        assert!(
            expires_on
                .as_str()
                .unwrap()
                .starts_with(&format!("{}T", Date::today().after(90).unwrap())),
            "{expires_on}"
        );
        assert_eq!(
            body,
            json!({
                "name": "cloudflare/dns",
                "policies": [{
                    "effect": "allow",
                    "resources": {
                        format!("{ZONE_SCOPE}.{ZONE}"): "*",
                        format!("{ZONE_SCOPE}.{OTHER_ZONE}"): "*",
                    },
                    "permission_groups": [
                        { "id": "c8fed203ed3043cba015a93ad1616f1f" },
                        { "id": "82e64a83756745bbbb1c9c2701bf816b" },
                    ],
                }],
                "condition": { "request.ip": { "in": ["203.0.113.4/32", "2001:db8::/48"] } },
            })
        );
        assert_eq!(made.value.expose(), b"cfut_made");
        assert_eq!(made.reference, ID);
        assert_eq!(made.expires, Some("2027-02-22".parse().unwrap()));
    }

    #[test]
    fn make_refuses_a_permission_that_cloudflare_has_no_zone_group_for() {
        let server = Server::start([reply("200 OK", &groups())]);
        let base = format!("{}/client/v4", server.base());
        let declaration = declaration(json!({ "permissions": ["Zone Read", "Teapot Write"] }));

        let result = make_at(&agent(), &base, &credential(), &name(), &declaration);

        assert_eq!(server.finish().len(), 1);
        let Err(RequestError::Rule(rule)) = result else {
            panic!("Cloudflare has no Teapot Write group");
        };
        let missing = rule
            .downcast_ref::<NoPermission>()
            .expect("the rule is the lookup of a permission");
        assert_eq!(missing.name, "Teapot Write");
    }

    #[test]
    fn update_keeps_the_exact_expiry_and_the_status_that_the_token_has() {
        let server = Server::start([
            reply(
                "200 OK",
                &success(&json!({
                    "id": ID,
                    "status": "disabled",
                    "expires_on": "2027-02-22T18:30:00Z",
                })),
            ),
            reply("200 OK", &groups()),
            reply("200 OK", &success(&json!({ "id": ID }))),
        ]);
        let base = format!("{}/client/v4", server.base());
        let declaration = declaration(json!({ "days": 30 }));

        let expires = update_at(
            &agent(),
            &base,
            &credential(),
            ID,
            &name(),
            &declaration,
            false,
        );

        let requests = server.finish();
        assert_eq!(expires.unwrap(), Some("2027-02-22".parse().unwrap()));
        assert_eq!(
            requests[0].line,
            format!("GET /client/v4/user/tokens/{ID} HTTP/1.1")
        );
        assert_eq!(
            requests[2].line,
            format!("PUT /client/v4/user/tokens/{ID} HTTP/1.1")
        );
        assert_eq!(
            requests[2].header("authorization"),
            Some(format!("Bearer {CREDENTIAL}").as_str())
        );
        let body: serde_json::Value = serde_json::from_str(&requests[2].body).unwrap();
        assert_eq!(body["status"], "disabled");
        assert_eq!(body["expires_on"], "2027-02-22T18:30:00Z");
        assert_eq!(body["name"], "cloudflare/dns");
        assert!(body.get("condition").is_none(), "{body}");
    }

    #[test]
    fn update_with_renew_and_no_days_sends_no_expiry() {
        let server = Server::start([
            reply(
                "200 OK",
                &success(&json!({
                    "id": ID,
                    "status": "active",
                    "expires_on": "2027-02-22T18:30:00Z",
                })),
            ),
            reply("200 OK", &groups()),
            reply("200 OK", &success(&json!({ "id": ID }))),
        ]);
        let base = format!("{}/client/v4", server.base());
        let declaration = declaration(json!({}));

        let expires = update_at(
            &agent(),
            &base,
            &credential(),
            ID,
            &name(),
            &declaration,
            true,
        );

        let requests = server.finish();
        assert_eq!(expires.unwrap(), None);
        let body: serde_json::Value = serde_json::from_str(&requests[2].body).unwrap();
        assert!(body.get("expires_on").is_none(), "{body}");
    }

    #[test]
    fn update_and_end_send_no_reference_that_cloudflare_does_not_give() {
        let declaration = declaration(json!({}));
        let base = "http://127.0.0.1:9/client/v4";

        let update = update_at(
            &agent(),
            base,
            &credential(),
            "../zones",
            &name(),
            &declaration,
            false,
        );
        let end = revoke_at(
            &agent(),
            base,
            &credential(),
            "ED17574386854BF78A67040BE0A770B0",
        );

        assert!(
            matches!(update, Err(RequestError::Reference { .. })),
            "{update:?}"
        );
        assert!(
            matches!(end, Err(RequestError::Reference { .. })),
            "{end:?}"
        );
    }

    #[test]
    fn end_deletes_the_token_of_the_reference() {
        let server = Server::start([reply("200 OK", &success(&json!({ "id": ID })))]);
        let base = format!("{}/client/v4", server.base());

        let result = revoke_at(&agent(), &base, &credential(), ID);

        let requests = server.finish();
        result.unwrap();
        assert_eq!(
            requests[0].line,
            format!("DELETE /client/v4/user/tokens/{ID} HTTP/1.1")
        );
        assert_eq!(
            requests[0].header("authorization"),
            Some(format!("Bearer {CREDENTIAL}").as_str())
        );
    }

    #[test]
    fn check_works_for_an_active_token_and_not_for_the_others() {
        let server = Server::start([
            reply(
                "200 OK",
                r#"{"success":true,"errors":[],"messages":[{"code":10000,"message":"This API Token is valid and active","type":null}],"result":{"id":"ed17574386854bf78a67040be0a770b0","status":"active","expires_on":"2027-02-22T00:00:00Z"}}"#,
            ),
            reply(
                "401 Unauthorized",
                r#"{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}],"messages":[],"result":null}"#,
            ),
            reply(
                "200 OK",
                &success(&json!({ "id": ID, "status": "disabled" })),
            ),
        ]);
        let base = format!("{}/client/v4", server.base());

        let active = check_at(&agent(), &base, &token(CREDENTIAL)).unwrap();
        let unknown = check_at(&agent(), &base, &token(CREDENTIAL)).unwrap();
        let disabled = check_at(&agent(), &base, &token(CREDENTIAL)).unwrap();

        let requests = server.finish();
        assert_eq!(
            requests[0].line,
            "GET /client/v4/user/tokens/verify HTTP/1.1"
        );
        assert_eq!(
            requests[0].header("authorization"),
            Some(format!("Bearer {CREDENTIAL}").as_str())
        );
        let Check::Works { expires, reference } = active else {
            panic!("the token is active");
        };
        assert_eq!(expires, Some("2027-02-22".parse().unwrap()));
        assert_eq!(reference.as_deref(), Some(ID));
        assert!(matches!(unknown, Check::Refused));
        assert!(matches!(disabled, Check::Refused));
    }

    #[test]
    fn only_a_cloudflare_user_token_passes() {
        for (value, passes) in [
            (CREDENTIAL, true),
            ("cfut_0123456789abcdefghijklmnopqrstuvwxyzABCD", false),
            ("8M7wS6hCpXVc-DoRnPPY_UCWPgy8aea4Wy6kCe5T", true),
            ("8M7wS6hCpXVc-DoRnPPY_UCWPgy8aea4Wy6kCe5", false),
            ("8M7wS6hCpXVc-DoRnPPY_UCWPgy8aea4Wy6kCe5TT", false),
            (
                "cfut_makerMAKERmakerMAKERmakerMAKERmakerMAKER0123abcd ",
                false,
            ),
            (
                "cfut_makerMAKERmakerMAKERmakerMAKERmaker\nMAKER0123abcd",
                false,
            ),
            (
                "cfat_makerMAKERmakerMAKERmakerMAKERmakerMAKER0123abcd",
                false,
            ),
            (
                "cfk_makerMAKERmakerMAKERmakerMAKERmakerMAKER0123abcd",
                false,
            ),
            ("", false),
            (" ", false),
        ] {
            let result = inspect(&token(value));

            assert_eq!(result.is_ok(), passes, "{value:?}");
        }
    }
}
