mod api;
mod settings;

use serde_json::json;

use crate::format::{Date, Name, Value};
use crate::issuer::{
    Action, Brand, Check, Credential, Declaration, DeclarationError, Description, InputKey, Inputs,
    Made, Plan, Plugin, RequestError, Role, http::agent, timestamp::Timestamp,
};
use api::{Api, BASE, HOST, LONGEST_TOKEN, TokenId, Verified};
use settings::Settings;

/// Only the "Create additional tokens" template grants User > API Tokens > Edit.
const CREDENTIAL: Credential = Credential {
    label: "Cloudflare API token",
    kind: "an API Tokens Edit token (template: \"Create additional tokens\")",
    page: Some("https://dash.cloudflare.com/profile/api-tokens"),
};

const USER_PREFIX: &[u8] = b"cfut_";

/// `GET /user/tokens/verify` does not know an account token.
const ACCOUNT_PREFIX: &[u8] = b"cfat_";

const KEY_PREFIX: &[u8] = b"cfk_";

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
        let is_token_text = |text: &[u8]| {
            text.iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(byte))
        };
        let value = value.expose();
        match value.strip_prefix(USER_PREFIX) {
            Some(rest)
                if rest.len() > BODY_LENGTH
                    && value.len() <= LONGEST_TOKEN
                    && is_token_text(rest) =>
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

    fn requests(&self, action: Action) -> &'static [&'static str] {
        match action {
            Action::Check => &["token verify"],
            Action::Make => &["permission groups", "create"],
            Action::CheckUrl | Action::Redeem => &[],
        }
    }

    fn host(&self, _: &Inputs<'_>) -> Option<String> {
        Some(HOST.to_owned())
    }

    fn checks(&self) -> bool {
        true
    }

    fn check(&self, value: &Value, _: &Inputs<'_>) -> Result<Check, RequestError> {
        Api::new(&agent(), BASE).check(value)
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
        Api::new(&agent(), BASE).make(credential, name, declaration)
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
        Api::new(&agent(), BASE).update(credential, reference, name, declaration, renew)
    }

    fn revoke(
        &self,
        credential: &Value,
        reference: &str,
        _: &Inputs<'_>,
    ) -> Result<(), RequestError> {
        Api::new(&agent(), BASE).revoke(credential, reference)
    }
}

impl Api<'_> {
    fn check(&self, value: &Value) -> Result<Check, RequestError> {
        let Some(token) = self.verify(value)?.filter(Verified::active) else {
            return Ok(Check::Refused);
        };
        Ok(Check::Works {
            expires: token.expires,
            reference: Some(token.id),
        })
    }

    fn make(
        &self,
        credential: &Value,
        name: &Name,
        declaration: &Declaration,
    ) -> Result<Made, RequestError> {
        let groups = self
            .permission_groups(credential)
            .map_err(RequestError::unsent)?;
        let mut body = Settings::checked(declaration).body(name, &groups)?;
        if let Some(days) = declaration.days {
            body.insert(
                "expires_on".to_owned(),
                json!(Timestamp::later(HOST, days)?),
            );
        }
        let created = self.create(credential, &body)?;
        Ok(Made {
            expires: created.expires_on.as_ref().and_then(Timestamp::date),
            value: Value::from(created.value.into_bytes()),
            reference: created.id,
        })
    }

    /// A Cloudflare `PUT` needs the whole token, and only a non-renewal keeps its exact expiry.
    fn update(
        &self,
        credential: &Value,
        reference: &str,
        name: &Name,
        declaration: &Declaration,
        renew: bool,
    ) -> Result<Option<Date>, RequestError> {
        let id = TokenId::try_from(reference)?;
        let details = self
            .details(credential, &id)
            .map_err(RequestError::unsent)?;
        let groups = self
            .permission_groups(credential)
            .map_err(RequestError::unsent)?;
        let mut body = Settings::checked(declaration).body(name, &groups)?;
        body.insert("status".to_owned(), json!(details.status));
        let expires_on = if renew {
            declaration
                .days
                .map(|days| Timestamp::later(HOST, days))
                .transpose()?
        } else {
            details.expires_on
        };
        if let Some(expires_on) = &expires_on {
            body.insert("expires_on".to_owned(), json!(expires_on));
        }
        self.put(credential, &id, &body)?;
        Ok(expires_on.as_ref().and_then(Timestamp::date))
    }

    fn revoke(&self, credential: &Value, reference: &str) -> Result<(), RequestError> {
        self.delete(credential, &TokenId::try_from(reference)?)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        Api, Check, CloudflareToken, Declaration, Plugin, RequestError, settings::NoPermission,
    };
    use crate::format::{Date, Value};
    use crate::issuer::http::testing::{Server, agent, reply};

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

    fn name() -> crate::format::Name {
        "cloudflare/dns".parse().unwrap()
    }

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

        let made = Api::new(&agent(), &base)
            .make(&credential(), &name(), &declaration)
            .unwrap();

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

        let result = Api::new(&agent(), &base).make(&credential(), &name(), &declaration);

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

        let expires =
            Api::new(&agent(), &base).update(&credential(), ID, &name(), &declaration, false);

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

        let expires =
            Api::new(&agent(), &base).update(&credential(), ID, &name(), &declaration, true);

        let requests = server.finish();
        assert_eq!(expires.unwrap(), None);
        let body: serde_json::Value = serde_json::from_str(&requests[2].body).unwrap();
        assert!(body.get("expires_on").is_none(), "{body}");
    }

    #[test]
    fn update_and_end_send_no_reference_that_cloudflare_does_not_give() {
        let declaration = declaration(json!({}));
        let base = "http://127.0.0.1:9/client/v4";

        let update = Api::new(&agent(), base).update(
            &credential(),
            "../zones",
            &name(),
            &declaration,
            false,
        );
        let end =
            Api::new(&agent(), base).revoke(&credential(), "ED17574386854BF78A67040BE0A770B0");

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

        let result = Api::new(&agent(), &base).revoke(&credential(), ID);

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

        let active = Api::new(&agent(), &base).check(&token(CREDENTIAL)).unwrap();
        let unknown = Api::new(&agent(), &base).check(&token(CREDENTIAL)).unwrap();
        let disabled = Api::new(&agent(), &base).check(&token(CREDENTIAL)).unwrap();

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
            let result = CloudflareToken.inspect(&token(value));

            assert_eq!(result.is_ok(), passes, "{value:?}");
        }
    }
}
