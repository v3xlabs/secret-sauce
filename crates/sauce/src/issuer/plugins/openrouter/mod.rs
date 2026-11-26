mod api;
mod settings;

use serde_json::json;

use crate::format::{Date, Name, Value};
use crate::issuer::{
    Action, Brand, Check, Credential, Declaration, DeclarationError, Description, InputKey, Inputs,
    Link, Made, NoReference, Plan, Plugin, Redeemed, RequestError, Role, http::agent,
    timestamp::Timestamp,
};
use api::{Api, BASE, HOST, KEY_HEX, KEY_PREFIX, KeyHash, LONGEST_KEY, Verifier};
use settings::Settings;

/// A read-only key gets 403 for every create, change or delete.
const CREDENTIAL: Credential = Credential {
    label: "OpenRouter management key",
    kind: "a management key with Read/write access",
    page: Some("https://openrouter.ai/settings/management-keys"),
};

const KEYS_PAGE: &str = "https://openrouter.ai/settings/keys";

const NO_REFERENCE: &str =
    "OpenRouter gives no key ID for a key made with a link or pasted by hand.";

pub struct OpenRouterKey;

impl Plugin for OpenRouterKey {
    fn r#type(&self) -> &'static str {
        "openrouter-key"
    }

    fn brand(&self) -> Brand {
        Brand {
            rgb: [14, 138, 126],
            index: 30,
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
        match value.expose().strip_prefix(KEY_PREFIX) {
            Some(hex)
                if hex.len() == KEY_HEX
                    && hex
                        .iter()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)) =>
            {
                Ok(())
            }
            _ => Err("is not an OpenRouter key; it is sk-or-v1- and 64 lowercase hex characters"),
        }
    }

    fn requests(&self, action: Action) -> &'static [&'static str] {
        match action {
            Action::Check => &["key check"],
            Action::Make => &["create"],
            Action::Redeem => &["code exchange", "expiry read"],
            Action::CheckUrl => &[],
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
        Some(LONGEST_KEY)
    }

    fn keys_page(&self) -> Option<&'static str> {
        Some(KEYS_PAGE)
    }

    fn no_reference(&self) -> Option<NoReference> {
        Some(NoReference {
            reason: NO_REFERENCE,
            page: KEYS_PAGE,
        })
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

    fn links(&self) -> bool {
        true
    }

    fn link(&self, name: &Name, declaration: &Declaration, _: &Inputs<'_>) -> Link {
        Settings::checked(declaration).link(name, declaration.days, Verifier::random())
    }

    fn redeem(
        &self,
        code: &Value,
        verifier: &Value,
        _: &Inputs<'_>,
    ) -> Result<Redeemed, RequestError> {
        Api::new(&agent(), BASE).redeem(code, verifier)
    }

    fn plan(&self, renew: bool) -> Plan {
        if renew {
            Plan::New(String::from(
                "OpenRouter sets the expiry of a key only when it makes the key",
            ))
        } else {
            Plan::Api { renew }
        }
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
        assert!(
            !renew,
            "the openrouter-key plugin plans a new key, and no change in place, when the expiry renews"
        );
        Api::new(&agent(), BASE).update(credential, reference, name, declaration)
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
        // A management key gets 200 here too, but cannot make a completion request.
        let Some(current) = self
            .current(value)?
            .filter(|current| !current.is_management_key)
        else {
            return Ok(Check::Refused);
        };
        Ok(Check::Works {
            expires: current.expires,
            reference: None,
        })
    }

    fn make(
        &self,
        credential: &Value,
        name: &Name,
        declaration: &Declaration,
    ) -> Result<Made, RequestError> {
        let mut body = Settings::checked(declaration).body(name);
        if let Some(days) = declaration.days {
            body.insert(
                "expires_at".to_owned(),
                json!(Timestamp::later(HOST, days)?),
            );
        }
        let created = self.create(credential, &body)?;
        Ok(Made {
            expires: created.data.expires_at.as_ref().and_then(Timestamp::date),
            value: Value::from(created.key.into_bytes()),
            reference: created.data.hash,
        })
    }

    fn update(
        &self,
        credential: &Value,
        reference: &str,
        name: &Name,
        declaration: &Declaration,
    ) -> Result<Option<Date>, RequestError> {
        let hash = KeyHash::try_from(reference)?;
        let body = Settings::checked(declaration).changes(name);
        let expires_at = self.patch(credential, &hash, &body)?;
        Ok(expires_at.as_ref().and_then(Timestamp::date))
    }

    fn revoke(&self, credential: &Value, reference: &str) -> Result<(), RequestError> {
        self.delete(credential, &KeyHash::try_from(reference)?)
    }

    fn redeem(&self, code: &Value, verifier: &Value) -> Result<Redeemed, RequestError> {
        let value = Value::from(self.exchange(code, verifier)?.key.into_bytes());
        // POST /auth/keys gives no expiry; GET /key reads the one the person chose.
        let expires = match self.current(&value) {
            Ok(Some(current)) => Ok(current.expires),
            Ok(None) => Err(RequestError::Status {
                host: HOST.into(),
                status: 401,
            }),
            Err(error) => Err(error),
        };
        Ok(Redeemed {
            value,
            reference: None,
            expires,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::api::Verifier;
    use super::{Api, Check, Declaration, Inputs, OpenRouterKey, Plan, Plugin as _, RequestError};
    use crate::format::{Date, Value};
    use crate::issuer::http::testing::{Server, agent, reply};

    const HASH: &str = "f01d52606dc8f0a8303a7b5cc3fa07109c2e346cec7c0a16b40de462992ce943";
    const CREDENTIAL: &str = concat!(
        "sk-or-v1-",
        "0123456789abcdef",
        "0123456789abcdef",
        "0123456789abcdef",
        "0123456789abcdef"
    );
    const MADE: &str = concat!(
        "sk-or-v1-",
        "fedcba9876543210",
        "fedcba9876543210",
        "fedcba9876543210",
        "fedcba9876543210"
    );

    fn declaration(extra: serde_json::Value) -> Declaration {
        let mut json = json!({ "type": "openrouter-key" });
        let serde_json::Value::Object(extra) = extra else {
            panic!("the extra settings are an object");
        };
        json.as_object_mut().unwrap().extend(extra);
        serde_json::from_value(json).unwrap()
    }

    fn key(text: &str) -> Value {
        Value::from(text.as_bytes().to_vec())
    }

    fn name() -> crate::format::Name {
        "openrouter/acme".parse().unwrap()
    }

    fn bearer(key: &str) -> String {
        format!("Bearer {key}")
    }

    #[test]
    fn make_posts_the_declaration_with_the_credential_and_the_hash_is_the_ref() {
        let server = Server::start([reply(
            "201 Created",
            &json!({
                "data": { "hash": HASH, "name": "openrouter/acme", "expires_at": "2027-12-31T23:59:59Z" },
                "key": MADE,
            })
            .to_string(),
        )]);
        let base = format!("{}/api/v1", server.base());
        let declaration = declaration(json!({ "limit": 50, "limit_reset": "monthly", "days": 90 }));

        let made = Api::new(&agent(), &base)
            .make(&key(CREDENTIAL), &name(), &declaration)
            .unwrap();

        let requests = server.finish();
        assert_eq!(requests[0].line, "POST /api/v1/keys HTTP/1.1");
        assert_eq!(
            requests[0].header("authorization"),
            Some(bearer(CREDENTIAL).as_str())
        );
        assert_eq!(requests[0].header("content-type"), Some("application/json"));
        let mut body: serde_json::Value = serde_json::from_str(&requests[0].body).unwrap();
        let expires_at = body.as_object_mut().unwrap().remove("expires_at").unwrap();
        assert!(
            expires_at
                .as_str()
                .unwrap()
                .starts_with(&format!("{}T", Date::today().after(90).unwrap())),
            "{expires_at}"
        );
        assert_eq!(
            body,
            json!({ "name": "openrouter/acme", "limit": 50.0, "limit_reset": "monthly" })
        );
        assert_eq!(made.value.expose(), MADE.as_bytes());
        assert_eq!(made.reference, HASH);
        assert_eq!(made.expires, Some("2027-12-31".parse().unwrap()));
    }

    #[test]
    fn update_patches_the_declaration_in_place_and_sends_no_expiry() {
        let server = Server::start([
            reply(
                "200 OK",
                &json!({ "data": { "hash": HASH, "expires_at": "2027-12-31T23:59:59Z" } })
                    .to_string(),
            ),
            reply(
                "200 OK",
                &json!({ "data": { "hash": HASH, "expires_at": null } }).to_string(),
            ),
        ]);
        let base = format!("{}/api/v1", server.base());
        let full = declaration(json!({ "limit": 75, "limit_reset": "daily", "days": 30 }));
        let empty = declaration(json!({}));

        let kept = Api::new(&agent(), &base)
            .update(&key(CREDENTIAL), HASH, &name(), &full)
            .unwrap();
        let cleared = Api::new(&agent(), &base)
            .update(&key(CREDENTIAL), HASH, &name(), &empty)
            .unwrap();

        let requests = server.finish();
        assert_eq!(kept, Some("2027-12-31".parse().unwrap()));
        assert_eq!(cleared, None);
        for request in &requests {
            assert_eq!(request.line, format!("PATCH /api/v1/keys/{HASH} HTTP/1.1"));
            assert_eq!(
                request.header("authorization"),
                Some(bearer(CREDENTIAL).as_str())
            );
        }
        let body = |index: usize| -> serde_json::Value {
            serde_json::from_str(&requests[index].body).unwrap()
        };
        assert_eq!(
            body(0),
            json!({ "name": "openrouter/acme", "limit": 75.0, "limit_reset": "daily" })
        );
        assert_eq!(
            body(1),
            json!({ "name": "openrouter/acme", "limit": null, "limit_reset": null })
        );
    }

    #[test]
    fn end_deletes_the_key_of_the_reference_and_sends_no_other_reference() {
        let server = Server::start([reply("200 OK", r#"{"deleted":true}"#)]);
        let base = format!("{}/api/v1", server.base());

        let result = Api::new(&agent(), &base).revoke(&key(CREDENTIAL), HASH);
        let update = Api::new(&agent(), "http://127.0.0.1:9/api/v1").update(
            &key(CREDENTIAL),
            "../keys",
            &name(),
            &declaration(json!({})),
        );
        let end = Api::new(&agent(), "http://127.0.0.1:9/api/v1").revoke(&key(CREDENTIAL), "..");

        let requests = server.finish();
        result.unwrap();
        assert_eq!(
            requests[0].line,
            format!("DELETE /api/v1/keys/{HASH} HTTP/1.1")
        );
        assert_eq!(
            requests[0].header("authorization"),
            Some(bearer(CREDENTIAL).as_str())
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
    fn check_works_with_the_expiry_and_no_ref_and_a_401_is_refused() {
        let server = Server::start([
            reply(
                "200 OK",
                r#"{"data":{"label":"sk-or-v1-au7...890","limit":100,"is_management_key":false,"expires_at":"2027-12-31T23:59:59Z"}}"#,
            ),
            reply(
                "401 Unauthorized",
                r#"{"error":{"code":401,"message":"User not found."}}"#,
            ),
        ]);
        let base = format!("{}/api/v1", server.base());

        let works = Api::new(&agent(), &base).check(&key(MADE)).unwrap();
        let unknown = Api::new(&agent(), &base).check(&key(MADE)).unwrap();

        let requests = server.finish();
        assert_eq!(requests[0].line, "GET /api/v1/key HTTP/1.1");
        assert_eq!(
            requests[0].header("authorization"),
            Some(bearer(MADE).as_str())
        );
        let Check::Works { expires, reference } = works else {
            panic!("OpenRouter knows the key");
        };
        assert_eq!(expires, Some("2027-12-31".parse().unwrap()));
        assert_eq!(reference, None);
        assert!(matches!(unknown, Check::Refused));
    }

    #[test]
    fn a_management_key_is_refused_as_the_token_of_a_secret() {
        let server = Server::start([reply(
            "200 OK",
            r#"{"data":{"label":"sk-or-v1-au7...890","is_management_key":true,"is_provisioning_key":true,"expires_at":null}}"#,
        )]);
        let base = format!("{}/api/v1", server.base());

        let checked = Api::new(&agent(), &base).check(&key(CREDENTIAL)).unwrap();

        server.finish();
        assert!(matches!(checked, Check::Refused), "{checked:?}");
    }

    #[test]
    fn redeem_posts_the_code_and_the_verifier_and_reads_the_expiry_of_the_new_key() {
        let server = Server::start([
            reply(
                "200 OK",
                &json!({ "key": MADE, "user_id": "user_2yOPcMpKoQhcd4bVgSMlELRaIah" }).to_string(),
            ),
            reply(
                "200 OK",
                r#"{"data":{"label":"openrouter/acme","expires_at":"2027-02-22T00:00:00Z"}}"#,
            ),
        ]);
        let base = format!("{}/api/v1", server.base());
        let verifier = Value::from(Verifier::random());

        let redeemed = Api::new(&agent(), &base)
            .redeem(&key("auth_code_abc123"), &verifier)
            .unwrap();

        let requests = server.finish();
        assert_eq!(requests[0].line, "POST /api/v1/auth/keys HTTP/1.1");
        assert_eq!(requests[0].header("authorization"), None);
        let body: serde_json::Value = serde_json::from_str(&requests[0].body).unwrap();
        assert_eq!(
            body,
            json!({
                "code": "auth_code_abc123",
                "code_verifier": String::from_utf8(verifier.expose().to_vec()).unwrap(),
                "code_challenge_method": "S256",
            })
        );
        assert_eq!(requests[1].line, "GET /api/v1/key HTTP/1.1");
        assert_eq!(
            requests[1].header("authorization"),
            Some(bearer(MADE).as_str())
        );
        assert_eq!(redeemed.value.expose(), MADE.as_bytes());
        assert_eq!(redeemed.reference, None);
        assert_eq!(
            redeemed.expires.unwrap(),
            Some("2027-02-22".parse().unwrap())
        );
    }

    #[test]
    fn a_redeemed_key_that_openrouter_gives_no_expiry_has_none() {
        let server = Server::start([
            reply(
                "200 OK",
                &json!({ "key": MADE, "user_id": null }).to_string(),
            ),
            reply(
                "200 OK",
                r#"{"data":{"label":"openrouter/acme","expires_at":null}}"#,
            ),
        ]);
        let base = format!("{}/api/v1", server.base());

        let redeemed = Api::new(&agent(), &base)
            .redeem(&key("code"), &Value::from(Verifier::random()))
            .unwrap();

        server.finish();
        assert_eq!(redeemed.expires.unwrap(), None);
    }

    #[test]
    fn a_redeemed_key_survives_a_read_of_its_expiry_that_fails() {
        let server = Server::start([
            reply(
                "200 OK",
                &json!({ "key": MADE, "user_id": null }).to_string(),
            ),
            reply("503 Service Unavailable", "unavailable"),
        ]);
        let base = format!("{}/api/v1", server.base());

        let redeemed = Api::new(&agent(), &base)
            .redeem(&key("code"), &Value::from(Verifier::random()))
            .unwrap();

        server.finish();
        assert_eq!(redeemed.value.expose(), MADE.as_bytes());
        assert!(
            matches!(
                redeemed.expires,
                Err(RequestError::Status { status: 503, .. })
            ),
            "{:?}",
            redeemed.expires
        );
    }

    #[test]
    fn the_link_carries_the_challenge_of_the_verifier_that_it_gives() {
        let declaration = declaration(json!({ "limit": 25, "days": 30 }));

        let link = OpenRouterKey.link(&name(), &declaration, &Inputs::default());

        let challenge = Verifier::from(link.verifier).challenge();
        assert_eq!(
            link.url,
            format!(
                "https://openrouter.ai/auth?code_challenge={challenge}&code_challenge_method=S256&key_label=openrouter%2Facme&limit=25&expiration=30-days"
            )
        );
    }

    #[test]
    fn a_new_expiry_is_a_new_key_and_the_rest_changes_in_place() {
        assert_eq!(OpenRouterKey.plan(false), Plan::Api { renew: false });
        assert!(matches!(OpenRouterKey.plan(true), Plan::New(_)));
    }

    #[test]
    fn only_sk_or_v1_and_64_lowercase_hex_characters_pass() {
        for (value, passes) in [
            (CREDENTIAL.to_owned(), true),
            (MADE.to_owned(), true),
            (CREDENTIAL.to_uppercase(), false),
            (CREDENTIAL[..CREDENTIAL.len() - 1].to_owned(), false),
            (format!("{CREDENTIAL}0"), false),
            (format!("{CREDENTIAL} "), false),
            (format!("{CREDENTIAL}\n"), false),
            (CREDENTIAL.replace("sk-or-v1-", "sk-or-v2-"), false),
            (CREDENTIAL.replace("sk-or-v1-", "sk-"), false),
            (CREDENTIAL.replace('0', "g"), false),
            ("sk-or-v1-".to_owned(), false),
            (String::new(), false),
        ] {
            let result = OpenRouterKey.inspect(&key(&value));

            assert_eq!(result.is_ok(), passes, "{value:?}");
        }
    }
}
