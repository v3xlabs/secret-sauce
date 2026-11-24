//! An OpenRouter API key, which bills the credits of an account and can carry a credit limit and an expiry.
//!
//! With a credential, which OpenRouter calls a management API key, the plugin makes, changes and ends the key through the API, as "Management API Keys" and "API Keys" of the OpenRouter docs say.
//! Without one, it can print the link of the page that authorizes a key and shows a code, and turn the code into the key with a PKCE verifier, as "OAuth PKCE" says under "Headless Apps".
//! Failing both, it prints the steps of the keys page.
//!
//! - Keys and management keys: <https://openrouter.ai/docs/api-reference/authentication>, <https://openrouter.ai/docs/guides/overview/auth/management-api-keys>
//! - The requests of `make`, `update` and `revoke`: <https://openrouter.ai/docs/api/api-reference/api-keys/create-a-new-api-key>
//! - The check, `GET /key`: <https://openrouter.ai/docs/api/api-reference/api-keys/get-current-api-key>
//! - The link and the code: <https://openrouter.ai/docs/guides/overview/auth/oauth>

use crate::color::Brand;
use sauce::format::{Date, Name, Value};
use serde_json::json;

use super::{
    Check, Credential, Declaration, DeclarationError, Description, InputKey, Inputs, Link, Made,
    NoReference, Plan, Plugin, Redeemed, RequestError, Role,
    http::agent,
    openrouter_api::{Api, BASE, HOST, KEY_HEX, KEY_PREFIX, KeyHash, LONGEST_KEY, verifier},
    openrouter_settings::Settings,
    timestamp::{self, later},
};

/// The credential in the words of "Management API Keys" of the OpenRouter docs, which make it on the page of that name, where a key of the Read only access level gets 403 for every request that creates, changes or deletes a key.
const CREDENTIAL: Credential = Credential {
    label: "OpenRouter management key",
    kind: "a management key with Read/write access",
    page: Some("https://openrouter.ai/settings/management-keys"),
};

/// The page where a person deletes a key, which "Authentication" of the OpenRouter docs calls the key settings page.
const KEYS_PAGE: &str = "https://openrouter.ai/settings/keys";

/// Why a record of a key can have no `ref`; a person changes or deletes such a key on [`KEYS_PAGE`].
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
        inspect(value)
    }

    fn host(&self, _: &Inputs<'_>) -> Option<String> {
        Some(HOST.to_owned())
    }

    fn checks(&self) -> bool {
        true
    }

    /// OpenRouter answers 401 for a key that it does not know or that expired, and gives the expiry of one that it does.
    fn check(&self, value: &Value, _: &Inputs<'_>) -> Result<Check, RequestError> {
        check_at(&agent(), BASE, value)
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
        make_at(&agent(), BASE, credential, name, declaration)
    }

    fn links(&self) -> bool {
        true
    }

    fn link(&self, name: &Name, declaration: &Declaration, _: &Inputs<'_>) -> Link {
        Settings::checked(declaration).link(name, declaration.days, verifier())
    }

    fn redeem(
        &self,
        code: &Value,
        verifier: &Value,
        _: &Inputs<'_>,
    ) -> Result<Redeemed, RequestError> {
        redeem_at(&agent(), BASE, code, verifier)
    }

    /// OpenRouter changes the name, the limit and its reset in place, and takes the expiry only when it makes the key.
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
        update_at(&agent(), BASE, credential, reference, name, declaration)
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

fn inspect(value: &Value) -> Result<(), &'static str> {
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

/// The check of [`OpenRouterKey`] with `agent` at the address `base` of the API, which only a test changes.
///
/// `GET /key` has no hash of the key in its reply, so the check names no reference.
/// A management key gets a 200 there too, and it cannot make a completion request, so the check refuses it as the token of a secret.
fn check_at(agent: &ureq::Agent, base: &str, value: &Value) -> Result<Check, RequestError> {
    let Some(current) = Api::new(agent, base)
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

/// The make of [`OpenRouterKey`] with `agent` at the address `base` of the API, which only a test changes.
fn make_at(
    agent: &ureq::Agent,
    base: &str,
    credential: &Value,
    name: &Name,
    declaration: &Declaration,
) -> Result<Made, RequestError> {
    let mut body = Settings::checked(declaration).body(name);
    if let Some(days) = declaration.days {
        body.insert("expires_at".to_owned(), json!(later(HOST, days)?));
    }
    let created = Api::new(agent, base).create(credential, &body)?;
    Ok(Made {
        // The key exists at OpenRouter now, so an expiry that does not parse must not lose its value; the record keeps no expiry then.
        expires: created.data.expires_at.as_deref().and_then(timestamp::date),
        value: Value::from(created.key.into_bytes()),
        reference: created.data.hash,
    })
}

/// The update of [`OpenRouterKey`] with `agent` at the address `base` of the API, which only a test changes.
///
/// A `PATCH` changes only the fields that its body has, so the body is the name, the limit and the reset of the declaration, with `null` for a limit and a reset that the declaration leaves out.
/// It has no expiry, which OpenRouter takes only when it makes the key.
fn update_at(
    agent: &ureq::Agent,
    base: &str,
    credential: &Value,
    reference: &str,
    name: &Name,
    declaration: &Declaration,
) -> Result<Option<Date>, RequestError> {
    let hash = KeyHash::try_from(reference)?;
    let body = Settings::checked(declaration).changes(name);
    let expires_at = Api::new(agent, base).update(credential, &hash, &body)?;
    // The key changed at OpenRouter now, so an expiry that does not parse must not hide that; the record keeps no date then.
    Ok(expires_at.as_deref().and_then(timestamp::date))
}

/// The end of [`OpenRouterKey`] with `agent` at the address `base` of the API, which only a test changes.
fn revoke_at(
    agent: &ureq::Agent,
    base: &str,
    credential: &Value,
    reference: &str,
) -> Result<(), RequestError> {
    Api::new(agent, base).delete(credential, &KeyHash::try_from(reference)?)
}

/// The redeem of [`OpenRouterKey`] with `agent` at the address `base` of the API, which only a test changes.
///
/// `POST /auth/keys` gives the key and the user, and no expiry or hash, and `GET /key` gives no hash either, so the key has no reference.
/// A `GET /key` with the new key reads the expiry that the person chose on the page, and that date is the only one that the record gets.
fn redeem_at(
    agent: &ureq::Agent,
    base: &str,
    code: &Value,
    verifier: &Value,
) -> Result<Redeemed, RequestError> {
    let value = Value::from(
        Api::new(agent, base)
            .exchange(code, verifier)?
            .key
            .into_bytes(),
    );
    // The key exists at OpenRouter now, so a read of its expiry that fails must not lose it; the error goes with the key.
    let expires = match Api::new(agent, base).current(&value) {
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

#[cfg(test)]
mod tests {
    use sauce::format::{Date, Value};
    use serde_json::json;

    use super::{
        Check, Declaration, Inputs, OpenRouterKey, Plan, Plugin as _, RequestError, check_at,
        inspect, make_at, redeem_at, revoke_at, update_at,
    };
    use crate::issuer::http::testing::{Server, agent, reply};
    use crate::issuer::openrouter_api::{challenge, verifier};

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

    fn name() -> sauce::format::Name {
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

        let made = make_at(&agent(), &base, &key(CREDENTIAL), &name(), &declaration).unwrap();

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

        let kept = update_at(&agent(), &base, &key(CREDENTIAL), HASH, &name(), &full).unwrap();
        let cleared = update_at(&agent(), &base, &key(CREDENTIAL), HASH, &name(), &empty).unwrap();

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

        let result = revoke_at(&agent(), &base, &key(CREDENTIAL), HASH);
        let update = update_at(
            &agent(),
            "http://127.0.0.1:9/api/v1",
            &key(CREDENTIAL),
            "../keys",
            &name(),
            &declaration(json!({})),
        );
        let end = revoke_at(
            &agent(),
            "http://127.0.0.1:9/api/v1",
            &key(CREDENTIAL),
            "..",
        );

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

        let works = check_at(&agent(), &base, &key(MADE)).unwrap();
        let unknown = check_at(&agent(), &base, &key(MADE)).unwrap();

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

        let checked = check_at(&agent(), &base, &key(CREDENTIAL)).unwrap();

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
        let verifier = verifier();

        let redeemed = redeem_at(&agent(), &base, &key("auth_code_abc123"), &verifier).unwrap();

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

        let redeemed = redeem_at(&agent(), &base, &key("code"), &verifier()).unwrap();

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

        let redeemed = redeem_at(&agent(), &base, &key("code"), &verifier()).unwrap();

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

        let challenge = challenge(&link.verifier);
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
            let result = inspect(&key(&value));

            assert_eq!(result.is_ok(), passes, "{value:?}");
        }
    }
}
