use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore as _, rngs::OsRng};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::format::{Date, Value};
use crate::issuer::{
    RequestError,
    http::{self, bearer},
    timestamp::Timestamp,
};

/// Only this host receives a key, a management key or a code.
pub const HOST: &str = "openrouter.ai";

pub const BASE: &str = "https://openrouter.ai/api/v1";

pub const KEY_PREFIX: &[u8] = b"sk-or-v1-";

pub const KEY_HEX: usize = 64;

/// OpenRouter keys are `sk-or-v1-` plus 64 hex characters.
pub const LONGEST_KEY: usize = KEY_PREFIX.len() + KEY_HEX;

const HASH_LENGTH: usize = 64;

pub const CHALLENGE_METHOD: &str = "S256";

/// RFC 7636 minimum: a verifier is at least 43 characters.
const VERIFIER_BYTES: usize = 32;

pub struct Api<'a> {
    agent: &'a ureq::Agent,
    base: &'a str,
}

struct Answer {
    request: &'static str,
    status: u16,
    body: String,
}

#[derive(Deserialize)]
struct Failure {
    error: Problem,
}

/// Only the code reaches a message, because the text can echo a secret.
#[derive(Deserialize)]
struct Problem {
    code: u64,
}

#[derive(Deserialize)]
struct Data<T> {
    data: T,
}

#[derive(Deserialize)]
pub struct Created {
    pub data: Key,
    pub key: String,
}

#[derive(Deserialize)]
pub struct Key {
    pub hash: String,
    pub expires_at: Option<Timestamp>,
}

#[derive(Deserialize)]
struct Updated {
    expires_at: Option<Timestamp>,
}

#[derive(Deserialize)]
struct Reported {
    #[serde(rename = "label")]
    _label: Option<String>,
    expires_at: Option<Timestamp>,
    #[serde(default)]
    is_management_key: bool,
}

pub struct Current {
    pub expires: Option<Date>,
    pub is_management_key: bool,
}

#[derive(Deserialize)]
pub struct Exchanged {
    pub key: String,
}

pub struct KeyHash<'a>(&'a str);

pub struct Verifier(Value);

impl<'a> Api<'a> {
    pub fn new(agent: &'a ureq::Agent, base: &'a str) -> Self {
        Self { agent, base }
    }

    /// A 401 means OpenRouter does not know the key or it expired.
    pub fn current(&self, key: &Value) -> Result<Option<Current>, RequestError> {
        let answer = Answer::read(
            "GET /key",
            self.agent
                .get(self.url("/key"))
                .header("Authorization", bearer(key))
                .call(),
        )?;
        if answer.status == 401 {
            return Ok(None);
        }
        let reported: Data<Reported> = answer.parse()?;
        let reported = reported.data;
        Ok(Some(Current {
            expires: reported
                .expires_at
                .as_ref()
                .map(|timestamp| answer.date(timestamp))
                .transpose()?,
            is_management_key: reported.is_management_key,
        }))
    }

    pub fn create(
        &self,
        credential: &Value,
        body: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<Created, RequestError> {
        Answer::read(
            "POST /keys",
            self.agent
                .post(self.url("/keys"))
                .header("Authorization", bearer(credential))
                .header("Content-Type", "application/json")
                .send(json_text(body)),
        )?
        .parse()
    }

    pub fn patch(
        &self,
        credential: &Value,
        hash: &KeyHash<'_>,
        body: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<Option<Timestamp>, RequestError> {
        Answer::read(
            "PATCH /keys/{hash}",
            self.agent
                .patch(self.key(hash))
                .header("Authorization", bearer(credential))
                .header("Content-Type", "application/json")
                .send(json_text(body)),
        )?
        .parse()
        .map(|updated: Data<Updated>| updated.data.expires_at)
    }

    pub fn delete(&self, credential: &Value, hash: &KeyHash<'_>) -> Result<(), RequestError> {
        Answer::read(
            "DELETE /keys/{hash}",
            self.agent
                .delete(self.key(hash))
                .header("Authorization", bearer(credential))
                .call(),
        )?
        .succeeded()
    }

    /// No Authorization: the verifier proves the right to the code.
    pub fn exchange(&self, code: &Value, verifier: &Value) -> Result<Exchanged, RequestError> {
        let body = json!({
            "code": String::from_utf8_lossy(code.expose()),
            "code_verifier": String::from_utf8_lossy(verifier.expose()),
            "code_challenge_method": CHALLENGE_METHOD,
        });
        Answer::read(
            "POST /auth/keys",
            self.agent
                .post(self.url("/auth/keys"))
                .header("Content-Type", "application/json")
                .send(body.to_string()),
        )?
        .parse()
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn key(&self, hash: &KeyHash<'_>) -> String {
        self.url(&format!("/keys/{}", hash.0))
    }
}

impl Answer {
    fn read(
        request: &'static str,
        reply: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<Self, RequestError> {
        let (status, body) = http::read(HOST, reply)?;
        Ok(Self {
            request,
            status,
            body,
        })
    }

    fn succeeded(&self) -> Result<(), RequestError> {
        if (200..300).contains(&self.status) {
            return Ok(());
        }
        match serde_json::from_str::<Failure>(&self.body) {
            Ok(failure) => Err(RequestError::Refused {
                host: HOST.into(),
                status: self.status,
                codes: vec![failure.error.code],
            }),
            Err(_) => Err(RequestError::Status {
                host: HOST.into(),
                status: self.status,
            }),
        }
    }

    fn parse<T: DeserializeOwned>(&self) -> Result<T, RequestError> {
        self.succeeded()?;
        http::reply(HOST, self.request, self.status, &self.body)
    }

    fn date(&self, timestamp: &Timestamp) -> Result<Date, RequestError> {
        timestamp.date().ok_or(RequestError::Expiry {
            host: HOST.into(),
            request: self.request,
            status: self.status,
        })
    }
}

impl<'a> TryFrom<&'a str> for KeyHash<'a> {
    type Error = RequestError;

    fn try_from(reference: &'a str) -> Result<Self, RequestError> {
        let is_hash = reference.len() == HASH_LENGTH
            && reference
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if is_hash {
            Ok(Self(reference))
        } else {
            Err(RequestError::Reference {
                host: HOST.into(),
                reference: reference.to_owned(),
            })
        }
    }
}

impl Verifier {
    /// RFC 7636 4.1: 43 characters of `A-Z`, `a-z`, `0-9`, `-` and `_`.
    pub(crate) fn random() -> Self {
        let mut bytes = [0; VERIFIER_BYTES];
        OsRng.fill_bytes(&mut bytes);
        Self(Value::from(URL_SAFE_NO_PAD.encode(bytes).into_bytes()))
    }

    /// RFC 7636 4.2: the base64url SHA-256 of the verifier, with no padding.
    pub(crate) fn challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.0.expose()))
    }
}

impl From<Value> for Verifier {
    fn from(value: Value) -> Self {
        Self(value)
    }
}

impl From<Verifier> for Value {
    fn from(verifier: Verifier) -> Self {
        verifier.0
    }
}

fn json_text(body: &serde_json::Map<String, serde_json::Value>) -> String {
    serde_json::to_string(body).expect("a JSON object with text keys is JSON")
}

#[cfg(test)]
mod tests {
    use crate::format::Value;

    use super::{Api, KeyHash, RequestError, Verifier};
    use crate::issuer::http::{
        Fault,
        testing::{Server, agent, reply},
    };

    const HASH: &str = "f01d52606dc8f0a8303a7b5cc3fa07109c2e346cec7c0a16b40de462992ce943";

    fn credential() -> Value {
        Value::from(b"sk-or-v1-credential".to_vec())
    }

    #[test]
    fn the_challenge_is_the_s256_of_the_verifier_in_base64url() {
        let verifier = Verifier::from(Value::from(
            b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_vec(),
        ));

        assert_eq!(
            verifier.challenge(),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn a_verifier_is_43_characters_of_the_unreserved_set_and_a_new_one_each_time() {
        let first = Value::from(Verifier::random());
        let second = Value::from(Verifier::random());

        assert_eq!(first.expose().len(), 43);
        assert!(
            first
                .expose()
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(byte))
        );
        assert_ne!(first.expose(), second.expose());
    }

    #[test]
    fn an_openrouter_error_body_is_refused_with_its_code_and_not_its_text() {
        let server = Server::start([reply(
            "403 Forbidden",
            r#"{"error":{"code":403,"message":"Invalid key sk-or-v1-credential"}}"#,
        )]);
        let agent = agent();
        let api = Api::new(&agent, server.base());
        let hash = KeyHash::try_from(HASH).unwrap();

        let result = api.delete(&credential(), &hash);

        server.finish();
        let Err(error @ RequestError::Refused { .. }) = result else {
            panic!("OpenRouter refused the request: {result:?}");
        };
        assert_eq!(
            error.to_string(),
            "openrouter.ai refused the request, status 403, error code 403"
        );
    }

    #[test]
    fn a_reply_that_is_no_error_body_is_a_status_and_a_redirect_is_not_followed() {
        let server = Server::start([
            reply("502 Bad Gateway", "<html>bad gateway</html>"),
            "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:9/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                .to_owned(),
        ]);
        let agent = agent();
        let api = Api::new(&agent, server.base());
        let hash = KeyHash::try_from(HASH).unwrap();

        let bad = api.delete(&credential(), &hash);
        let moved = api.delete(&credential(), &hash);

        server.finish();
        assert!(
            matches!(bad, Err(RequestError::Status { status: 502, .. })),
            "{bad:?}"
        );
        assert!(
            matches!(moved, Err(RequestError::Status { status: 302, .. })),
            "{moved:?}"
        );
    }

    #[test]
    fn only_a_lowercase_hex_hash_of_64_characters_is_a_reference() {
        for (reference, passes) in [
            (HASH.to_owned(), true),
            (HASH.to_uppercase(), false),
            (HASH[1..].to_owned(), false),
            ("../keys".to_owned(), false),
            ("..".to_owned(), false),
            (String::new(), false),
        ] {
            assert_eq!(
                KeyHash::try_from(reference.as_str()).is_ok(),
                passes,
                "{reference}"
            );
        }
    }

    #[test]
    fn a_reply_of_another_shape_names_the_request_and_the_status_and_never_a_value() {
        let server = Server::start([
            reply(
                "200 OK",
                r#"{"data":{"label":"x","is_management_key":"sk-or-v1-SECRETSECRET"}}"#,
            ),
            reply("201 Created", r#"{"data":{"hash":"x"}}"#),
            reply("200 OK", r#"{"data":"#),
            reply("200 OK", "sk-or-v1-SECRETSECRET"),
        ]);
        let agent = agent();
        let api = Api::new(&agent, server.base());

        let wrong = api.current(&credential());
        let missing = api.create(&credential(), &serde_json::Map::new());
        let truncated = api.current(&credential());
        let text = api.current(&credential());

        server.finish();
        let (Err(wrong), Err(missing), Err(truncated), Err(text)) =
            (wrong, missing, truncated, text)
        else {
            panic!("no reply has the shape that the plugin reads");
        };
        assert!(
            matches!(
                &wrong,
                RequestError::Reply {
                    host,
                    request: "GET /key",
                    status: 200,
                    fault: Fault::Type { .. },
                } if host == "openrouter.ai"
            ),
            "{wrong:?}"
        );
        assert!(
            matches!(
                &missing,
                RequestError::Reply {
                    request: "POST /keys",
                    status: 201,
                    fault: Fault::Missing(field),
                    ..
                } if field == "key"
            ),
            "{missing:?}"
        );
        assert!(matches!(
            &truncated,
            RequestError::Reply {
                request: "GET /key",
                status: 200,
                fault: Fault::Truncated,
                ..
            }
        ));
        assert!(matches!(
            &text,
            RequestError::Reply {
                request: "GET /key",
                status: 200,
                fault: Fault::Syntax,
                ..
            }
        ));
        assert!(!wrong.to_string().contains("SECRET"));
    }

    #[test]
    fn an_expiry_that_is_no_date_names_the_request_and_never_its_text() {
        let server = Server::start([reply(
            "200 OK",
            r#"{"data":{"label":"x","expires_at":"sk-or-v1-SECRETSECRET"}}"#,
        )]);
        let agent = agent();
        let api = Api::new(&agent, server.base());

        let result = api.current(&credential());

        server.finish();
        let Err(error) = result else {
            panic!("the expiry is no date");
        };
        assert!(
            matches!(
                &error,
                RequestError::Expiry { host, request: "GET /key", status: 200 }
                    if host == "openrouter.ai"
            ),
            "{error:?}"
        );
        assert!(!error.to_string().contains("SECRET"));
    }
}
