//! The requests of the OpenRouter plugin to the OpenRouter API, and how OpenRouter answers them.
//!
//! A reply that works is the JSON of the endpoint, and one that does not is `{"error": {"code": .., "message": ..}}`.
//! The endpoints are in "API Keys" and "OAuth" of <https://openrouter.ai/docs/api/api-reference/api-keys/create-a-new-api-key>.
//! The management key that makes, changes and ends keys is on <https://openrouter.ai/docs/guides/overview/auth/management-api-keys>.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore as _, rngs::OsRng};
use sauce::format::{Date, Value};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use super::{
    RequestError,
    http::{self, bearer},
    timestamp,
};

/// The host of the OpenRouter API, the only host that gets a key, a management key or a code.
pub const HOST: &str = "openrouter.ai";

/// The address that every request goes to, and which only a test changes.
pub const BASE: &str = "https://openrouter.ai/api/v1";

/// The start of a key, which a management key has too.
pub const KEY_PREFIX: &[u8] = b"sk-or-v1-";

/// The hex characters after the prefix of a key, in lowercase.
pub const KEY_HEX: usize = 64;

/// The bytes of the longest key that `inspect` takes and a declared bound must hold.
///
/// "Authentication" of the OpenRouter docs gives `sk-or-v1-` and 64 hex characters, 73 in total, for a key and a management key alike.
pub const LONGEST_KEY: usize = KEY_PREFIX.len() + KEY_HEX;

/// The characters of a key hash, which the examples of the API docs show as 64 lowercase hex characters, the SHA-256 digest of something.
const HASH_LENGTH: usize = 64;

/// The method of the code challenge, S256 of RFC 7636, which the link and the exchange both name.
pub const CHALLENGE_METHOD: &str = "S256";

/// The random bytes of a verifier.
/// Base64url writes 32 bytes as 43 characters, which is the shortest verifier that RFC 7636 allows, and 256 bits are the entropy that the RFC recommends.
const VERIFIER_BYTES: usize = 32;

/// The requests to one address of the OpenRouter API, with the agent that sends them.
pub struct Api<'a> {
    agent: &'a ureq::Agent,
    base: &'a str,
}

/// The request that a reply answers, its status and its body.
struct Answer {
    request: &'static str,
    status: u16,
    body: String,
}

/// The reply of an error, without its text.
#[derive(Deserialize)]
struct Failure {
    error: Problem,
}

/// An error of a reply, of which only the code reaches a message.
#[derive(Deserialize)]
struct Problem {
    code: u64,
}

/// A reply with the information of a key under `data`.
#[derive(Deserialize)]
struct Data<T> {
    data: T,
}

/// The reply of `POST /keys`, which gives the value of the key once.
#[derive(Deserialize)]
pub struct Created {
    pub data: Key,
    pub key: String,
}

/// What `POST /keys` says about the key that it made.
#[derive(Deserialize)]
pub struct Key {
    pub hash: String,
    pub expires_at: Option<String>,
}

/// What `PATCH /keys/{hash}` says about the key that it changed, of which the caller needs only the expiry, because it has the hash.
#[derive(Deserialize)]
struct Updated {
    expires_at: Option<String>,
}

/// What `GET /key` says about the key that sends it, as it comes.
#[derive(Deserialize)]
struct Reported {
    #[serde(rename = "label")]
    _label: Option<String>,
    expires_at: Option<String>,
    #[serde(default)]
    is_management_key: bool,
}

/// What `GET /key` says about the key that sends it, which has no hash.
pub struct Current {
    pub expires: Option<Date>,
    /// Whether the key is a management key, which no completion request takes.
    pub is_management_key: bool,
}

/// The reply of `POST /auth/keys`, which gives the value of the key once.
#[derive(Deserialize)]
pub struct Exchanged {
    pub key: String,
}

/// The hash of a key, which is safe in a URL path.
pub struct KeyHash<'a>(&'a str);

impl<'a> Api<'a> {
    pub fn new(agent: &'a ureq::Agent, base: &'a str) -> Self {
        Self { agent, base }
    }

    /// Asks about `key` itself, or gives `None` when OpenRouter answers 401, which it does for a key that it does not know or that expired.
    pub fn current(&self, key: &Value) -> Result<Option<Current>, RequestError> {
        let answer = read(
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
                .as_deref()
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
        read(
            "POST /keys",
            self.agent
                .post(self.url("/keys"))
                .header("Authorization", bearer(credential))
                .header("Content-Type", "application/json")
                .send(json_text(body)),
        )?
        .parse()
    }

    pub fn update(
        &self,
        credential: &Value,
        hash: &KeyHash<'_>,
        body: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<Option<String>, RequestError> {
        read(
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
        read(
            "DELETE /keys/{hash}",
            self.agent
                .delete(self.key(hash))
                .header("Authorization", bearer(credential))
                .call(),
        )?
        .succeeded()
    }

    /// Turns the code of the page of the link into a key, which takes no `Authorization`, because the verifier is what proves the right to the code.
    pub fn exchange(&self, code: &Value, verifier: &Value) -> Result<Exchanged, RequestError> {
        let body = json!({
            "code": String::from_utf8_lossy(code.expose()),
            "code_verifier": String::from_utf8_lossy(verifier.expose()),
            "code_challenge_method": CHALLENGE_METHOD,
        });
        read(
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
    /// Whether the status is 2xx, or else why not.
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

    /// The JSON of a reply that succeeded.
    fn parse<T: DeserializeOwned>(&self) -> Result<T, RequestError> {
        self.succeeded()?;
        http::reply(HOST, self.request, self.status, &self.body)
    }

    /// The date of an OpenRouter timestamp such as `2027-12-31T23:59:59Z` in this reply.
    fn date(&self, timestamp: &str) -> Result<Date, RequestError> {
        timestamp::date(timestamp).ok_or(RequestError::Expiry {
            host: HOST.into(),
            request: self.request,
            status: self.status,
        })
    }
}

impl<'a> TryFrom<&'a str> for KeyHash<'a> {
    type Error = RequestError;

    fn try_from(reference: &'a str) -> Result<Self, RequestError> {
        if is_hash(reference) {
            Ok(Self(reference))
        } else {
            Err(RequestError::Reference {
                host: HOST.into(),
                reference: reference.to_owned(),
            })
        }
    }
}

/// Whether `text` is a key hash of OpenRouter: 64 lowercase hex characters.
fn is_hash(text: &str) -> bool {
    text.len() == HASH_LENGTH
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn json_text(body: &serde_json::Map<String, serde_json::Value>) -> String {
    serde_json::to_string(body).expect("a JSON object with text keys is JSON")
}

/// A new code verifier of PKCE, as RFC 7636 section 4.1 says: 43 characters of `A-Z`, `a-z`, `0-9`, `-` and `_`, from the random generator of the system.
///
/// A person gets a code from the page of OpenRouter, and OpenRouter gives a key for that code only to whoever has the verifier whose challenge the link carried.
pub fn verifier() -> Value {
    let mut bytes = [0; VERIFIER_BYTES];
    OsRng.fill_bytes(&mut bytes);
    Value::from(URL_SAFE_NO_PAD.encode(bytes).into_bytes())
}

/// The code challenge of `verifier` by [`CHALLENGE_METHOD`], as RFC 7636 section 4.2 says: the SHA-256 digest of its characters, in base64url with no padding.
pub fn challenge(verifier: &Value) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose()))
}

/// The reply to `request`, with the request that it answers.
fn read(
    request: &'static str,
    reply: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<Answer, RequestError> {
    let (status, body) = http::read(HOST, reply)?;
    Ok(Answer {
        request,
        status,
        body,
    })
}

#[cfg(test)]
mod tests {
    use sauce::format::Value;

    use super::{Api, KeyHash, RequestError, challenge, verifier};
    use crate::issuer::http::{
        Fault,
        testing::{Server, agent, reply},
    };

    const HASH: &str = "f01d52606dc8f0a8303a7b5cc3fa07109c2e346cec7c0a16b40de462992ce943";

    fn credential() -> Value {
        Value::from(b"sk-or-v1-credential".to_vec())
    }

    /// The pair of Appendix B of RFC 7636.
    #[test]
    fn the_challenge_is_the_s256_of_the_verifier_in_base64url() {
        let verifier = Value::from(b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_vec());

        assert_eq!(
            challenge(&verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn a_verifier_is_43_characters_of_the_unreserved_set_and_a_new_one_each_time() {
        let first = verifier();
        let second = verifier();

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
