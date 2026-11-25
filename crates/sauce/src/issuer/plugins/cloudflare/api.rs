use std::{fmt, marker::PhantomData};

use serde::{
    Deserialize, Deserializer,
    de::{self, DeserializeOwned, IgnoredAny, MapAccess, Visitor},
};

use crate::format::{Date, Value};
use crate::issuer::{
    RequestError,
    http::{self, Fault, bearer},
    timestamp::Timestamp,
};

pub const HOST: &str = "api.cloudflare.com";

pub const BASE: &str = "https://api.cloudflare.com/client/v4";

/// `cfut_` + 40 characters + a CRC32 checksum of up to 19 characters.
pub const LONGEST_TOKEN: usize = 64;

/// Cloudflare identifiers are always 32 characters.
const ID_LENGTH: usize = 32;

const ACTIVE: &str = "active";

pub struct Api<'a> {
    agent: &'a ureq::Agent,
    base: &'a str,
}

struct Answer {
    request: &'static str,
    status: u16,
    body: String,
}

/// A failed reply may give its result in any form, so it never stops the verdict.
struct Envelope<R> {
    success: bool,
    errors: Vec<Problem>,
    result: Option<R>,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum Member {
    Success,
    Errors,
    Result,
    #[serde(other)]
    Other,
}

/// Only the code reaches a message, never its text.
#[derive(Deserialize)]
struct Problem {
    code: u64,
}

impl<'de, R: Deserialize<'de>> Deserialize<'de> for Envelope<R> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Members<R>(PhantomData<R>);

        impl<'de, R: Deserialize<'de>> Visitor<'de> for Members<R> {
            type Value = Envelope<R>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a Cloudflare envelope")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Envelope<R>, A::Error> {
                let (mut success, mut errors, mut result) = (None, None, None);
                while let Some(member) = map.next_key()? {
                    match member {
                        Member::Success if success.is_some() => {
                            return Err(de::Error::duplicate_field("success"));
                        }
                        Member::Success => success = Some(map.next_value()?),
                        Member::Errors if errors.is_some() => {
                            return Err(de::Error::duplicate_field("errors"));
                        }
                        Member::Errors => errors = Some(map.next_value()?),
                        Member::Result => result = map.next_value()?,
                        Member::Other => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(Envelope {
                    success: success.unwrap_or_default(),
                    errors: errors.unwrap_or_default(),
                    result,
                })
            }
        }

        deserializer.deserialize_map(Members(PhantomData))
    }
}

#[derive(Deserialize)]
pub struct Created {
    pub id: String,
    pub value: String,
    pub expires_on: Option<Timestamp>,
}

#[derive(Debug, Deserialize)]
pub struct Group {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub scopes: Vec<String>,
}

#[derive(Deserialize)]
struct Known {
    id: String,
    status: String,
    expires_on: Option<Timestamp>,
}

pub struct Verified {
    pub id: String,
    pub status: String,
    pub expires: Option<Date>,
}

#[derive(Deserialize)]
pub struct Details {
    pub status: String,
    pub expires_on: Option<Timestamp>,
}

pub struct Id<'a>(&'a str);

pub struct TokenId<'a>(Id<'a>);

impl<'a> Api<'a> {
    pub fn new(agent: &'a ureq::Agent, base: &'a str) -> Self {
        Self { agent, base }
    }

    /// Cloudflare answers 401 for a token that it does not know.
    pub fn verify(&self, token: &Value) -> Result<Option<Verified>, RequestError> {
        let answer = Answer::read(
            "GET /user/tokens/verify",
            self.agent
                .get(self.url("/user/tokens/verify"))
                .header("Authorization", bearer(token))
                .call(),
        )?;
        if answer.status == 401 {
            return Ok(None);
        }
        let known: Known = answer.result()?;
        Ok(Some(Verified {
            expires: known
                .expires_on
                .as_ref()
                .map(|timestamp| answer.date(timestamp))
                .transpose()?,
            id: known.id,
            status: known.status,
        }))
    }

    pub fn permission_groups(&self, credential: &Value) -> Result<Vec<Group>, RequestError> {
        Answer::read(
            "GET /user/tokens/permission_groups",
            self.agent
                .get(self.url("/user/tokens/permission_groups"))
                .header("Authorization", bearer(credential))
                .call(),
        )?
        .result()
    }

    pub fn create(
        &self,
        credential: &Value,
        body: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<Created, RequestError> {
        Answer::read(
            "POST /user/tokens",
            self.agent
                .post(self.url("/user/tokens"))
                .header("Authorization", bearer(credential))
                .header("Content-Type", "application/json")
                .send(json(body)),
        )?
        .result()
    }

    pub fn put(
        &self,
        credential: &Value,
        id: &TokenId<'_>,
        body: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<(), RequestError> {
        Answer::read(
            "PUT /user/tokens/{id}",
            self.agent
                .put(self.token(id))
                .header("Authorization", bearer(credential))
                .header("Content-Type", "application/json")
                .send(json(body)),
        )?
        .succeeded()
    }

    pub fn delete(&self, credential: &Value, id: &TokenId<'_>) -> Result<(), RequestError> {
        Answer::read(
            "DELETE /user/tokens/{id}",
            self.agent
                .delete(self.token(id))
                .header("Authorization", bearer(credential))
                .call(),
        )?
        .succeeded()
    }

    pub fn details(&self, credential: &Value, id: &TokenId<'_>) -> Result<Details, RequestError> {
        Answer::read(
            "GET /user/tokens/{id}",
            self.agent
                .get(self.token(id))
                .header("Authorization", bearer(credential))
                .call(),
        )?
        .result()
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn token(&self, id: &TokenId<'_>) -> String {
        self.url(&format!("/user/tokens/{}", id.0))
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
        self.envelope::<IgnoredAny>().map(drop)
    }

    fn result<T: DeserializeOwned>(&self) -> Result<T, RequestError> {
        let result = self
            .envelope::<serde_json::Value>()?
            .ok_or_else(|| self.fault(Fault::Missing("result".to_owned())))?;
        T::deserialize(result).map_err(|error| self.fault(Fault::from(&error)))
    }

    fn envelope<R: DeserializeOwned>(&self) -> Result<Option<R>, RequestError> {
        let envelope = match http::reply::<Envelope<R>>(HOST, self.request, self.status, &self.body)
        {
            Ok(envelope) => envelope,
            Err(_) if !self.ok() => return Err(self.unexpected()),
            Err(error) => return Err(error),
        };
        if !envelope.success {
            return Err(RequestError::Refused {
                host: HOST.into(),
                status: self.status,
                codes: envelope.errors.iter().map(|problem| problem.code).collect(),
            });
        }
        if self.ok() {
            Ok(envelope.result)
        } else {
            Err(self.unexpected())
        }
    }

    fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    fn unexpected(&self) -> RequestError {
        RequestError::Status {
            host: HOST.into(),
            status: self.status,
        }
    }

    fn fault(&self, fault: Fault) -> RequestError {
        RequestError::Reply {
            host: HOST.into(),
            request: self.request,
            status: self.status,
            fault,
        }
    }

    fn date(&self, timestamp: &Timestamp) -> Result<Date, RequestError> {
        timestamp.date().ok_or(RequestError::Expiry {
            host: HOST.into(),
            request: self.request,
            status: self.status,
        })
    }
}

impl Verified {
    pub fn active(&self) -> bool {
        self.status == ACTIVE
    }
}

impl<'a> Id<'a> {
    pub fn new(text: &'a str) -> Option<Self> {
        (text.len() == ID_LENGTH
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        .then_some(Self(text))
    }
}

impl fmt::Display for Id<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl<'a> TryFrom<&'a str> for TokenId<'a> {
    type Error = RequestError;

    fn try_from(reference: &'a str) -> Result<Self, RequestError> {
        Id::new(reference)
            .map(Self)
            .ok_or_else(|| RequestError::Reference {
                host: HOST.into(),
                reference: reference.to_owned(),
            })
    }
}

fn json(body: &serde_json::Map<String, serde_json::Value>) -> String {
    serde_json::to_string(body).expect("a JSON object with text keys is JSON")
}

#[cfg(test)]
mod tests {
    use crate::format::Value;

    use super::{Api, RequestError, TokenId};
    use crate::issuer::http::{
        Fault,
        testing::{Server, agent, reply},
    };

    const ID: &str = "023e105f4ecef8ad9ca31a8372d0c353";

    fn credential() -> Value {
        Value::from(b"cfut_maker".to_vec())
    }

    #[test]
    fn a_cloudflare_error_body_is_refused_with_its_codes_and_not_its_text() {
        let server = Server::start([reply(
            "403 Forbidden",
            r#"{"success":false,"errors":[{"code":9109,"message":"Invalid access token cfut_maker"},{"code":1,"message":"two"}],"messages":[],"result":null}"#,
        )]);
        let agent = agent();
        let api = Api::new(&agent, server.base());
        let id = TokenId::try_from(ID).unwrap();

        let result = api.delete(&credential(), &id);

        server.finish();
        let Err(error @ RequestError::Refused { .. }) = result else {
            panic!("Cloudflare refused the request: {result:?}");
        };
        assert_eq!(
            error.to_string(),
            "api.cloudflare.com refused the request, status 403, error codes 9109, 1"
        );
    }

    #[test]
    fn a_refusal_gives_its_codes_whatever_its_result_holds() {
        let refusal =
            r#"{"success":false,"errors":[{"code":9109}],"result":{"id":1},"result":null}"#;
        let server = Server::start([
            reply("403 Forbidden", refusal),
            reply("403 Forbidden", refusal),
        ]);
        let agent = agent();
        let api = Api::new(&agent, server.base());
        let id = TokenId::try_from(ID).unwrap();

        let ended = api.delete(&credential(), &id);
        let groups = api.permission_groups(&credential());

        server.finish();
        for result in [ended, groups.map(|_| ())] {
            assert!(
                matches!(&result, Err(RequestError::Refused { status: 403, codes, .. }) if codes == &[9109]),
                "{result:?}"
            );
        }
    }

    #[test]
    fn a_reply_that_is_no_envelope_is_a_status_and_a_redirect_is_not_followed() {
        let server = Server::start([
            reply("502 Bad Gateway", "<html>bad gateway</html>"),
            "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:9/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                .to_owned(),
        ]);
        let agent = agent();
        let api = Api::new(&agent, server.base());

        let bad = api.permission_groups(&credential());
        let moved = api.permission_groups(&credential());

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
    fn only_a_lowercase_hex_identifier_of_32_characters_is_a_reference() {
        for (reference, passes) in [
            ("023e105f4ecef8ad9ca31a8372d0c353", true),
            ("023E105F4ECEF8AD9CA31A8372D0C353", false),
            ("023e105f4ecef8ad9ca31a8372d0c35", false),
            ("../zones/023e105f4ecef8ad9ca31a837", false),
        ] {
            assert_eq!(TokenId::try_from(reference).is_ok(), passes, "{reference}");
        }
    }

    #[test]
    fn a_reply_of_another_shape_names_the_request_and_the_status_and_never_a_value() {
        let server = Server::start([
            reply(
                "200 OK",
                r#"{"success":true,"errors":[],"result":"cfut_SECRETSECRET"}"#,
            ),
            reply(
                "200 OK",
                r#"{"success":true,"errors":[],"result":{"id":"x"}}"#,
            ),
        ]);
        let agent = agent();
        let api = Api::new(&agent, server.base());

        let wrong = api.verify(&credential());
        let missing = api.verify(&credential());

        server.finish();
        let (Err(wrong), Err(missing)) = (wrong, missing) else {
            panic!("neither reply has the shape of a token");
        };
        assert!(
            matches!(
                &wrong,
                RequestError::Reply {
                    host,
                    request: "GET /user/tokens/verify",
                    status: 200,
                    fault: Fault::Type { .. },
                } if host == "api.cloudflare.com"
            ),
            "{wrong:?}"
        );
        assert!(
            matches!(
                &missing,
                RequestError::Reply {
                    request: "GET /user/tokens/verify",
                    status: 200,
                    fault: Fault::Missing(field),
                    ..
                } if field == "status"
            ),
            "{missing:?}"
        );
        assert!(!wrong.to_string().contains("SECRET"));
    }

    #[test]
    fn an_expiry_that_is_no_date_names_the_request_and_never_its_text() {
        let server = Server::start([reply(
            "200 OK",
            r#"{"success":true,"errors":[],"result":{"id":"x","status":"active","expires_on":"cfut_SECRETSECRET"}}"#,
        )]);
        let agent = agent();
        let api = Api::new(&agent, server.base());

        let result = api.verify(&credential());

        server.finish();
        let Err(error) = result else {
            panic!("the expiry is no date");
        };
        assert!(
            matches!(
                &error,
                RequestError::Expiry { host, request: "GET /user/tokens/verify", status: 200 }
                    if host == "api.cloudflare.com"
            ),
            "{error:?}"
        );
        assert!(!error.to_string().contains("SECRET"));
    }
}
