use std::{fmt::Write as _, time::Duration};

use sauce::format::Value;
use serde::Deserialize;
use serde_json::error::Category;
use ureq::{config::ConfigBuilder, typestate::AgentScope};

/// The longest time that one request to a provider may take, from the connection to the last byte of the reply.
/// A provider that has not answered by then is down for the user, and a longer wait only holds the terminal.
const TIMEOUT: Duration = Duration::from_secs(30);

/// The longest name of a field that [`Fault::Missing`] names, which is longer than any field of a reply that a plugin reads.
const MISSING_FIELD_NAME: usize = 32;

/// A request to a provider that did not give a reply that the plugin knows.
///
/// No variant holds text that the provider sent, or an error whose message can quote such text, such as a `serde_json::Error`.
/// The text of a reply can quote the token or the credential of the request, and the message of an error reaches the terminal and the logs.
/// So an error names the request, such as `GET /key`, the status of its reply, and what is wrong with the reply, and never a value of the reply.
/// A refusal has the numeric codes of the provider and no text.
#[derive(Debug, thiserror::Error)]
pub enum RequestError {
    #[error("cannot reach {host}: {source}")]
    Reach {
        host: String,
        #[source]
        source: ureq::Error,
    },
    #[error("{host} answered with the unexpected status {status}")]
    Status { host: String, status: u16 },
    /// The body of the reply to `request` is not what the plugin reads.
    #[error("{host} answered {request} with status {status}; the reply {fault}")]
    Reply {
        host: String,
        request: &'static str,
        status: u16,
        fault: Fault,
    },
    /// The reply to `request` gave an expiry that is not a date that sauce reads.
    #[error(
        "{host} answered {request} with status {status}; sauce cannot read the expiry date in the reply"
    )]
    Expiry {
        host: String,
        request: &'static str,
        status: u16,
    },
    /// The provider understood the request and said no, with its status and the numeric codes of its errors.
    ///
    /// The text of a provider error can quote the token or the credential of the request, so it never reaches a message.
    #[error("{host} refused the request, status {status}, {}", error_codes(.codes))]
    Refused {
        host: String,
        status: u16,
        codes: Vec<u64>,
    },
    /// A `ref` of the issuer fact that is not what the provider gives, which sauce does not send in a URL.
    #[error("{reference:?} is not a token ID of {host}; sauce sent nothing")]
    Reference { host: String, reference: String },
    /// The declaration has a `days` whose expiry ends after the year 9999, which no fact can write, and which `describe` refuses first.
    #[error(
        "an expiry of {days} days for {host} ends after the year 9999; sauce cannot store that date"
    )]
    Days { host: String, days: u16 },
    /// A rule of the plugin stopped the request before sauce sent anything that changes a token, such as a bot that is a person.
    ///
    /// The plugin defines the error, which carries only what the declaration says, never a value of a reply.
    #[error(transparent)]
    Rule(Box<dyn std::error::Error + Send + Sync>),
    /// A request that reads failed before the request that changes a token, such as the lookup of the user that owns it.
    #[error("{0}; sauce sent nothing that changes the token")]
    Unsent(Box<RequestError>),
}

impl RequestError {
    /// A rule of the plugin that stopped the request, with the error of the plugin as its message.
    pub fn rule(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Rule(Box::new(error))
    }

    /// `self`, which a request that reads failed with before the request that changes a token, so the provider changed nothing.
    pub fn unsent(self) -> Self {
        Self::Unsent(Box::new(self))
    }

    /// The error of the request that failed, under any [`RequestError::Unsent`].
    pub fn cause(&self) -> &Self {
        match self {
            Self::Unsent(cause) => cause.cause(),
            error => error,
        }
    }

    /// Whether the provider changed nothing: sauce sent no request, or reached no server, or the provider answered with a 4xx status.
    ///
    /// A 5xx status or a lost reply can come after the provider took a request that changes a token, so the outcome is unknown.
    pub fn changed_nothing(&self) -> bool {
        match self {
            Self::Reach { source, .. } => {
                matches!(
                    source,
                    ureq::Error::HostNotFound | ureq::Error::ConnectionFailed
                ) || matches!(source, ureq::Error::Io(error) if error.kind() == std::io::ErrorKind::ConnectionRefused)
            }
            Self::Refused { status, .. } | Self::Status { status, .. } => {
                (400..500).contains(status)
            }
            Self::Reference { .. } | Self::Days { .. } | Self::Rule(_) | Self::Unsent(_) => true,
            Self::Reply { .. } | Self::Expiry { .. } => false,
        }
    }
}

/// What is wrong with the body of a reply, without any value of it.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    #[error("is not JSON")]
    Syntax,
    #[error("ends before its JSON does")]
    Truncated,
    #[error("has no `{0}`")]
    Missing(String),
    #[error("has a field of another type, at line {line} column {column}")]
    Type { line: usize, column: usize },
    /// A field that is of the right type, and not of the form that the provider gives, such as an ID of another length.
    #[error("gives `{0}` in a form that sauce does not read")]
    Form(&'static str),
}

impl From<&serde_json::Error> for Fault {
    /// The message of a `serde_json::Error` can quote the value that failed, so only its category, its line and column, and the name of a missing field go on.
    fn from(error: &serde_json::Error) -> Self {
        match error.classify() {
            Category::Io | Category::Syntax => Self::Syntax,
            Category::Eof => Self::Truncated,
            Category::Data => missing_field(&error.to_string()).map_or(
                Self::Type {
                    line: error.line(),
                    column: error.column(),
                },
                Self::Missing,
            ),
        }
    }
}

/// The configuration of an agent that follows no redirect and uses no proxy, so that a value goes only to the host of its request, and that gives every status as a reply.
///
/// A proxy from the environment would see the token of a request to a loopback address in plain HTTP.
fn config() -> ConfigBuilder<AgentScope> {
    ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(TIMEOUT))
        .max_redirects(0)
        .http_status_as_error(false)
}

/// The agent of a plugin, with the configuration of [`config`].
pub fn agent() -> ureq::Agent {
    ureq::Agent::new_with_config(config().build())
}

/// The value of the `Authorization` header that sends `secret` as a bearer token.
pub fn bearer(secret: &Value) -> String {
    format!("Bearer {}", String::from_utf8_lossy(secret.expose()))
}

/// The error for a request to `host` that failed before its reply was whole.
pub fn reach(host: &str, source: ureq::Error) -> RequestError {
    RequestError::Reach {
        host: host.to_owned(),
        source,
    }
}

/// The status and the body of `reply` from `host`, or why they did not arrive.
pub fn read(
    host: &str,
    reply: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<(u16, String), RequestError> {
    let mut reply = reply.map_err(|source| reach(host, source))?;
    let status = reply.status().as_u16();
    let body = reply
        .body_mut()
        .read_to_string()
        .map_err(|source| reach(host, source))?;
    Ok((status, body))
}

/// Percent-encodes every byte but the unreserved characters of RFC 3986, for a query value.
pub fn encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            write!(encoded, "%{byte:02X}").expect("a String takes any text");
        }
    }
    encoded
}

/// `body`, the reply of `request` with `status` from `host`, read as `T`, or what is wrong with it, with no value of it.
pub fn reply<'a, T: Deserialize<'a>>(
    host: &str,
    request: &'static str,
    status: u16,
    body: &'a str,
) -> Result<T, RequestError> {
    serde_json::from_str(body).map_err(|error| RequestError::Reply {
        host: host.to_owned(),
        request,
        status,
        fault: Fault::from(&error),
    })
}

/// The name in a `missing field` message of `serde`, which is the name of a field of a type of this crate, and never text of the reply.
fn missing_field(message: &str) -> Option<String> {
    let name = message.strip_prefix("missing field `")?.split('`').next()?;
    (name.len() <= MISSING_FIELD_NAME
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'))
    .then(|| name.to_owned())
}

/// The error codes of a [`RequestError::Refused`], after "and".
fn error_codes(codes: &[u64]) -> String {
    let list: Vec<String> = codes.iter().map(u64::to_string).collect();
    match list.as_slice() {
        [] => String::from("no error code"),
        [code] => format!("error code {code}"),
        codes => format!("error codes {}", codes.join(", ")),
    }
}

/// A server on 127.0.0.1 that answers the requests of a plugin test, and the agent that reaches it.
#[cfg(test)]
pub mod testing {
    use std::{
        io::{self, BufRead as _, BufReader, Read as _, Write as _},
        net::{TcpListener, TcpStream},
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    };

    pub use super::agent;

    /// How long the test server waits for each request, so that a request that goes elsewhere or never comes fails the test and does not hang it.
    const WAIT: Duration = Duration::from_secs(10);

    /// A request that reached the test server.
    pub struct Request {
        /// The request line, such as `GET /user HTTP/1.1`.
        pub line: String,
        /// Each header as its name in lowercase and its value.
        pub headers: Vec<(String, String)>,
        pub body: String,
    }

    /// A server that gives one reply to each of the requests that it is started with replies for, in order, and records them.
    pub struct Server {
        base: String,
        thread: JoinHandle<Vec<Request>>,
    }

    impl Request {
        /// The value of the header `name`, which is lowercase.
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(header, _)| header == name)
                .map(|(_, value)| value.as_str())
        }
    }

    impl Server {
        /// Starts a server that answers the first request with the first of `replies`, the second request with the second, and so on.
        ///
        /// Each reply is a whole HTTP reply with `connection: close`, because the server answers each request on a connection of its own.
        pub fn start(replies: impl IntoIterator<Item = impl Into<String>>) -> Self {
            let replies: Vec<String> = replies.into_iter().map(Into::into).collect();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            listener.set_nonblocking(true).unwrap();
            let thread = thread::spawn(move || {
                replies
                    .iter()
                    .map(|reply| {
                        let mut stream = accept(&listener);
                        let request = read(&mut stream);
                        stream.write_all(reply.as_bytes()).unwrap();
                        request
                    })
                    .collect()
            });
            Self { base, thread }
        }

        /// The address of the server with no path, such as `http://127.0.0.1:41234`.
        pub fn base(&self) -> &str {
            &self.base
        }

        /// The requests that the server got, once it has answered all of them.
        pub fn finish(self) -> Vec<Request> {
            self.thread.join().unwrap()
        }
    }

    /// A reply of Cloudflare style: `status` such as `200 OK`, and `body` as JSON.
    pub fn reply(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn accept(listener: &TcpListener) -> TcpStream {
        let deadline = Instant::now() + WAIT;
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(WAIT)).unwrap();
                    return stream;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "no request reached the test server in {WAIT:?}"
                    );
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("{error}"),
            }
        }
    }

    fn read(stream: &mut TcpStream) -> Request {
        let mut reader = BufReader::new(stream);
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let line = line.trim_end().to_owned();
            if line.is_empty() {
                break;
            }
            lines.push(line);
        }
        let line = lines.remove(0);
        let headers: Vec<(String, String)> = lines
            .iter()
            .map(|header| {
                let (name, value) = header.split_once(':').unwrap();
                (name.to_ascii_lowercase(), value.trim().to_owned())
            })
            .collect();
        let length = headers
            .iter()
            .find(|(name, _)| name == "content-length")
            .map_or(0, |(_, value)| value.parse().unwrap());
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        Request {
            line,
            headers,
            body: String::from_utf8(body).unwrap(),
        }
    }
}
