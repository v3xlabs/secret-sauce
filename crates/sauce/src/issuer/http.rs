use std::{
    fmt::{self, Write as _},
    time::Duration,
};

use serde::Deserialize;
use serde_json::error::Category;

use crate::format::Value;

const TIMEOUT: Duration = Duration::from_secs(30);

const MISSING_FIELD_NAME: usize = 32;

/// No variant holds provider text: a reply can quote the request's token.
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
    #[error("{host} answered {request} with status {status}; the reply {fault}")]
    Reply {
        host: String,
        request: &'static str,
        status: u16,
        fault: Fault,
    },
    #[error(
        "{host} answered {request} with status {status}; sauce cannot read the expiry date in the reply"
    )]
    Expiry {
        host: String,
        request: &'static str,
        status: u16,
    },
    /// Provider error text can quote the token, so only codes reach a message.
    #[error("{host} refused the request, status {status}, {}", ErrorCodes(.codes))]
    Refused {
        host: String,
        status: u16,
        codes: Vec<u64>,
    },
    #[error("{reference:?} is not a token ID of {host}; sauce sent nothing")]
    Reference { host: String, reference: String },
    #[error(
        "an expiry of {days} days for {host} ends after the year 9999; sauce cannot store that date"
    )]
    Days { host: String, days: u16 },
    /// Errors never carry a value from a reply.
    #[error(transparent)]
    Rule(Box<dyn std::error::Error + Send + Sync>),
    #[error("{0}; sauce sent nothing that changes the token")]
    Unsent(Box<RequestError>),
}

impl RequestError {
    pub(crate) fn reach(host: &str, source: ureq::Error) -> Self {
        Self::Reach {
            host: host.to_owned(),
            source,
        }
    }

    pub(crate) fn rule(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Rule(Box::new(error))
    }

    pub(crate) fn unsent(self) -> Self {
        Self::Unsent(Box::new(self))
    }

    #[must_use]
    pub fn cause(&self) -> &Self {
        match self {
            Self::Unsent(cause) => cause.cause(),
            error => error,
        }
    }

    /// A 5xx or a lost reply may still have changed the token.
    #[must_use]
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
    #[error("gives `{0}` in a form that sauce does not read")]
    Form(&'static str),
}

impl From<&serde_json::Error> for Fault {
    /// A `serde_json` error can quote the value, so only its category, position and a missing field's name are kept.
    fn from(error: &serde_json::Error) -> Self {
        match error.classify() {
            Category::Io | Category::Syntax => Self::Syntax,
            Category::Eof => Self::Truncated,
            Category::Data => {
                let message = error.to_string();
                // Any other name could be text of the reply.
                message
                    .strip_prefix("missing field `")
                    .and_then(|rest| rest.split('`').next())
                    .filter(|name| {
                        name.len() <= MISSING_FIELD_NAME
                            && name.bytes().all(|byte| {
                                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                            })
                    })
                    .map_or(
                        Self::Type {
                            line: error.line(),
                            column: error.column(),
                        },
                        |name| Self::Missing(name.to_owned()),
                    )
            }
        }
    }
}

struct ErrorCodes<'a>(&'a [u64]);

impl fmt::Display for ErrorCodes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            [] => f.write_str("no error code"),
            [code] => write!(f, "error code {code}"),
            codes => {
                let list: Vec<String> = codes.iter().map(u64::to_string).collect();
                write!(f, "error codes {}", list.join(", "))
            }
        }
    }
}

pub fn agent() -> ureq::Agent {
    // No proxy from the environment: a loopback `http` address would send the bearer token to it in clear.
    let config = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(TIMEOUT))
        .max_redirects(0)
        .http_status_as_error(false)
        .build();
    ureq::Agent::new_with_config(config)
}

pub fn bearer(secret: &Value) -> String {
    format!("Bearer {}", String::from_utf8_lossy(secret.expose()))
}

pub fn read(
    host: &str,
    reply: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<(u16, String), RequestError> {
    let mut reply = reply.map_err(|source| RequestError::reach(host, source))?;
    let status = reply.status().as_u16();
    let body = reply
        .body_mut()
        .read_to_string()
        .map_err(|source| RequestError::reach(host, source))?;
    Ok((status, body))
}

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

#[cfg(test)]
pub mod testing {
    use std::{
        io::{self, BufRead as _, BufReader, Read as _, Write as _},
        net::{TcpListener, TcpStream},
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    };

    pub use super::agent;

    const WAIT: Duration = Duration::from_secs(10);

    pub struct Request {
        pub line: String,
        pub headers: Vec<(String, String)>,
        pub body: String,
    }

    pub struct Server {
        base: String,
        thread: JoinHandle<Vec<Request>>,
    }

    impl Request {
        fn read(stream: &mut TcpStream) -> Self {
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
            Self {
                line,
                headers,
                body: String::from_utf8(body).unwrap(),
            }
        }

        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(header, _)| header == name)
                .map(|(_, value)| value.as_str())
        }
    }

    impl Server {
        pub fn start(replies: impl IntoIterator<Item = impl Into<String>>) -> Self {
            let replies: Vec<String> = replies.into_iter().map(Into::into).collect();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            listener.set_nonblocking(true).unwrap();
            let thread = thread::spawn(move || {
                replies
                    .iter()
                    .map(|reply| {
                        let deadline = Instant::now() + WAIT;
                        let mut stream = loop {
                            match listener.accept() {
                                Ok((stream, _)) => {
                                    stream.set_nonblocking(false).unwrap();
                                    stream.set_read_timeout(Some(WAIT)).unwrap();
                                    break stream;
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
                        };
                        let request = Request::read(&mut stream);
                        stream.write_all(reply.as_bytes()).unwrap();
                        request
                    })
                    .collect()
            });
            Self { base, thread }
        }

        pub fn base(&self) -> &str {
            &self.base
        }

        pub fn finish(self) -> Vec<Request> {
            self.thread.join().unwrap()
        }
    }

    pub fn reply(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    }
}
