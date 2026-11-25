use std::fmt;

use crate::format::{Date, Facts, Issuer, Value};

use super::{Declaration, RequestError, find};

pub struct Made {
    pub value: Value,
    pub reference: String,
    pub expires: Option<Date>,
}

pub struct Link {
    pub url: String,
    pub verifier: Value,
    pub note: Option<String>,
}

pub struct Redeemed {
    pub value: Value,
    pub reference: Option<String>,
    /// `Ok(None)` is a provider that reports no expiry; `Err` is a lookup that failed after redemption, which keeps the token.
    pub expires: Result<Option<Date>, RequestError>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Plan {
    Api { renew: bool },
    New(String),
}

impl Plan {
    #[must_use]
    pub fn decide(record: &Issuer, declaration: &Declaration, facts: &Facts) -> Option<Self> {
        if record.r#type() != declaration.r#type {
            return Some(Self::New(format!(
                "the type changed from {} to {}",
                record.r#type(),
                declaration.r#type
            )));
        }
        if record.declaration() == declaration.digest() {
            return None;
        }
        let plugin = find(&declaration.r#type).expect("the manifest check found the plugin");
        Some(plugin.plan(declaration.renews(facts)))
    }
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api { .. } => f.write_str("update in place"),
            Self::New(reason) => write!(f, "requires a new token ({reason})"),
        }
    }
}
