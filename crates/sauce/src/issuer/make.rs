use std::fmt;

use sauce::format::{Date, Value};

use super::RequestError;

/// The reply to `make`: a new token.
pub struct Made {
    pub value: Value,
    /// What finds the token at the provider later, such as its ID, for the `ref` of the issuer fact.
    pub reference: String,
    pub expires: Option<Date>,
}

/// A page of the provider where a person makes a token with no credential, and gets a code that [`Redeemed`] comes from.
pub struct Link {
    pub url: String,
    /// The secret half of the PKCE pair of the link, which turns the code into the token and which only this run knows.
    pub verifier: Value,
    /// What the person needs to know about the link, such as an expiry that the page cannot take as declared and that the link asks for in another length.
    pub note: Option<String>,
}

/// The reply to `redeem`: the token that a code gave.
pub struct Redeemed {
    pub value: Value,
    /// What finds the token at the provider later, when the provider names it, for the `ref` of the issuer fact.
    pub reference: Option<String>,
    /// The expiry that the provider reports for the token, never the date that the link asked for, because the person can change it on the page.
    ///
    /// `Ok(None)` is a token that the provider says has no expiry, and the error is the failure of the request that asks, which does not lose the token.
    pub expires: Result<Option<Date>, RequestError>,
}

/// How `sauce update` brings a token to a changed declaration.
#[derive(Debug, PartialEq, Eq)]
pub enum Plan {
    /// The provider changes the token in place, and the value stays.
    Api,
    /// The declaration needs a new value, for the reason that the plan holds.
    New(String),
}

/// The plan after the name of the secret, such as "requires a new token (mattermost-token cannot update in place)".
impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api => f.write_str("update in place"),
            Self::New(reason) => write!(f, "requires a new token ({reason})"),
        }
    }
}
