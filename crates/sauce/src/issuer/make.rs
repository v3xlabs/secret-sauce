use std::{fmt, num::NonZeroU16};

use sauce::format::{Date, Facts, Issuer, Value};

use super::{Declaration, RequestError, find};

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
    Api {
        /// Whether the expiry of the token changes, so that the update asks the provider for the new one and the record takes today as `issued`.
        renew: bool,
    },
    /// The declaration needs a new value, for the reason that the plan holds.
    New(String),
}

impl Plan {
    /// How `sauce update` brings the token of `facts`, set for `record`, to `declaration`, or `None` when the record is of that declaration already.
    ///
    /// `sauce status` names the same plan in its fix, so the two never disagree.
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
        Some(plugin.plan(renews(declaration.days, facts)))
    }
}

/// The plan after the name of the secret, such as "requires a new token (mattermost-token cannot update in place)".
impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api { .. } => f.write_str("update in place"),
            Self::New(reason) => write!(f, "requires a new token ({reason})"),
        }
    }
}

/// Whether the lifetime that the declaration gives differs from the one that the facts show, so that the expiry of the token changes.
///
/// `days` differs from the lifetime from `issued` to `expires`, or the declaration has no `days` and the token has an expiry, or it has `days` and the token has none.
/// Facts with an expiry and no `issued` show no lifetime to compare, so a declaration with `days` leaves the expiry.
fn renews(days: Option<NonZeroU16>, facts: &Facts) -> bool {
    match (days, facts.expires) {
        (None, expires) => expires.is_some(),
        (Some(_), None) => true,
        (Some(days), Some(expires)) => facts
            .issued
            .is_some_and(|issued| issued.days_until(expires) != i64::from(days.get())),
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use sauce::format::{Date, Facts};

    use super::renews;

    fn date(text: &str) -> Date {
        text.parse().unwrap()
    }

    fn facts(issued: Option<&str>, expires: Option<&str>) -> Facts {
        Facts {
            version: 1,
            set: date("2026-11-24"),
            issued: issued.map(date),
            expires: expires.map(date),
            generator: None,
            issuer: None,
            formerly: Vec::new(),
            revoke: false,
        }
    }

    #[test]
    fn only_a_lifetime_that_differs_from_the_facts_renews() {
        let days = NonZeroU16::new;
        let made = facts(Some("2026-11-24"), Some("2027-02-22"));
        let by_hand = facts(None, Some("2027-02-22"));
        let no_expiry = facts(Some("2026-11-24"), None);

        assert!(!renews(days(90), &made), "the same lifetime");
        assert!(renews(days(30), &made), "a shorter lifetime");
        assert!(renews(None, &made), "a dropped expiry");
        assert!(!renews(days(30), &by_hand), "no lifetime to compare");
        assert!(
            renews(None, &by_hand),
            "a dropped expiry of a token by hand"
        );
        assert!(
            renews(days(90), &no_expiry),
            "a new expiry for a token with none"
        );
        assert!(renews(days(90), &facts(None, None)));
        assert!(!renews(None, &no_expiry), "no expiry on either side");
    }
}
