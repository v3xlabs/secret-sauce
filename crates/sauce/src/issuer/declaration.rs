use std::num::NonZeroU16;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

use crate::format::{Facts, Issuer, IssuerReferenceError};

#[derive(Debug, Deserialize, PartialEq, Serialize)]
pub struct Declaration {
    pub r#type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days: Option<NonZeroU16>,
    #[serde(flatten)]
    pub settings: Map<String, Value>,
}

/// Secrets come from an input, never from the declaration.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSetting {
    #[serde(rename = "secret")]
    _secret: String,
}

pub struct Reference<'a> {
    pub key: String,
    pub secret: &'a str,
}

impl Declaration {
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let value = serde_json::to_value(self).expect("a declaration is JSON");
        Sha256::digest(value.to_string()).into()
    }

    pub(crate) fn references(&self) -> Vec<Reference<'_>> {
        let mut found = Vec::new();
        for (key, value) in &self.settings {
            walk(value, key.clone(), &mut found);
        }
        found
    }

    pub fn record(&self, reference: Option<&str>) -> Result<Issuer, IssuerReferenceError> {
        let issuer = Issuer::new(&self.r#type, self.digest())
            .expect("the manifest check found a built-in plugin of this type");
        match reference {
            Some(reference) => issuer.with_reference(reference),
            None => Ok(issuer),
        }
    }

    pub(crate) fn renews(&self, facts: &Facts) -> bool {
        match (self.days, facts.expires) {
            (None, expires) => expires.is_some(),
            (Some(_), None) => true,
            (Some(days), Some(expires)) => facts
                .issued
                .is_some_and(|issued| issued.days_until(expires) != i64::from(days.get())),
        }
    }
}

fn walk<'a>(value: &'a Value, key: String, found: &mut Vec<Reference<'a>>) {
    match value {
        Value::Object(object) => {
            if let (1, Some(Value::String(secret))) = (object.len(), object.get("secret")) {
                found.push(Reference { key, secret });
                return;
            }
            for (inner, value) in object {
                walk(value, format!("{key}.{inner}"), found);
            }
        }
        Value::Array(items) => {
            for (index, value) in items.iter().enumerate() {
                walk(value, format!("{key}.{index}"), found);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use serde_json::Map;

    use super::Declaration;
    use crate::format::{Date, Facts};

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

    fn declared(days: Option<u16>) -> Declaration {
        Declaration {
            r#type: String::from("github-pat"),
            days: days.and_then(NonZeroU16::new),
            settings: Map::new(),
        }
    }

    #[test]
    fn only_a_lifetime_that_differs_from_the_facts_renews() {
        let made = facts(Some("2026-11-24"), Some("2027-02-22"));
        let by_hand = facts(None, Some("2027-02-22"));
        let no_expiry = facts(Some("2026-11-24"), None);

        assert!(!declared(Some(90)).renews(&made), "the same lifetime");
        assert!(declared(Some(30)).renews(&made), "a shorter lifetime");
        assert!(declared(None).renews(&made), "a dropped expiry");
        assert!(
            !declared(Some(30)).renews(&by_hand),
            "no lifetime to compare"
        );
        assert!(
            declared(None).renews(&by_hand),
            "a dropped expiry of a token by hand"
        );
        assert!(
            declared(Some(90)).renews(&no_expiry),
            "a new expiry for a token with none"
        );
        assert!(declared(Some(90)).renews(&facts(None, None)));
        assert!(
            !declared(None).renews(&no_expiry),
            "no expiry on either side"
        );
    }
}
