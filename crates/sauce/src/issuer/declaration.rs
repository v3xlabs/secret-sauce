use std::num::NonZeroU16;

use sauce::format::{Issuer, IssuerReferenceError};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

/// What `sauce.secrets.<name>.issuer` declares: the plugin, the lifetime of the token, and the settings of the plugin.
#[derive(Debug, Deserialize, PartialEq, Serialize)]
pub struct Declaration {
    pub r#type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days: Option<NonZeroU16>,
    /// Every other key, which belongs to the plugin.
    #[serde(flatten)]
    pub settings: Map<String, Value>,
}

/// A set `{ secret = "<name>"; }` among the settings of a plugin, which the plugin reads as an input and never from the declaration.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSetting {
    #[serde(rename = "secret")]
    _secret: String,
}

/// A set `{ secret = "<name>"; }` inside a declaration, which refers to another secret.
pub struct Reference<'a> {
    /// Where the set is: the keys and list positions from the top of `issuer`, joined by `.`.
    pub key: String,
    pub secret: &'a str,
}

impl Declaration {
    /// The SHA-256 digest of the declaration as JSON with no spaces and the keys of each object in sorted order.
    pub fn digest(&self) -> [u8; 32] {
        // `serde_json` keeps the keys of an object sorted, and a flattened struct writes its own keys first, so the value goes through `Value` first.
        let value = serde_json::to_value(self).expect("a declaration is JSON");
        Sha256::digest(value.to_string()).into()
    }

    pub fn references(&self) -> Vec<Reference<'_>> {
        let mut found = Vec::new();
        for (key, value) in &self.settings {
            walk(value, key.clone(), &mut found);
        }
        found
    }

    /// The issuer fact of a value set for this declaration, with `reference` as its `ref`.
    pub fn record(&self, reference: Option<&str>) -> Result<Issuer, IssuerReferenceError> {
        let issuer = Issuer::new(&self.r#type, self.digest())
            .expect("the manifest check found a built-in plugin of this type");
        match reference {
            Some(reference) => issuer.with_reference(reference),
            None => Ok(issuer),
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
