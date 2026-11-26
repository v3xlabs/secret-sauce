use rand::{Rng as _, RngCore as _, rngs::OsRng};
use ssh_key::{Algorithm, LineEnding, PrivateKey};
use zeroize::Zeroizing;

use crate::format::Value;
use crate::manifest::{Definition, Generator, Once};

/// Equals `longestOf` in `nix/module.nix`.
const ED25519_BYTES: usize = 387;

const EVERY_BYTE: [u8; 256] = {
    let mut bytes = [0; 256];
    let mut index = 0;
    while index < bytes.len() {
        bytes[index] = index.to_le_bytes()[0];
        index += 1;
    }
    bytes
};

/// 4 bytes short of the largest step in `docs/spec/format.md`.
pub const LARGEST: usize = 65_532;

static ENCODINGS: [Encoding; 6] = [
    Encoding {
        name: "alphanum",
        alphabet: b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        padded: false,
    },
    Encoding {
        name: "hex",
        alphabet: b"0123456789abcdef",
        padded: false,
    },
    Encoding {
        name: "base64",
        alphabet: b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        padded: true,
    },
    Encoding {
        name: "base64url",
        alphabet: b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
        padded: false,
    },
    Encoding {
        name: "digits",
        alphabet: b"0123456789",
        padded: false,
    },
    Encoding {
        name: "raw",
        alphabet: &EVERY_BYTE,
        padded: false,
    },
];

pub struct Encoding {
    name: &'static str,
    alphabet: &'static [u8],
    padded: bool,
}

pub enum Recipe {
    /// `min` and `max` count the prefix.
    Text {
        prefix: String,
        encoding: &'static Encoding,
        min: usize,
        max: usize,
    },
    Bytes {
        prefix: String,
        encoding: &'static Encoding,
        count: usize,
    },
    Ed25519,
}

#[derive(Debug, thiserror::Error)]
pub enum RecipeError {
    #[error(
        "sauce cannot make `{0}`; use `min` and `max` with alphanum, hex, base64, base64url or digits, `bytes` with hex, base64, base64url or raw, or an ssh-ed25519 `generator` key pair"
    )]
    Unsupported(String),
    #[error("`{0}` makes values longer than the {LARGEST} bytes that a file holds")]
    TooLong(String),
    #[error(
        "`{declaration}` makes values of up to {longest} bytes, more than its maxLength of {max_length}"
    )]
    OverMaxLength {
        declaration: String,
        longest: usize,
        max_length: usize,
    },
    #[error(
        "`{0}` has no random characters or bytes, because `min` and `max` count the prefix and `min` must be longer than it, and `bytes` must be above zero"
    )]
    NoRandomPart(String),
    #[error("`generator` and `once` are both set, and a secret can have one of them or neither")]
    GeneratorAndOnce,
}

pub struct Made {
    pub value: Value,
    pub public: Option<String>,
}

impl Recipe {
    pub fn new(definition: &Definition) -> Result<Option<Self>, RecipeError> {
        let recipe = match (&definition.generator, &definition.once) {
            (None, None) => return Ok(None),
            (Some(generator), None) => Self::generator(generator),
            (None, Some(once)) => Self::once(once),
            (Some(_), Some(_)) => return Err(RecipeError::GeneratorAndOnce),
        };
        let declaration = || definition.declaration().unwrap_or_default();
        let recipe = recipe.ok_or_else(|| RecipeError::Unsupported(declaration()))?;
        let random = match &recipe {
            Self::Text { prefix, min, .. } => *min > prefix.len(),
            Self::Bytes { count, .. } => *count > 0,
            Self::Ed25519 => true,
        };
        if !random {
            return Err(RecipeError::NoRandomPart(declaration()));
        }
        if recipe.bound() > LARGEST {
            return Err(RecipeError::TooLong(declaration()));
        }
        if let Some(max_length) = definition.max_length
            && recipe.bound() > max_length
        {
            return Err(RecipeError::OverMaxLength {
                declaration: declaration(),
                longest: recipe.bound(),
                max_length,
            });
        }
        Ok(Some(recipe))
    }

    pub(crate) fn bound(&self) -> usize {
        match self {
            Self::Text { max, .. } => *max,
            Self::Bytes {
                prefix,
                encoding,
                count,
            } => prefix.len().saturating_add(encoding.length(*count)),
            Self::Ed25519 => ED25519_BYTES,
        }
    }

    pub fn make(&self) -> Made {
        match self {
            Self::Text {
                prefix,
                encoding,
                min,
                max,
            } => {
                let length = OsRng.gen_range(*min..=*max);
                let mut text = Vec::with_capacity(length);
                text.extend_from_slice(prefix.as_bytes());
                text.extend(
                    (prefix.len()..length)
                        .map(|_| encoding.alphabet[OsRng.gen_range(0..encoding.alphabet.len())]),
                );
                Made {
                    value: Value::from(text),
                    public: None,
                }
            }
            Self::Bytes {
                prefix,
                encoding,
                count,
            } => {
                let mut bytes = Zeroizing::new(vec![0; *count]);
                OsRng.fill_bytes(&mut bytes);
                let text = encoding.encode(prefix.as_bytes(), &bytes);
                Made {
                    value: Value::from(text),
                    public: None,
                }
            }
            Self::Ed25519 => {
                let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
                    .expect("ssh-key makes ed25519 keys");
                let private = key
                    .to_openssh(LineEnding::LF)
                    .expect("an ed25519 key encodes as OpenSSH text");
                let public = key
                    .public_key()
                    .to_openssh()
                    .expect("an ed25519 public key encodes as OpenSSH text");
                Made {
                    value: Value::from(private.as_bytes().to_vec()),
                    public: Some(public),
                }
            }
        }
    }

    /// Says how a value differs from what the recipe makes, in words that never quote the value.
    pub fn inspect(&self, value: &[u8]) -> Result<(), String> {
        let (Self::Text { prefix, .. } | Self::Bytes { prefix, .. }) = self else {
            return Ok(());
        };
        let Some(rest) = value.strip_prefix(prefix.as_bytes()) else {
            return Err(format!(
                "does not start with {prefix:?}, the prefix of its declaration"
            ));
        };
        match self {
            Self::Text {
                encoding, min, max, ..
            } => {
                if !rest.iter().all(|byte| encoding.alphabet.contains(byte)) {
                    return Err(format!(
                        "has a character that {} does not make",
                        encoding.name
                    ));
                }
                if value.len() < *min {
                    return Err(format!(
                        "is shorter than the {min} bytes that its declaration makes"
                    ));
                }
                if value.len() > *max {
                    return Err(format!(
                        "is longer than the {max} bytes that its declaration makes"
                    ));
                }
                Ok(())
            }
            Self::Bytes {
                encoding, count, ..
            } => {
                if encoding.holds(rest, *count) {
                    Ok(())
                } else {
                    Err(format!(
                        "is not {count} bytes in {}, as its declaration makes",
                        encoding.name
                    ))
                }
            }
            Self::Ed25519 => Ok(()),
        }
    }

    fn generator(generator: &Generator) -> Option<Self> {
        match generator {
            Generator {
                encoding: None,
                min: None,
                max: None,
                bytes: None,
                prefix: None,
                keypair: Some(keypair),
            } if keypair == "ssh-ed25519" => Some(Self::Ed25519),
            Generator {
                encoding: Some(encoding),
                min,
                max,
                bytes,
                prefix,
                keypair: None,
            } => Self::encoded(encoding, *min, *max, *bytes, prefix.as_deref()),
            _ => None,
        }
    }

    fn once(once: &Once) -> Option<Self> {
        let Once {
            encoding: Some(encoding),
            min,
            max,
            bytes,
            prefix,
        } = once
        else {
            return None;
        };
        Self::encoded(encoding, *min, *max, *bytes, prefix.as_deref())
    }

    fn encoded(
        encoding: &str,
        min: Option<u32>,
        max: Option<u32>,
        bytes: Option<u32>,
        prefix: Option<&str>,
    ) -> Option<Self> {
        let encoding = Encoding::find(encoding)?;
        let unprefixed = prefix.is_none();
        let prefix = prefix.unwrap_or_default().to_owned();
        match (min, max, bytes) {
            (Some(min), Some(max), None) if min <= max && !encoding.raw() => Some(Self::Text {
                prefix,
                encoding,
                min: usize::try_from(min).ok()?,
                max: usize::try_from(max).ok()?,
            }),
            (None, None, Some(bytes)) if encoding.decodes() && (unprefixed || !encoding.raw()) => {
                Some(Self::Bytes {
                    prefix,
                    encoding,
                    count: usize::try_from(bytes).ok()?,
                })
            }
            _ => None,
        }
    }
}

impl Encoding {
    fn find(name: &str) -> Option<&'static Self> {
        ENCODINGS.iter().find(|encoding| encoding.name == name)
    }

    fn decodes(&self) -> bool {
        self.alphabet.len().is_power_of_two()
    }

    fn raw(&self) -> bool {
        self.alphabet.len() == EVERY_BYTE.len()
    }

    fn bits(&self) -> usize {
        usize::try_from(self.alphabet.len().ilog2()).expect("a bit count fits in usize")
    }

    fn length(&self, count: usize) -> usize {
        let length = count.saturating_mul(8).div_ceil(self.bits());
        if self.padded {
            length.next_multiple_of(4)
        } else {
            length
        }
    }

    fn encode(&self, prefix: &[u8], bytes: &[u8]) -> Vec<u8> {
        let bits = self.bits();
        let mask = self.alphabet.len() - 1;
        let mut text = Vec::with_capacity(prefix.len() + self.length(bytes.len()));
        text.extend_from_slice(prefix);
        let mut buffer = 0_usize;
        let mut held = 0;
        for byte in bytes {
            buffer = (buffer << 8) | usize::from(*byte);
            held += 8;
            while held >= bits {
                held -= bits;
                text.push(self.alphabet[(buffer >> held) & mask]);
            }
        }
        if held > 0 {
            text.push(self.alphabet[(buffer << (bits - held)) & mask]);
        }
        text.resize(prefix.len() + self.length(bytes.len()), b'=');
        text
    }

    /// Whether `text` is the one spelling that `encode` gives for `count` bytes, so misplaced padding and stray low bits do not pass.
    fn holds(&self, text: &[u8], count: usize) -> bool {
        if text.len() != self.length(count) {
            return false;
        }
        let bits = self.bits();
        let mut bytes = Zeroizing::new(Vec::with_capacity(count));
        let mut buffer = 0_usize;
        let mut held = 0;
        for letter in text.iter().take(count.saturating_mul(8).div_ceil(bits)) {
            let Some(index) = self.alphabet.iter().position(|known| known == letter) else {
                return false;
            };
            buffer = (buffer << bits) | index;
            held += bits;
            if held >= 8 {
                held -= 8;
                bytes
                    .push(u8::try_from((buffer >> held) & 0xff).expect("a masked byte fits in u8"));
            }
        }
        bytes.len() == count && *Zeroizing::new(self.encode(b"", &bytes)) == text
    }
}

#[cfg(test)]
mod tests {
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };

    use super::{ENCODINGS, Encoding, Recipe, RecipeError};
    use crate::manifest::Definition;

    fn recipe(declaration: &str) -> Option<Recipe> {
        let definition: Definition = serde_json::from_str(&format!(
            r#"{{ "file": "a.sauce.yaml", "generator": {declaration} }}"#
        ))
        .unwrap();
        Recipe::new(&definition).ok().flatten()
    }

    fn member(name: &str, byte: u8) -> bool {
        match name {
            "alphanum" => byte.is_ascii_alphanumeric(),
            "hex" => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
            "base64" => byte.is_ascii_alphanumeric() || b"+/".contains(&byte),
            "base64url" => byte.is_ascii_alphanumeric() || b"-_".contains(&byte),
            "digits" => byte.is_ascii_digit(),
            "raw" => true,
            _ => panic!("the test does not know the encoding {name}"),
        }
    }

    fn decode(name: &str, text: &[u8]) -> Vec<u8> {
        match name {
            "hex" => text
                .chunks(2)
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect(),
            "base64" => STANDARD.decode(text).unwrap(),
            "base64url" => URL_SAFE_NO_PAD.decode(text).unwrap(),
            "raw" => text.to_vec(),
            _ => panic!("the test cannot decode {name}"),
        }
    }

    #[test]
    fn each_encoding_makes_its_own_characters_in_range() {
        for encoding in &ENCODINGS {
            let Encoding { name, alphabet, .. } = encoding;
            let mut alphabet = alphabet.to_vec();
            alphabet.sort_unstable();
            let expected: Vec<u8> = (0..=u8::MAX).filter(|byte| member(name, *byte)).collect();
            assert_eq!(alphabet, expected, "the alphabet of {name}");

            if encoding.raw() {
                continue;
            }
            let recipe = recipe(&format!(
                r#"{{ "encoding": "{name}", "min": 5, "max": 9 }}"#
            ))
            .unwrap();
            for _ in 0..200 {
                let made = recipe.make();
                let value = made.value.expose();
                assert!(
                    (5..=9).contains(&value.len()),
                    "{name} made {} characters",
                    value.len()
                );
                assert!(
                    value.iter().all(|byte| member(name, *byte)),
                    "{name} made a character outside its alphabet"
                );
            }
        }
    }

    #[test]
    fn bytes_decode_to_exactly_that_many_bytes() {
        for encoding in ENCODINGS.iter().filter(|encoding| encoding.decodes()) {
            let name = encoding.name;
            for count in 1..=10_u8 {
                let recipe =
                    recipe(&format!(r#"{{ "encoding": "{name}", "bytes": {count} }}"#)).unwrap();
                let made = recipe.make();
                let value = made.value.expose();
                assert_eq!(
                    decode(name, value).len(),
                    usize::from(count),
                    "{name} with {count} bytes"
                );
                assert_eq!(value.len(), recipe.bound(), "{name} with {count} bytes");

                let input: Vec<u8> = (0..count)
                    .map(|byte| byte.wrapping_mul(37).wrapping_add(200))
                    .collect();
                assert_eq!(
                    decode(name, &encoding.encode(b"", &input)),
                    input,
                    "{name} with {count} bytes"
                );
            }
        }
    }

    #[test]
    fn bytes_need_an_encoding_that_decodes_and_exclude_min_and_max() {
        assert!(recipe(r#"{ "encoding": "alphanum", "bytes": 8 }"#).is_none());
        assert!(recipe(r#"{ "encoding": "digits", "bytes": 8 }"#).is_none());
        assert!(recipe(r#"{ "encoding": "base64url", "min": 8, "max": 8, "bytes": 8 }"#).is_none());
        assert!(recipe(r#"{ "encoding": "base64url", "min": 9, "max": 8 }"#).is_none());
    }

    #[test]
    fn raw_takes_only_bytes_and_bounds_them_by_their_count() {
        let raw = recipe(r#"{ "encoding": "raw", "bytes": 32 }"#).unwrap();
        assert_eq!(raw.bound(), 32);
        assert_eq!(raw.make().value.expose().len(), 32);
        assert!(recipe(r#"{ "encoding": "raw", "min": 8, "max": 8 }"#).is_none());
        assert!(recipe(r#"{ "encoding": "raw", "min": 8, "max": 8, "bytes": 8 }"#).is_none());
        assert!(recipe(r#"{ "encoding": "raw", "bytes": 8, "prefix": "tk_" }"#).is_none());
        assert!(recipe(r#"{ "encoding": "raw", "bytes": 8, "prefix": "" }"#).is_none());
    }

    #[test]
    fn recipe_with_no_random_part_stops() {
        for (kind, declaration) in [
            (
                "generator",
                r#"{ "encoding": "alphanum", "min": 3, "max": 5, "prefix": "tk_" }"#,
            ),
            (
                "generator",
                r#"{ "encoding": "alphanum", "min": 0, "max": 5 }"#,
            ),
            (
                "generator",
                r#"{ "encoding": "hex", "bytes": 0, "prefix": "tk_" }"#,
            ),
            ("once", r#"{ "encoding": "hex", "bytes": 0 }"#),
            (
                "once",
                r#"{ "encoding": "base64", "min": 3, "max": 3, "prefix": "tk_" }"#,
            ),
        ] {
            let definition: Definition = serde_json::from_str(&format!(
                r#"{{ "file": "a.sauce.yaml", "{kind}": {declaration} }}"#
            ))
            .unwrap();

            assert!(
                matches!(Recipe::new(&definition), Err(RecipeError::NoRandomPart(_))),
                "{kind} {declaration}"
            );
        }
        assert!(
            recipe(r#"{ "encoding": "alphanum", "min": 4, "max": 5, "prefix": "tk_" }"#).is_some()
        );
    }

    #[test]
    fn inspect_takes_every_made_value_and_names_what_differs() {
        for encoding in &ENCODINGS {
            let name = encoding.name;
            let declarations = if encoding.raw() {
                vec![format!(r#"{{ "encoding": "{name}", "bytes": 7 }}"#)]
            } else {
                let mut declarations = vec![format!(
                    r#"{{ "encoding": "{name}", "min": 6, "max": 9, "prefix": "tk_" }}"#
                )];
                if encoding.decodes() {
                    declarations.push(format!(
                        r#"{{ "encoding": "{name}", "bytes": 7, "prefix": "tk_" }}"#
                    ));
                }
                declarations
            };
            for declaration in declarations {
                let recipe = recipe(&declaration).unwrap();
                for _ in 0..50 {
                    assert_eq!(
                        recipe.inspect(recipe.make().value.expose()),
                        Ok(()),
                        "{declaration}"
                    );
                }
            }
        }

        let token =
            recipe(r#"{ "encoding": "hex", "min": 8, "max": 10, "prefix": "tk_" }"#).unwrap();
        let problem = |value: &str| token.inspect(value.as_bytes()).unwrap_err();
        assert!(problem("ab12cd34").contains("\"tk_\""));
        assert!(problem("tk_ab12XY").contains("hex"));
        assert!(problem("tk_ab12").contains("shorter"));
        assert!(problem("tk_ab12cd34").contains("longer"));

        let padded = recipe(r#"{ "encoding": "base64", "bytes": 1 }"#).unwrap();
        let unpadded = recipe(r#"{ "encoding": "base64url", "bytes": 1 }"#).unwrap();
        for (recipe, value, takes) in [
            (&padded, "QQ==", true),
            (&padded, "====", false),
            (&padded, "QR==", false),
            (&padded, "Q=Q=", false),
            (&padded, "QQ=", false),
            (&unpadded, "QQ", true),
            (&unpadded, "QR", false),
            (&unpadded, "QQ==", false),
        ] {
            assert_eq!(recipe.inspect(value.as_bytes()).is_ok(), takes, "{value}");
        }
        let text = recipe(r#"{ "encoding": "base64", "min": 4, "max": 4 }"#).unwrap();
        assert!(text.inspect(b"ab=c").unwrap_err().contains("base64"));
    }

    #[test]
    fn generator_and_once_together_stop() {
        let definition: Definition = serde_json::from_str(
            r#"{
                "file": "a.sauce.yaml",
                "generator": { "encoding": "hex", "bytes": 16 },
                "once": { "encoding": "hex", "bytes": 1024 }
            }"#,
        )
        .unwrap();

        assert!(Recipe::new(&definition).is_err());
    }
}
