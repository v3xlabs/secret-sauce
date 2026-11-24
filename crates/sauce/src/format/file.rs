use std::{collections::HashSet, fmt, iter::Peekable, str::Lines};

use age_core::format::Stanza;
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD as BASE64};

use super::{LARGEST_PGP_WRAP, Name, seal::Step};

/// One DNS label, as `networking.hostName` of NixOS allows.
const HOST_NAME_BYTES: usize = 63;

/// The 20 bytes of a version 4 key in hex, which gpg 2.4 makes.
const FINGERPRINT_CHARS: usize = 40;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key {
    Age(String),
    /// In upper case hex.
    Pgp(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reader {
    /// `admin`, or the name of a host.
    pub r#for: String,
    pub key: Key,
}

#[derive(Debug, thiserror::Error)]
#[error("line {line} of the file is not in the `.sauce.yaml` format")]
pub struct ParseError {
    pub line: usize,
}

pub struct File {
    /// 2 when the facts have an issuer, else 1.
    pub format: u8,
    pub name: Name,
    pub commitment: [u8; 32],
    pub facts: Vec<u8>,
    pub value: Vec<u8>,
    pub entries: Vec<Entry>,
}

pub struct Entry {
    pub reader: Reader,
    pub wrap: Wrap,
}

pub enum Wrap {
    Age(Vec<Stanza>),
    Pgp(Vec<u8>),
}

struct Cursor<'a> {
    lines: Peekable<Lines<'a>>,
    number: usize,
}

struct Encoded<'a>(&'a str);

impl File {
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let mut lines = Cursor {
            lines: text.lines().peekable(),
            number: 0,
        };
        let format = match lines.next("sauce: ")? {
            "1" => 1,
            "2" => 2,
            _ => return Err(ParseError { line: lines.number }),
        };
        let name = lines.next("name: ")?.parse().ok();
        let name = lines.check(name)?;
        let commitment = Encoded(lines.next("commitment: ")?)
            .decode()
            .and_then(|key| key.try_into().ok());
        let commitment = lines.check(commitment)?;
        let facts = Encoded(lines.next("facts: ")?).sealed();
        let facts = lines.check(facts)?;
        let value = Encoded(lines.next("value: ")?).sealed();
        let value = lines.check(value)?;
        lines.line("keys:")?;
        let mut entries = Vec::new();
        let mut fingerprints = HashSet::new();
        while let Some(host) = lines.next_if("  - for: ") {
            let entry = if let Some(age) = lines.next_if("    age: ") {
                let reader = Reader {
                    r#for: host.to_owned(),
                    key: Key::Age(age.to_owned()),
                };
                lines.check(reader.is_valid().then_some(()))?;
                lines.line("    wrap:")?;
                let mut wrap = Vec::new();
                while let Some(stanza) = lines.stanza() {
                    wrap.push(stanza?);
                }
                lines.check((!wrap.is_empty()).then_some(()))?;
                Entry {
                    reader,
                    wrap: Wrap::Age(wrap),
                }
            } else {
                let fingerprint = lines.next("    pgp: ")?;
                let reader = Reader {
                    r#for: host.to_owned(),
                    key: Key::Pgp(fingerprint.to_owned()),
                };
                // One entry for each fingerprint, so that gpg gets at most one try for each fingerprint in each file.
                let unique = fingerprints.insert(fingerprint);
                lines.check((reader.is_valid() && unique).then_some(()))?;
                let wrap = Encoded(lines.next("    wrap: ")?);
                let wrap = if (1..=LARGEST_PGP_WRAP).contains(&wrap.decoded_length()) {
                    wrap.decode()
                } else {
                    None
                };
                Entry {
                    reader,
                    wrap: Wrap::Pgp(lines.check(wrap)?),
                }
            };
            entries.push(entry);
        }
        lines.check((!entries.is_empty()).then_some(()))?;
        let file = Self {
            format,
            name,
            commitment,
            facts,
            value,
            entries,
        };
        // Comparing the input with the printed file leaves one spelling for each field.
        let printed = file.to_string();
        if printed != text {
            let same = printed
                .split_inclusive('\n')
                .zip(text.split_inclusive('\n'))
                .take_while(|(printed, text)| printed == text)
                .count();
            return Err(ParseError { line: same + 1 });
        }
        Ok(file)
    }
}

impl fmt::Display for File {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "sauce: {}", self.format)?;
        writeln!(f, "name: {}", self.name)?;
        writeln!(f, "commitment: {}", BASE64.encode(self.commitment))?;
        writeln!(f, "facts: {}", BASE64.encode(&self.facts))?;
        writeln!(f, "value: {}", BASE64.encode(&self.value))?;
        writeln!(f, "keys:")?;
        for entry in &self.entries {
            writeln!(f, "  - for: {}", entry.reader.r#for)?;
            match &entry.reader.key {
                Key::Age(age) => writeln!(f, "    age: {age}")?,
                Key::Pgp(fingerprint) => writeln!(f, "    pgp: {fingerprint}")?,
            }
            match &entry.wrap {
                Wrap::Age(stanzas) => {
                    writeln!(f, "    wrap:")?;
                    for stanza in stanzas {
                        write!(f, "      - {}", stanza.tag)?;
                        for arg in &stanza.args {
                            write!(f, " {arg}")?;
                        }
                        writeln!(f, " {}", BASE64.encode(&stanza.body))?;
                    }
                }
                Wrap::Pgp(message) => writeln!(f, "    wrap: {}", BASE64.encode(message))?,
            }
        }
        Ok(())
    }
}

impl<'a> Cursor<'a> {
    fn check<T>(&self, value: Option<T>) -> Result<T, ParseError> {
        value.ok_or(ParseError { line: self.number })
    }

    fn line(&mut self, line: &str) -> Result<(), ParseError> {
        let rest = self.next(line)?;
        self.check(rest.is_empty().then_some(()))
    }

    fn next(&mut self, prefix: &str) -> Result<&'a str, ParseError> {
        self.number += 1;
        let rest = self.lines.next().and_then(|line| line.strip_prefix(prefix));
        self.check(rest)
    }

    fn next_if(&mut self, prefix: &str) -> Option<&'a str> {
        let line = self.lines.next_if(|line| line.starts_with(prefix))?;
        self.number += 1;
        Some(&line[prefix.len()..])
    }

    fn stanza(&mut self) -> Option<Result<Stanza, ParseError>> {
        let line = self.next_if("      - ")?;
        let mut words: Vec<&str> = line.split(' ').collect();
        let body = words.pop().and_then(|body| Encoded(body).decode());
        let stanza = body.and_then(|body| {
            let (tag, args) = words.split_first()?;
            // Only these characters, so the line stays one plain YAML scalar.
            let word = |word: &&str| {
                !word.is_empty()
                    && word
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"+/._-".contains(&byte))
            };
            let valid = words.iter().all(word) && tag.as_bytes()[0].is_ascii_alphanumeric();
            (valid && !body.is_empty()).then(|| Stanza {
                tag: (*tag).to_owned(),
                args: args.iter().map(|arg| (*arg).to_owned()).collect(),
                body,
            })
        });
        Some(self.check(stanza))
    }
}

impl Encoded<'_> {
    fn decode(&self) -> Option<Vec<u8>> {
        BASE64.decode(self.0).ok()
    }

    /// 4 characters per 3 bytes, and a last group of 2 or 3 characters for 1 or 2 bytes.
    fn decoded_length(&self) -> usize {
        self.0.len() / 4 * 3 + (self.0.len() % 4).saturating_sub(1)
    }

    /// The length check bounds the allocation of the decode.
    fn sealed(&self) -> Option<Vec<u8>> {
        Step::of_sealed(self.decoded_length())?;
        self.decode()
    }
}

impl Key {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Age(key) | Self::Pgp(key) => key,
        }
    }
}

impl Reader {
    /// A GPG key reads only for `admin`, because a machine reads with its age key.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let alnum = u8::is_ascii_alphanumeric;
        let host = self.r#for.as_bytes();
        let key = match &self.key {
            Key::Age(age) => {
                let age = age.strip_prefix("age1").unwrap_or_default();
                !age.is_empty()
                    && age
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            }
            Key::Pgp(fingerprint) => {
                self.r#for == "admin"
                    && fingerprint.len() == FINGERPRINT_CHARS
                    && fingerprint
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
            }
        };
        (1..=HOST_NAME_BYTES).contains(&host.len())
            && host.first().is_some_and(alnum)
            && host.last().is_some_and(alnum)
            && host.iter().all(|byte| alnum(byte) || b"_-".contains(byte))
            && key
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
