use std::{
    fmt, iter,
    iter::Peekable,
    str::{FromStr, Lines},
    time::{SystemTime, UNIX_EPOCH},
};

use super::Name;

/// The longest `type` of an issuer.
///
/// The step of `facts` holds an issuer of this length, so a longer type would need a larger step for every file.
const LONGEST_TYPE: usize = 32;

/// The longest `ref` of an issuer, such as the ID of a token at its provider.
///
/// The step of `facts` holds an issuer with a ref of this length, so a longer ref would move every file of format 2 to a larger step.
/// A SHA-256 digest in hex, the longest ID that a planned provider gives, fits.
const LONGEST_REFERENCE: usize = 64;

/// A day of the Gregorian calendar, written `YYYY-MM-DD`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    year: u16,
    month: u8,
    day: u8,
}

#[derive(Debug, thiserror::Error)]
#[error("a date is a real day, written `YYYY-MM-DD`")]
pub struct DateError;

/// The plugin and the declaration that a value was set for, and what finds the token at its provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issuer {
    r#type: String,
    declaration: [u8; 32],
    /// Sorted by key, one for each key.
    inputs: Vec<InputVersion>,
    reference: Option<String>,
}

#[derive(Debug, thiserror::Error)]
#[error(
    "an issuer type is 1 to {LONGEST_TYPE} characters of `a-z`, `0-9` and `-` that start with `a-z`"
)]
pub struct IssuerTypeError;

/// The secret that an issuer declaration refers to, and its version at the write of the value that refers to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputVersion {
    /// The key of the declaration where the plugin reads the secret.
    key: String,
    secret: Name,
    version: u32,
}

#[derive(Debug, thiserror::Error)]
#[error(
    "the key of an input is 1 to {LONGEST_TYPE} characters of `a-z`, `0-9`, `-` and `_` that start with `a-z`"
)]
pub struct InputKeyError;
#[derive(Debug, thiserror::Error)]
#[error(
    "an issuer ref is 1 to {LONGEST_REFERENCE} characters of `A-Z`, `a-z`, `0-9`, `.`, `_` and `-`"
)]
pub struct IssuerReferenceError;

/// The facts of a secret, which a file holds encrypted in `facts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    /// The number of writes of a value.
    pub version: u32,
    /// The date of the last write of a value.
    pub set: Date,
    /// The date a provider issued the secret.
    pub issued: Option<Date>,
    /// The date the secret stops working.
    pub expires: Option<Date>,
    /// The SHA-256 digest of the declared generator.
    pub generator: Option<[u8; 32]>,
    /// The issuer of the value, which a file with a `generator` never has.
    pub issuer: Option<Issuer>,
    /// The former names of the secret, oldest first.
    pub formerly: Vec<Name>,
    /// A former reader still knows the value.
    pub revoke: bool,
}

impl Date {
    /// The number of days from `self` to `later`, which is negative when `later` is earlier.
    #[must_use]
    pub fn days_until(self, later: Self) -> i64 {
        later.days() - self.days()
    }

    /// The day `days` after `self`, or `None` past the year 9999, which a fact cannot write.
    #[must_use]
    pub fn after(self, days: u16) -> Option<Self> {
        Self::from_days(self.days() + i64::from(days))
    }

    /// The days since 1970-01-01, with `days_from_civil` of Howard Hinnant.
    fn days(self) -> i64 {
        let month = i64::from(self.month);
        let year = i64::from(self.year) - i64::from(month <= 2);
        let (era, year_of_era) = (year.div_euclid(400), year.rem_euclid(400));
        let month_from_march = (month + 9) % 12;
        let day_of_year = (153 * month_from_march + 2) / 5 + i64::from(self.day) - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        era * 146_097 + day_of_era - 719_468
    }

    /// The current day in UTC.
    ///
    /// # Panics
    ///
    /// When the clock of the system is before 1970.
    #[must_use]
    pub fn today() -> Self {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the clock is after 1970")
            .as_secs();
        Self::from_unix(seconds).expect("the clock is before the year 10000")
    }

    /// The day in UTC of `seconds` after 1970-01-01 00:00:00 UTC, or `None` past the year 9999.
    #[must_use]
    pub fn from_unix(seconds: u64) -> Option<Self> {
        i64::try_from(seconds / 86_400)
            .ok()
            .and_then(Self::from_days)
    }

    /// The day `days` after 1970-01-01, with `civil_from_days` of Howard Hinnant, or `None` outside the years 0 to 9999.
    fn from_days(days: i64) -> Option<Self> {
        let days = days + 719_468;
        let (era, day_of_era) = (days.div_euclid(146_097), days.rem_euclid(146_097));
        let year_of_era =
            (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let month_from_march = (5 * day_of_year + 2) / 153;
        let month = if month_from_march < 10 {
            month_from_march + 3
        } else {
            month_from_march - 9
        };
        Some(Self {
            year: u16::try_from(era * 400 + year_of_era + i64::from(month <= 2))
                .ok()
                .filter(|year| *year <= 9999)?,
            month: u8::try_from(month).expect("a month is at most 12"),
            day: u8::try_from(day_of_year - (153 * month_from_march + 2) / 5 + 1)
                .expect("a day is at most 31"),
        })
    }

    fn parse(text: &str) -> Option<Self> {
        let (year, rest) = text.split_once('-')?;
        let (month, day) = rest.split_once('-')?;
        let date = Self {
            year: year.parse().ok()?,
            month: month.parse().ok()?,
            day: day.parse().ok()?,
        };
        let leap = date.year.is_multiple_of(4)
            && (!date.year.is_multiple_of(100) || date.year.is_multiple_of(400));
        let days = match date.month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            1..=12 => 31,
            _ => 0,
        };
        (text.len() == 10 && (1..=days).contains(&date.day) && date.to_string() == text)
            .then_some(date)
    }
}

impl Issuer {
    /// `declaration` is the SHA-256 digest of the issuer declaration.
    pub fn new(r#type: &str, declaration: [u8; 32]) -> Result<Self, IssuerTypeError> {
        let valid = (1..=LONGEST_TYPE).contains(&r#type.len())
            && r#type.as_bytes()[0].is_ascii_lowercase()
            && r#type
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if !valid {
            return Err(IssuerTypeError);
        }
        Ok(Self {
            r#type: r#type.to_owned(),
            declaration,
            inputs: Vec::new(),
            reference: None,
        })
    }

    /// The same issuer with `reference`, the `ref` that finds the token at its provider.
    pub fn with_reference(self, reference: &str) -> Result<Self, IssuerReferenceError> {
        let valid = (1..=LONGEST_REFERENCE).contains(&reference.len())
            && reference
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte));
        if !valid {
            return Err(IssuerReferenceError);
        }
        Ok(Self {
            reference: Some(reference.to_owned()),
            ..self
        })
    }

    /// The issuer with these inputs in place of its own, sorted by key, and with the first of each key.
    #[must_use]
    pub fn with_inputs(mut self, mut inputs: Vec<InputVersion>) -> Self {
        inputs.sort_by(|a, b| a.key.cmp(&b.key));
        inputs.dedup_by(|later, first| later.key == first.key);
        self.inputs = inputs;
        self
    }

    #[must_use]
    pub fn r#type(&self) -> &str {
        &self.r#type
    }

    #[must_use]
    pub fn declaration(&self) -> [u8; 32] {
        self.declaration
    }

    #[must_use]
    pub fn inputs(&self) -> &[InputVersion] {
        &self.inputs
    }

    #[must_use]
    pub fn reference(&self) -> Option<&str> {
        self.reference.as_deref()
    }

    /// The same issuer with no `ref`, for a token that ended.
    #[must_use]
    pub fn without_reference(self) -> Self {
        Self {
            reference: None,
            ..self
        }
    }
}

impl InputVersion {
    pub fn new(key: &str, secret: Name, version: u32) -> Result<Self, InputKeyError> {
        let valid = (1..=LONGEST_TYPE).contains(&key.len())
            && key.as_bytes()[0].is_ascii_lowercase()
            && key.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
            });
        if !valid {
            return Err(InputKeyError);
        }
        Ok(Self {
            key: key.to_owned(),
            secret,
            version,
        })
    }

    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    #[must_use]
    pub fn secret(&self) -> &Name {
        &self.secret
    }

    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl FromStr for Date {
    type Err = DateError;

    fn from_str(text: &str) -> Result<Self, DateError> {
        Self::parse(text).ok_or(DateError)
    }
}

/// Parses the text that `print` makes, and nothing else.
pub fn parse(text: &str) -> Option<Facts> {
    let mut lines = text.lines().peekable();
    let lines = &mut lines;
    // An optional fact that does not parse becomes `None`, and then the printed text differs.
    let facts = Facts {
        version: field(lines, "version: ")?.parse().ok()?,
        set: Date::parse(field(lines, "set: ")?)?,
        issued: field(lines, "issued: ").and_then(Date::parse),
        expires: field(lines, "expires: ").and_then(Date::parse),
        generator: field(lines, "generator: ").and_then(digest),
        issuer: {
            let issuer = field(lines, "issuer: ");
            let inputs = iter::from_fn(|| field(lines, "input: "))
                .map(|line| {
                    let mut parts = line.split(' ');
                    let (Some(key), Some(secret), Some(version), None) =
                        (parts.next(), parts.next(), parts.next(), parts.next())
                    else {
                        return None;
                    };
                    InputVersion::new(key, secret.parse().ok()?, version.parse().ok()?).ok()
                })
                .collect::<Option<_>>()?;
            issuer.and_then(|line| {
                let mut parts = line.splitn(3, ' ');
                let issuer = Issuer::new(parts.next()?, digest(parts.next()?)?)
                    .ok()?
                    .with_inputs(inputs);
                match parts.next() {
                    Some(reference) => issuer.with_reference(reference).ok(),
                    None => Some(issuer),
                }
            })
        },
        formerly: iter::from_fn(|| field(lines, "formerly: "))
            .map(|name| name.parse().ok())
            .collect::<Option<_>>()?,
        revoke: field(lines, "revoke: true").is_some(),
    };
    let one_origin = facts.generator.is_none() || facts.issuer.is_none();
    (one_origin && print(&facts) == text).then_some(facts)
}

pub fn print(facts: &Facts) -> String {
    let mut lines = vec![
        format!("version: {}", facts.version),
        format!("set: {}", facts.set),
    ];
    lines.extend(facts.issued.map(|date| format!("issued: {date}")));
    lines.extend(facts.expires.map(|date| format!("expires: {date}")));
    lines.extend(
        facts
            .generator
            .map(|digest| format!("generator: {}", hex(&digest))),
    );
    if let Some(issuer) = &facts.issuer {
        let mut line = format!("issuer: {} {}", issuer.r#type, hex(&issuer.declaration));
        if let Some(reference) = &issuer.reference {
            line.push(' ');
            line.push_str(reference);
        }
        lines.push(line);
        lines.extend(
            issuer
                .inputs
                .iter()
                .map(|input| format!("input: {} {} {}", input.key, input.secret, input.version)),
        );
    }
    lines.extend(
        facts
            .formerly
            .iter()
            .map(|name| format!("formerly: {name}")),
    );
    lines.extend(facts.revoke.then(|| "revoke: true".to_owned()));
    lines.into_iter().map(|line| line + "\n").collect()
}

/// The length of the text of these facts when every fact is set and at its longest.
///
/// The step of `facts` follows this length, so it stays the same when an optional fact comes or goes.
/// The format number already shows whether a file has an issuer, so a file of format 2 counts the longest `issuer`, with its inputs at their longest version, and a file of format 1 the `generator`.
pub fn longest(facts: &Facts) -> usize {
    let (generator, issuer) = if let Some(issuer) = &facts.issuer {
        let issuer = Issuer {
            r#type: "a".repeat(LONGEST_TYPE),
            declaration: [0; 32],
            inputs: issuer
                .inputs
                .iter()
                .map(|input| InputVersion {
                    version: u32::MAX,
                    ..input.clone()
                })
                .collect(),
            reference: Some("a".repeat(LONGEST_REFERENCE)),
        };
        (None, Some(issuer))
    } else {
        (Some([0; 32]), None)
    };
    print(&Facts {
        version: u32::MAX,
        set: facts.set,
        issued: Some(facts.set),
        expires: Some(facts.set),
        generator,
        issuer,
        formerly: facts.formerly.clone(),
        revoke: true,
    })
    .len()
}

fn field<'a>(lines: &mut Peekable<Lines<'a>>, key: &str) -> Option<&'a str> {
    lines
        .next_if(|line| line.starts_with(key))
        .map(|line| &line[key.len()..])
}

fn digest(hex: &str) -> Option<[u8; 32]> {
    let mut digest = [0; 32];
    if hex.len() != 64 {
        return None;
    }
    for (byte, pair) in digest.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(digest)
}

fn hex(digest: &[u8; 32]) -> String {
    digest
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0xf])
        .map(|nibble| char::from_digit(u32::from(nibble), 16).expect("a nibble is a hex digit"))
        .collect()
}
