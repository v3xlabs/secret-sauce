mod facts;
mod file;
mod name;
mod seal;
mod value;

pub use facts::{
    Date, DateError, Facts, InputKeyError, InputVersion, Issuer, IssuerReferenceError,
    IssuerTypeError,
};
pub use file::{Key, ParseError, Reader};
pub use name::{Name, NameError};
pub use value::Value;

use std::fs;
use std::io::{self, Read as _};
use std::path::Path;

use age::Recipient as _;
use age_core::format::FileKey;
use file::{Entry, File, Wrap};
use rand::{RngCore, rngs::OsRng};
use seal::{AssociatedData, Keys, Step};

const LARGEST_FILE: usize = 1024 * 1024;

/// Fits the wrap of an RSA key of 8192 bits, the largest that gpg makes, which is about 1100 bytes.
pub const LARGEST_PGP_WRAP: usize = 4096;

/// `None` for a fingerprint whose key gpg does not hold.
pub type PgpUnwrap<'a> = dyn Fn(&str, &[u8]) -> Option<io::Result<FileKey>> + 'a;

#[derive(Clone, Copy)]
pub enum Opener<'a> {
    Age(&'a dyn age::Identity),
    Pgp(&'a PgpUnwrap<'a>),
}

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error("the bound of {0} bytes is larger than the largest step holds")]
    Bound(usize),
    #[error("the value is longer than its bound of {0} bytes")]
    TooLong(usize),
    #[error("the facts do not fit in the largest step")]
    Facts,
    #[error("the facts have both a generator and an issuer, and a file has one of them or neither")]
    Origin,
    #[error("a file needs at least one reader")]
    NoReaders,
    #[error(
        "reader {0} does not have `admin` or a host name in `for` and an age X25519 recipient in `age`, or `admin` in `for` and a GPG fingerprint of 40 upper case hex characters in `pgp` that no earlier reader has"
    )]
    Reader(usize),
    #[error(
        "the file is larger than 1 MiB, the largest .sauce.yaml file, because it has too many readers"
    )]
    TooLarge,
    #[error("age cannot wrap the file key")]
    Wrap(#[from] age::EncryptError),
    #[error("gpg cannot wrap the file key for {fingerprint}: {source}")]
    Pgp {
        fingerprint: String,
        #[source]
        source: io::Error,
    },
    #[error("the wrap for {0} is empty or larger than {LARGEST_PGP_WRAP} bytes")]
    PgpWrap(String),
}

#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error("the file holds another secret than the expected name")]
    Name,
    #[error("no entry in `keys` is for this identity")]
    NotAReader,
    #[error("age cannot unwrap the file key")]
    Unwrap(#[source] age::DecryptError),
    #[error("gpg cannot unwrap the file key: {0}")]
    Pgp(#[source] io::Error),
    #[error("the file key does not match `commitment`")]
    Commitment,
    #[error("`facts` or `value` does not decrypt, so the file changed after it was written")]
    Decrypt,
    #[error("`facts` or `value` has padding that is not valid")]
    Padding,
    #[error(
        "the decrypted facts are not in the format, or have an issuer in a file of format 1, or none in a file of format 2"
    )]
    Facts,
}

impl ReadError {
    #[must_use]
    pub fn is_wrap_failure(&self) -> bool {
        matches!(self, Self::Unwrap(_) | Self::Pgp(_) | Self::Commitment)
    }
}

impl Reader {
    /// `None` for a GPG reader, which `write` wraps through its `pgp` callback.
    fn recipients(
        readers: &[Self],
    ) -> Result<impl Iterator<Item = Result<Option<age::x25519::Recipient>, WriteError>>, WriteError>
    {
        if readers.is_empty() {
            return Err(WriteError::NoReaders);
        }
        Ok(readers.iter().enumerate().map(|(index, reader)| {
            let recipient = match &reader.key {
                Key::Age(age) => age.parse::<age::x25519::Recipient>().ok().map(Some),
                Key::Pgp(_) => (!readers[..index].contains(reader)).then_some(None),
            };
            recipient
                .filter(|_| reader.is_valid())
                .ok_or(WriteError::Reader(index))
        }))
    }
}

/// `bound` is the longest value in bytes that the declaration of the secret allows, and it chooses the step of `value`.
pub fn write(
    name: &Name,
    value: &Value,
    facts: &Facts,
    bound: usize,
    readers: &[Reader],
    mut pgp: impl FnMut(&str, &FileKey) -> io::Result<Vec<u8>>,
) -> Result<String, WriteError> {
    let value_step = Step::holding(bound).ok_or(WriteError::Bound(bound))?;
    if value.expose().len() > bound {
        return Err(WriteError::TooLong(bound));
    }
    if facts.generator.is_some() && facts.issuer.is_some() {
        return Err(WriteError::Origin);
    }
    let facts_step = Step::holding(facts.longest_text_len()).ok_or(WriteError::Facts)?;
    let recipients = Reader::recipients(readers)?.collect::<Result<Vec<_>, _>>()?;

    let file_key = FileKey::init_with_mut(|key| OsRng.fill_bytes(key));
    let keys = Keys::new(&file_key);
    let format = if facts.issuer.is_some() { 2 } else { 1 };
    let associated_data = AssociatedData::new(format, name, &keys.commitment, readers);
    let mut entries = Vec::with_capacity(readers.len());
    for (reader, recipient) in readers.iter().zip(&recipients) {
        let wrap = if let Some(recipient) = recipient {
            Wrap::Age(recipient.wrap_file_key(&file_key)?.0)
        } else {
            let fingerprint = reader.key.as_str();
            let wrap = pgp(fingerprint, &file_key).map_err(|source| WriteError::Pgp {
                fingerprint: fingerprint.to_owned(),
                source,
            })?;
            if !(1..=LARGEST_PGP_WRAP).contains(&wrap.len()) {
                return Err(WriteError::PgpWrap(fingerprint.to_owned()));
            }
            Wrap::Pgp(wrap)
        };
        entries.push(Entry {
            reader: reader.clone(),
            wrap,
        });
    }
    let facts = facts_step.pad(facts.to_string().as_bytes());
    let value = value_step.pad(value.expose());
    let file = File {
        format,
        name: name.clone(),
        commitment: keys.commitment,
        facts: keys.facts.seal(&associated_data, &facts),
        value: keys.value.seal(&associated_data, &value),
        entries,
    };
    let text = file.to_string();
    if text.len() > LARGEST_FILE {
        return Err(WriteError::TooLarge);
    }
    Ok(text)
}

pub fn validate_readers(readers: &[Reader]) -> Result<(), WriteError> {
    Reader::recipients(readers)?.try_for_each(|recipient| recipient.map(drop))
}

#[must_use]
pub fn has_suffix(path: &Path) -> bool {
    let suffix = b".sauce.yaml";
    path.file_name().is_some_and(|name| {
        let name = name.as_encoded_bytes();
        name.len() > suffix.len() && name.ends_with(suffix)
    })
}

pub fn load(path: &Path) -> io::Result<String> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(LARGEST_FILE as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > LARGEST_FILE {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            "the file is larger than 1 MiB, the largest .sauce.yaml file",
        ));
    }
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub fn read(text: &str, name: &Name, opener: Opener<'_>) -> Result<(Value, Facts), ReadError> {
    let file = File::parse(text)?;
    if file.name != *name {
        return Err(ReadError::Name);
    }
    // A damaged wrap must stop only its own reader, so the search goes on after a failure.
    let mut keys = Err(ReadError::NotAReader);
    for entry in &file.entries {
        let unwrapped = match (opener, &entry.wrap) {
            (Opener::Age(identity), Wrap::Age(stanzas)) => identity
                .unwrap_stanzas(stanzas)
                .map(|unwrapped| unwrapped.map_err(ReadError::Unwrap)),
            (Opener::Pgp(unwrap), Wrap::Pgp(wrap)) => unwrap(entry.reader.key.as_str(), wrap)
                .map(|unwrapped| unwrapped.map_err(ReadError::Pgp)),
            (Opener::Age(_), Wrap::Pgp(_)) | (Opener::Pgp(_), Wrap::Age(_)) => None,
        };
        match unwrapped {
            None => {}
            Some(Err(error)) => {
                if matches!(keys, Err(ReadError::NotAReader)) {
                    keys = Err(error);
                }
            }
            Some(Ok(file_key)) => {
                let found = Keys::new(&file_key);
                if found.matches(&file.commitment) {
                    keys = Ok(found);
                    break;
                }
                keys = Err(ReadError::Commitment);
            }
        }
    }
    let keys = keys?;
    let associated_data = AssociatedData::new(
        file.format,
        &file.name,
        &file.commitment,
        file.entries.iter().map(|entry| &entry.reader),
    );
    let facts = keys
        .facts
        .open(&associated_data, &file.facts)
        .ok_or(ReadError::Decrypt)?;
    let value = keys
        .value
        .open(&associated_data, &file.value)
        .ok_or(ReadError::Decrypt)?;
    let facts = Step::unpad(&facts).ok_or(ReadError::Padding)?;
    let value = Step::unpad(&value).ok_or(ReadError::Padding)?;
    let facts = std::str::from_utf8(facts)
        .ok()
        .and_then(Facts::parse)
        .filter(|facts| facts.issuer.is_some() == (file.format == 2))
        .ok_or(ReadError::Facts)?;
    Ok((Value::from(value.to_vec()), facts))
}

/// Nothing checks them, because anybody who can push can change the text.
pub fn look(text: &str) -> Result<(Name, Vec<Reader>), ParseError> {
    let file = File::parse(text)?;
    Ok((
        file.name,
        file.entries.into_iter().map(|entry| entry.reader).collect(),
    ))
}

pub fn value_bound(text: &str) -> Result<usize, ParseError> {
    let file = File::parse(text)?;
    Ok(file
        .value
        .len()
        .saturating_sub(seal::TAG_BYTES + seal::LENGTH_BYTES))
}

pub fn has_step(text: &str, bound: usize) -> Result<bool, ParseError> {
    let file = File::parse(text)?;
    Ok(Step::holding(bound).is_some_and(|step| file.value.len() == step.sealed_length()))
}
