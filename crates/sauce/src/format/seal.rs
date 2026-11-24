use age::secrecy::ExposeSecret;
use age_core::format::FileKey;
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use super::{Name, Reader};

/// The sizes that `spec/format.md` lists.
const STEPS: [usize; 7] = [256, 1024, 4096, 8192, 16384, 32768, 65536];

pub const LENGTH_BYTES: usize = 4;

pub const TAG_BYTES: usize = 16;

pub struct AssociatedData(Vec<u8>);

pub struct Keys {
    pub value: SealKey,
    pub facts: SealKey,
    pub commitment: [u8; 32],
}

pub struct SealKey(Zeroizing<[u8; 32]>);

#[derive(Clone, Copy)]
pub struct Step(usize);

impl AssociatedData {
    pub fn new<'a>(
        format: u8,
        name: &Name,
        commitment: &[u8; 32],
        readers: impl IntoIterator<Item = &'a Reader>,
    ) -> Self {
        let mut data = Vec::new();
        let mut field = |bytes: &[u8]| {
            let length = u64::try_from(bytes.len()).expect("a length fits in 64 bits");
            data.extend_from_slice(&length.to_be_bytes());
            data.extend_from_slice(bytes);
        };
        field(format.to_string().as_bytes());
        field(name.as_str().as_bytes());
        field(commitment);
        // An age recipient never has the spelling of a GPG fingerprint, so a key needs no mark of its type.
        for reader in readers {
            field(reader.r#for.as_bytes());
            field(reader.key.as_str().as_bytes());
        }
        Self(data)
    }
}

impl Keys {
    pub fn new(file_key: &FileKey) -> Self {
        let hkdf = Hkdf::<Sha256>::new(None, file_key.expose_secret());
        let derive = |label: &str| {
            let mut key = Zeroizing::new([0; 32]);
            hkdf.expand(label.as_bytes(), key.as_mut())
                .expect("32 bytes is a valid output length of HKDF-SHA-256");
            key
        };
        Self {
            value: SealKey(derive("secret-sauce/1/value")),
            facts: SealKey(derive("secret-sauce/1/facts")),
            commitment: *derive("secret-sauce/1/commitment"),
        }
    }

    /// Constant time, so the time does not show where the first different byte is.
    pub fn matches(&self, commitment: &[u8; 32]) -> bool {
        self.commitment.ct_eq(commitment).into()
    }
}

impl SealKey {
    /// Each key encrypts one message only, so the nonce is zero, as in an age X25519 stanza.
    pub fn seal(&self, associated_data: &AssociatedData, plaintext: &[u8]) -> Vec<u8> {
        let payload = Payload {
            msg: plaintext,
            aad: &associated_data.0,
        };
        self.cipher()
            .encrypt(&Nonce::default(), payload)
            .expect("ChaCha20-Poly1305 encrypts a message of at most 64 KiB")
    }

    pub fn open(
        &self,
        associated_data: &AssociatedData,
        ciphertext: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        let payload = Payload {
            msg: ciphertext,
            aad: &associated_data.0,
        };
        self.cipher()
            .decrypt(&Nonce::default(), payload)
            .ok()
            .map(Zeroizing::new)
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        let key: &[u8; 32] = &self.0;
        ChaCha20Poly1305::new(key.into())
    }
}

impl Step {
    pub fn holding(length: usize) -> Option<Self> {
        STEPS
            .into_iter()
            .find(|step| length.saturating_add(LENGTH_BYTES) <= *step)
            .map(Self)
    }

    pub fn of_sealed(length: usize) -> Option<Self> {
        STEPS
            .into_iter()
            .map(Self)
            .find(|step| step.sealed_length() == length)
    }

    pub fn sealed_length(self) -> usize {
        self.0 + TAG_BYTES
    }

    pub fn pad(self, content: &[u8]) -> Zeroizing<Vec<u8>> {
        let length = u32::try_from(content.len()).expect("content fits a step of at most 64 KiB");
        let mut padded = Zeroizing::new(Vec::with_capacity(self.0));
        padded.extend_from_slice(&length.to_be_bytes());
        padded.extend_from_slice(content);
        padded.resize(self.0, 0);
        padded
    }

    pub fn unpad(padded: &[u8]) -> Option<&[u8]> {
        if !STEPS.contains(&padded.len()) {
            return None;
        }
        let (length, rest) = padded.split_first_chunk::<LENGTH_BYTES>()?;
        let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
        let (content, zeros) = rest.split_at_checked(length)?;
        zeros.iter().all(|byte| *byte == 0).then_some(content)
    }
}
