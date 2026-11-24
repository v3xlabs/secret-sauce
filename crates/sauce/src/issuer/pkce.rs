//! The code verifier and the S256 code challenge of PKCE, as RFC 7636 sections 4.1 and 4.2 say.
//!
//! A person gets a code from the page of a provider, and the provider gives a token for that code only to whoever has the verifier whose challenge the link carried.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore as _, rngs::OsRng};
use sauce::format::Value;
use sha2::{Digest as _, Sha256};

/// The random bytes of a verifier.
/// Base64url writes 32 bytes as 43 characters, which is the shortest verifier that RFC 7636 allows, and 256 bits are the entropy that the RFC recommends.
const VERIFIER_BYTES: usize = 32;

/// A new code verifier: 43 characters of `A-Z`, `a-z`, `0-9`, `-` and `_`, from the random generator of the system.
pub fn verifier() -> Value {
    let mut bytes = [0; VERIFIER_BYTES];
    OsRng.fill_bytes(&mut bytes);
    Value::from(URL_SAFE_NO_PAD.encode(bytes).into_bytes())
}

/// The S256 code challenge of `verifier`: the SHA-256 digest of its characters, in base64url with no padding.
pub fn challenge(verifier: &Value) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose()))
}

#[cfg(test)]
mod tests {
    use sauce::format::Value;

    use super::{challenge, verifier};

    /// The pair of Appendix B of RFC 7636.
    #[test]
    fn the_challenge_is_the_s256_of_the_verifier_in_base64url() {
        let verifier = Value::from(b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_vec());

        assert_eq!(
            challenge(&verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn a_verifier_is_43_characters_of_the_unreserved_set_and_a_new_one_each_time() {
        let first = verifier();
        let second = verifier();

        assert_eq!(first.expose().len(), 43);
        assert!(
            first
                .expose()
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(byte))
        );
        assert_ne!(first.expose(), second.expose());
    }
}
