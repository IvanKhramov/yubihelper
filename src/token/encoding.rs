//! Conversions between what SSH asks for and what a PIV applet computes.
//!
//! The applet performs raw private key operations: for RSA it takes a full
//! padded block, for ECDSA a digest, and returns a raw or DER encoded result.

use sha2::{Digest, Sha256, Sha384, Sha512};
use ssh_agent_lib::ssh_encoding::Encode;
use ssh_key::public::{EcdsaPublicKey, KeyData, RsaPublicKey};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, Mpint, Signature};

use super::TokenError;

/// SSH agent protocol signature flags.
pub const SSH_AGENT_RSA_SHA2_256: u32 = 2;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 4;

const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";

/// DER prefixes of `DigestInfo` for PKCS#1 v1.5 signatures (RFC 8017, section 9.2).
const DIGEST_INFO_SHA256: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const DIGEST_INFO_SHA512: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

fn unsupported(what: impl Into<String>) -> TokenError {
    TokenError::Unsupported(what.into())
}

fn rsa_hash(flags: u32) -> Result<HashAlg, TokenError> {
    if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
        Ok(HashAlg::Sha512)
    } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
        Ok(HashAlg::Sha256)
    } else {
        Err(unsupported("RSA signature with SHA-1 (ssh-rsa)"))
    }
}

/// Size of the RSA modulus in bytes.
pub fn rsa_modulus_len(key: &RsaPublicKey) -> Result<usize, TokenError> {
    key.n
        .as_positive_bytes()
        .map(<[u8]>::len)
        .ok_or_else(|| unsupported("malformed RSA modulus"))
}

/// Builds the block handed to the applet for signing `data`.
pub fn sign_input(key: &KeyData, data: &[u8], flags: u32) -> Result<Vec<u8>, TokenError> {
    match key {
        KeyData::Rsa(rsa) => {
            let (prefix, digest) = match rsa_hash(flags)? {
                HashAlg::Sha512 => (DIGEST_INFO_SHA512, Sha512::digest(data).to_vec()),
                _ => (DIGEST_INFO_SHA256, Sha256::digest(data).to_vec()),
            };
            let k = rsa_modulus_len(rsa)?;
            let t_len = prefix.len() + digest.len();
            // EM = 0x00 || 0x01 || PS || 0x00 || T, with at least 8 bytes of PS.
            if k < t_len + 11 {
                return Err(unsupported("RSA key too short for the digest"));
            }
            let mut em = Vec::with_capacity(k);
            em.extend_from_slice(&[0x00, 0x01]);
            em.resize(k - t_len - 1, 0xff);
            em.push(0x00);
            em.extend_from_slice(prefix);
            em.extend_from_slice(&digest);
            Ok(em)
        }
        KeyData::Ecdsa(EcdsaPublicKey::NistP256(_)) => Ok(Sha256::digest(data).to_vec()),
        KeyData::Ecdsa(EcdsaPublicKey::NistP384(_)) => Ok(Sha384::digest(data).to_vec()),
        other => Err(unsupported(format!("key type {}", other.algorithm()))),
    }
}

/// Wraps the applet's answer into an SSH signature.
pub fn ssh_signature(key: &KeyData, flags: u32, raw: &[u8]) -> Result<Signature, TokenError> {
    let (algorithm, blob) = match key {
        KeyData::Rsa(_) => (
            Algorithm::Rsa {
                hash: Some(rsa_hash(flags)?),
            },
            raw.to_vec(),
        ),
        KeyData::Ecdsa(ec) => {
            let curve = match ec {
                EcdsaPublicKey::NistP256(_) => EcdsaCurve::NistP256,
                EcdsaPublicKey::NistP384(_) => EcdsaCurve::NistP384,
                _ => return Err(unsupported("ECDSA curve")),
            };
            let (r, s) = der_two_integers(raw)
                .ok_or_else(|| TokenError::Device("malformed ECDSA signature".into()))?;
            let mut blob = Vec::new();
            for part in [r, s] {
                Mpint::from_positive_bytes(part)
                    .and_then(|m| m.encode(&mut blob).map_err(Into::into))
                    .map_err(|e| TokenError::Device(format!("ECDSA signature: {e}")))?;
            }
            (Algorithm::Ecdsa { curve }, blob)
        }
        other => return Err(unsupported(format!("key type {}", other.algorithm()))),
    };
    Signature::new(algorithm, blob).map_err(|e| TokenError::Device(format!("signature: {e}")))
}

/// Converts the public key of an X.509 certificate into an SSH public key.
///
/// `oid` is the dotted algorithm identifier, `bits` the content of the
/// `subjectPublicKey` bit string.
pub fn key_from_spki(oid: &str, bits: &[u8]) -> Result<KeyData, TokenError> {
    match oid {
        OID_RSA_ENCRYPTION => {
            let (n, e) =
                der_two_integers(bits).ok_or_else(|| unsupported("malformed RSA public key"))?;
            let n = Mpint::from_positive_bytes(n);
            let e = Mpint::from_positive_bytes(e);
            match (n, e) {
                (Ok(n), Ok(e)) => Ok(KeyData::Rsa(RsaPublicKey { e, n })),
                _ => Err(unsupported("malformed RSA public key")),
            }
        }
        OID_EC_PUBLIC_KEY => match EcdsaPublicKey::from_sec1_bytes(bits) {
            Ok(key @ (EcdsaPublicKey::NistP256(_) | EcdsaPublicKey::NistP384(_))) => {
                Ok(KeyData::Ecdsa(key))
            }
            _ => Err(unsupported("EC public key on an unsupported curve")),
        },
        other => Err(unsupported(format!("public key algorithm {other}"))),
    }
}

/// Parses `SEQUENCE { INTEGER, INTEGER }`, the shape of both an RSA public
/// key and an ECDSA signature. Returns the raw contents of the two integers.
fn der_two_integers(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (seq, rest) = der_tlv(der, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (a, seq) = der_tlv(seq, 0x02)?;
    let (b, seq) = der_tlv(seq, 0x02)?;
    seq.is_empty().then_some((a, b))
}

/// Reads one definite-length TLV with the expected tag; returns (value, rest).
fn der_tlv(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&t, input) = input.split_first()?;
    if t != tag {
        return None;
    }
    let (&first, input) = input.split_first()?;
    let (len, input) = if first < 0x80 {
        (first as usize, input)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < n {
            return None;
        }
        let len = input[..n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | *b as usize);
        (len, &input[n..])
    };
    (input.len() >= len).then(|| input.split_at(len))
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::pkcs8::EncodePublicKey;
    use rsa::traits::PublicKeyParts;
    use signature::Verifier;

    use super::*;

    /// Software stand-in for the applet's raw RSA operation.
    fn rsa_raw(key: &rsa::RsaPrivateKey, block: &[u8]) -> Vec<u8> {
        let c = rsa::BigUint::from_bytes_be(block);
        let m = rsa::hazmat::rsa_decrypt_and_check(key, None::<&mut rand::rngs::OsRng>, &c)
            .expect("raw RSA operation");
        let mut out = m.to_bytes_be();
        while out.len() < key.size() {
            out.insert(0, 0);
        }
        out
    }

    fn spki_parts(der: &[u8]) -> (String, Vec<u8>) {
        // SubjectPublicKeyInfo ::= SEQUENCE { AlgorithmIdentifier, BIT STRING }
        let (seq, _) = der_tlv(der, 0x30).unwrap();
        let (alg, rest) = der_tlv(seq, 0x30).unwrap();
        let (oid, _) = der_tlv(alg, 0x06).unwrap();
        let (bits, _) = der_tlv(rest, 0x03).unwrap();
        let oid = match oid {
            [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] => OID_RSA_ENCRYPTION,
            [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] => OID_EC_PUBLIC_KEY,
            other => panic!("unexpected OID {other:x?}"),
        };
        (oid.to_string(), bits[1..].to_vec())
    }

    #[test]
    fn rsa_signatures_verify() {
        let private = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
        let der = private.to_public_key().to_public_key_der().unwrap();
        let (oid, bits) = spki_parts(der.as_bytes());
        let key = key_from_spki(&oid, &bits).unwrap();

        for flags in [SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512] {
            let data = b"data to sign";
            let block = sign_input(&key, data, flags).unwrap();
            assert_eq!(block.len(), 256);
            let signature = ssh_signature(&key, flags, &rsa_raw(&private, &block)).unwrap();
            key.verify(data, &signature).expect("signature verifies");
            assert!(key.verify(b"other data", &signature).is_err());
        }
    }

    #[test]
    fn rsa_sha1_is_refused() {
        let private = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
        let der = private.to_public_key().to_public_key_der().unwrap();
        let (oid, bits) = spki_parts(der.as_bytes());
        let key = key_from_spki(&oid, &bits).unwrap();
        assert!(matches!(
            sign_input(&key, b"data", 0),
            Err(TokenError::Unsupported(_))
        ));
    }

    #[test]
    fn p256_signatures_verify() {
        let private = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let der = private.verifying_key().to_public_key_der().unwrap();
        let (oid, bits) = spki_parts(der.as_bytes());
        let key = key_from_spki(&oid, &bits).unwrap();
        assert_eq!(key.algorithm().as_str(), "ecdsa-sha2-nistp256");

        // Repeat: the DER length of r and s varies with their leading bits.
        for i in 0..32u8 {
            let data = [i; 40];
            let digest = sign_input(&key, &data, 0).unwrap();
            let raw: p256::ecdsa::Signature = private.sign_prehash(&digest).unwrap();
            let signature = ssh_signature(&key, 0, raw.to_der().as_bytes()).unwrap();
            key.verify(&data, &signature).expect("signature verifies");
        }
    }

    #[test]
    fn p384_signatures_verify() {
        use p384::ecdsa::signature::hazmat::PrehashSigner as _;
        use p384::pkcs8::EncodePublicKey as _;

        let private = p384::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let der = private.verifying_key().to_public_key_der().unwrap();
        let (oid, bits) = spki_parts(der.as_bytes());
        let key = key_from_spki(&oid, &bits).unwrap();
        assert_eq!(key.algorithm().as_str(), "ecdsa-sha2-nistp384");

        let data = b"data to sign";
        let digest = sign_input(&key, data, 0).unwrap();
        let raw: p384::ecdsa::Signature = private.sign_prehash(&digest).unwrap();
        let signature = ssh_signature(&key, 0, raw.to_der().as_bytes()).unwrap();
        key.verify(data, &signature).expect("signature verifies");
    }

    #[test]
    fn der_rejects_garbage() {
        assert!(der_two_integers(&[]).is_none());
        assert!(der_two_integers(&[0x30, 0x02, 0x02, 0x00]).is_none());
        assert!(
            der_two_integers(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0xff]).is_none()
        );
        assert_eq!(
            der_two_integers(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]),
            Some((&[1u8][..], &[2u8][..]))
        );
    }

    #[test]
    fn unknown_public_key_algorithm_is_refused() {
        assert!(matches!(
            key_from_spki("1.3.101.112", &[0; 32]),
            Err(TokenError::Unsupported(_))
        ));
    }
}
