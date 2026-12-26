//! OpenSSH host certificates, as far as naming a server needs them.
//!
//! Parsed here rather than with `ssh_key::Certificate`: that type refuses a
//! certificate that is valid forever, which is what `ssh-keygen` issues by
//! default.

use std::time::{SystemTime, UNIX_EPOCH};

use signature::Verifier;
use ssh_agent_lib::ssh_encoding::{Decode, Encode};
use ssh_key::Signature;
use ssh_key::public::KeyData;

const CERT_SUFFIX: &str = "-cert-v01@openssh.com";
const CERT_TYPE_USER: u32 = 1;
const CERT_TYPE_HOST: u32 = 2;

#[derive(Clone, Debug)]
pub struct HostCertificate {
    /// The key the server holds.
    pub public_key: KeyData,
    /// Host names the certificate is issued for; empty means any.
    pub principals: Vec<String>,
    /// The key that signed the certificate.
    pub authority: KeyData,
    is_host_certificate: bool,
    valid_after: u64,
    valid_before: u64,
    /// Critical options are conditions a reader must refuse the certificate
    /// over when it does not know them. None is defined for hosts.
    has_critical_options: bool,
    signature_is_valid: bool,
}

/// Whether a host key algorithm name denotes a certificate.
pub fn is_certificate_algorithm(algorithm: &str) -> bool {
    algorithm.ends_with(CERT_SUFFIX)
}

/// Parsed fields of an OpenSSH user certificate needed for display and
/// pre-sign validity checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserCertInfo {
    pub public_key: KeyData,
    pub key_id: String,
    pub principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
}

impl UserCertInfo {
    pub fn is_valid_at(&self, now: u64) -> bool {
        self.valid_after <= now && now < self.valid_before
    }

    /// Remaining validity at `now`, or `None` for a valid-forever certificate.
    pub fn remaining_at(&self, now: u64) -> Option<std::time::Duration> {
        if self.valid_before == u64::MAX {
            None
        } else {
            Some(std::time::Duration::from_secs(
                self.valid_before.saturating_sub(now),
            ))
        }
    }

    pub fn from_certificate(cert: &ssh_key::Certificate) -> Option<Self> {
        (cert.cert_type() == ssh_key::certificate::CertType::User).then(|| Self {
            public_key: cert.public_key().clone(),
            key_id: cert.key_id().to_owned(),
            principals: cert.valid_principals().to_vec(),
            valid_after: cert.valid_after(),
            valid_before: cert.valid_before(),
        })
    }
}

/// Parses an OpenSSH user certificate from its wire encoding, including
/// valid-forever certificates (`valid_before == u64::MAX`).
pub fn decode_user_cert(blob: &[u8]) -> Option<UserCertInfo> {
    let parsed = parse_certificate(blob)?;
    (parsed.cert_type == CERT_TYPE_USER).then_some(UserCertInfo {
        public_key: parsed.public_key,
        key_id: parsed.key_id,
        principals: parsed.principals,
        valid_after: parsed.valid_after,
        valid_before: parsed.valid_before,
    })
}

struct ParsedCertificate {
    public_key: KeyData,
    cert_type: u32,
    key_id: String,
    principals: Vec<String>,
    valid_after: u64,
    valid_before: u64,
    has_critical_options: bool,
    authority: KeyData,
    signature_is_valid: bool,
}

fn parse_certificate(blob: &[u8]) -> Option<ParsedCertificate> {
    let reader = &mut &blob[..];
    let algorithm = String::decode(reader).ok()?;
    let plain_algorithm = algorithm.strip_suffix(CERT_SUFFIX)?;
    let _nonce = Vec::<u8>::decode(reader).ok()?;

    // The public key follows as the bare fields of its type; every field
    // of the types below is a length-prefixed string on the wire.
    let key_fields = match plain_algorithm {
        "ssh-ed25519" => 1,
        "ssh-rsa" => 2,
        name if name.starts_with("ecdsa-sha2-") => 2,
        _ => return None,
    };
    let mut key_blob = Vec::new();
    plain_algorithm.encode(&mut key_blob).ok()?;
    for _ in 0..key_fields {
        Vec::<u8>::decode(reader).ok()?.encode(&mut key_blob).ok()?;
    }
    let public_key = decode_key(&key_blob)?;

    let _serial = u64::decode(reader).ok()?;
    let cert_type = u32::decode(reader).ok()?;
    let key_id_bytes = Vec::<u8>::decode(reader).ok()?;
    let key_id = String::from_utf8_lossy(&key_id_bytes).into_owned();
    let principals = {
        let packed = Vec::<u8>::decode(reader).ok()?;
        let packed = &mut &packed[..];
        let mut names = Vec::new();
        while !packed.is_empty() {
            names.push(String::decode(packed).ok()?);
        }
        names
    };
    let valid_after = u64::decode(reader).ok()?;
    let valid_before = u64::decode(reader).ok()?;
    let critical_options = Vec::<u8>::decode(reader).ok()?;
    let _extensions = Vec::<u8>::decode(reader).ok()?;
    let _reserved = Vec::<u8>::decode(reader).ok()?;
    let authority = decode_key(&Vec::<u8>::decode(reader).ok()?)?;

    // The authority signs everything that precedes the signature.
    let signed = &blob[..blob.len() - reader.len()];
    let signature = Vec::<u8>::decode(reader).ok()?;
    if !reader.is_empty() {
        return None;
    }
    let signature_is_valid = Signature::try_from(signature.as_slice())
        .is_ok_and(|signature| authority.verify(signed, &signature).is_ok());

    Some(ParsedCertificate {
        public_key,
        cert_type,
        key_id,
        principals,
        valid_after,
        valid_before,
        has_critical_options: !critical_options.is_empty(),
        authority,
        signature_is_valid,
    })
}

impl HostCertificate {
    /// Parses the wire encoding of a certificate; `None` if it is malformed
    /// or of a key type this code does not know.
    pub fn decode(blob: &[u8]) -> Option<Self> {
        let parsed = parse_certificate(blob)?;
        Some(Self {
            public_key: parsed.public_key,
            principals: parsed.principals,
            authority: parsed.authority,
            is_host_certificate: parsed.cert_type == CERT_TYPE_HOST,
            valid_after: parsed.valid_after,
            valid_before: parsed.valid_before,
            has_critical_options: parsed.has_critical_options,
            signature_is_valid: parsed.signature_is_valid,
        })
    }

    /// The certificate is a host certificate, correctly signed by its
    /// authority, within its validity period and without conditions this
    /// code does not know. Whether the authority is to be trusted is for
    /// the caller to decide.
    pub fn is_valid(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.is_host_certificate
            && self.signature_is_valid
            && !self.has_critical_options
            && self.valid_after <= now
            && now < self.valid_before
    }
}

fn decode_key(blob: &[u8]) -> Option<KeyData> {
    let reader = &mut &blob[..];
    let key = KeyData::decode(reader).ok()?;
    reader.is_empty().then_some(key)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    use super::*;

    fn ssh_keygen(dir: &Path, args: &[&str]) {
        let status = Command::new("ssh-keygen")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("ssh-keygen runs");
        assert!(status.success(), "ssh-keygen {args:?}");
    }

    fn public_key(dir: &Path, file: &str) -> KeyData {
        ssh_key::PublicKey::read_openssh_file(&dir.join(file))
            .unwrap()
            .key_data()
            .clone()
    }

    /// Issues a certificate for a fresh host key and returns its wire encoding.
    fn issue(dir: &Path, key_type: &str, extra: &[&str]) -> Vec<u8> {
        for name in ["ca", "host"] {
            let _ = std::fs::remove_file(dir.join(name));
            ssh_keygen(dir, &["-q", "-t", key_type, "-N", "", "-f", name]);
        }
        let mut args = vec!["-q", "-s", "ca", "-I", "test", "-n", "db.example.com,db"];
        args.extend_from_slice(extra);
        args.push("host.pub");
        ssh_keygen(dir, &args);
        let text = std::fs::read_to_string(dir.join("host-cert.pub")).unwrap();
        let encoded = text.split_whitespace().nth(1).unwrap();
        base64_decode(encoded)
    }

    fn base64_decode(text: &str) -> Vec<u8> {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        let (mut buffer, mut bits) = (0u32, 0);
        for byte in text.bytes().filter(|b| *b != b'=') {
            let value = ALPHABET.iter().position(|a| *a == byte).unwrap() as u32;
            buffer = (buffer << 6) | value;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buffer >> bits) as u8);
            }
        }
        out
    }

    #[test]
    fn host_certificates_of_every_common_key_type_are_read() {
        let dir = tempfile::tempdir().unwrap();
        for key_type in ["ed25519", "ecdsa", "rsa"] {
            // No `-V`: valid forever, the case `ssh_key::Certificate` rejects.
            let blob = issue(dir.path(), key_type, &["-h"]);
            let certificate =
                HostCertificate::decode(&blob).unwrap_or_else(|| panic!("{key_type}"));
            assert_eq!(certificate.public_key, public_key(dir.path(), "host.pub"));
            assert_eq!(certificate.authority, public_key(dir.path(), "ca.pub"));
            assert_eq!(certificate.principals, ["db.example.com", "db"]);
            assert!(certificate.is_valid(), "{key_type}");
        }
    }

    #[test]
    fn tampered_certificate_is_not_valid() {
        let dir = tempfile::tempdir().unwrap();
        let blob = issue(dir.path(), "ed25519", &["-h"]);
        // Rename a principal: the content changes, the signature does not.
        let at = blob
            .windows(14)
            .position(|w| w == b"db.example.com")
            .unwrap();
        let mut forged = blob.clone();
        forged[at..at + 2].copy_from_slice(b"xx");
        let certificate = HostCertificate::decode(&forged).unwrap();
        assert_eq!(certificate.principals[0], "xx.example.com");
        assert!(!certificate.is_valid());
    }

    #[test]
    fn expired_and_user_certificates_are_not_valid() {
        let dir = tempfile::tempdir().unwrap();
        let expired = issue(dir.path(), "ed25519", &["-h", "-V", "20200101:20200102"]);
        assert!(!HostCertificate::decode(&expired).unwrap().is_valid());

        let user = issue(dir.path(), "ed25519", &[]);
        assert!(!HostCertificate::decode(&user).unwrap().is_valid());
    }

    #[test]
    fn user_certificate_public_key_is_extracted_and_host_certificates_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let user = issue(dir.path(), "ecdsa", &[]);
        let decoded = decode_user_cert(&user).unwrap();
        assert_eq!(decoded.public_key, public_key(dir.path(), "host.pub"));
        assert_eq!(decoded.principals, ["db.example.com", "db"]);

        let host = issue(dir.path(), "ecdsa", &["-h"]);
        assert_eq!(decode_user_cert(&host), None);
        assert_eq!(decode_user_cert(b"junk"), None);
    }

    /// `ssh` refuses a host certificate that carries any critical option.
    #[test]
    fn certificate_with_a_critical_option_is_not_valid() {
        let dir = tempfile::tempdir().unwrap();
        let blob = issue(
            dir.path(),
            "ed25519",
            &["-h", "-O", "critical:verify-required@example.com=yes"],
        );
        let certificate = HostCertificate::decode(&blob).unwrap();
        assert_eq!(certificate.principals, ["db.example.com", "db"]);
        assert!(!certificate.is_valid());
    }

    #[test]
    fn garbage_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let blob = issue(dir.path(), "ed25519", &["-h"]);
        assert!(HostCertificate::decode(&blob[..blob.len() - 1]).is_none());
        let mut trailing = blob.clone();
        trailing.push(0);
        assert!(HostCertificate::decode(&trailing).is_none());
        assert!(HostCertificate::decode(b"").is_none());
        assert!(is_certificate_algorithm("ssh-ed25519-cert-v01@openssh.com"));
        assert!(!is_certificate_algorithm("ssh-ed25519"));
    }
}
