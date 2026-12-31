//! An ephemeral certificate authority for TLS tests. Included with `#[path]` by the tests of
//! `layr0-sdk` and `layr0`. No key is ever written to disk.

use ed25519_dalek::{Signer, SigningKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00); // zero unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn alg_id() -> Vec<u8> {
    // OID 1.3.101.112 (id-Ed25519)
    der_seq(&[&der_tlv(0x06, &[0x2B, 0x65, 0x70])])
}

fn name(cn: &str) -> Vec<u8> {
    let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let atv = der_seq(&[&cn_oid, &der_tlv(0x0C, cn.as_bytes())]);
    der_seq(&[&der_tlv(0x31, &atv)])
}

/// An extension; `head` is its OID and optional critical flag.
fn extension(head: &[&[u8]], value: &[u8]) -> Vec<u8> {
    let mut items = head.to_vec();
    let value = der_tlv(0x04, value);
    items.push(&value);
    der_seq(&items)
}

pub struct TestCa {
    key: SigningKey,
    pub cert: CertificateDer<'static>,
}

impl TestCa {
    pub fn new() -> Self {
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let is_ca = der_seq(&[&der_tlv(0x01, &[0xFF])]);
        let cert = Self::sign(&key, 1, CA_NAME, &key, &[&basic_constraints(&is_ca)]);
        Self { key, cert }
    }

    /// A leaf certificate whose only subject alternative name is `dns`, and its key.
    pub fn issue(&self, dns: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let leaf = SigningKey::generate(&mut rand::rngs::OsRng);
        let san_oid = der_tlv(0x06, &[0x55, 0x1D, 0x11]);
        let san = extension(&[&san_oid], &der_seq(&[&der_tlv(0x82, dns.as_bytes())]));
        let not_ca = basic_constraints(&der_seq(&[]));
        let cert = Self::sign(&self.key, 2, dns, &leaf, &[&not_ca, &san]);

        let seed = der_tlv(0x04, &der_tlv(0x04, &leaf.to_bytes()));
        let pkcs8 = der_seq(&[&der_tlv(0x02, &[0x00]), &alg_id(), &seed]);
        (cert, PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)))
    }

    fn sign(
        issuer: &SigningKey,
        serial: u8,
        subject: &str,
        subject_key: &SigningKey,
        extensions: &[&[u8]],
    ) -> CertificateDer<'static> {
        let validity = der_seq(&[
            &der_tlv(0x18, b"20200101000000Z"),
            &der_tlv(0x18, b"20991231235959Z"),
        ]);
        let public_key = der_bit_string(&subject_key.verifying_key().to_bytes());
        let tbs = der_seq(&[
            &der_tlv(0xA0, &der_tlv(0x02, &[0x02])), // v3
            &der_tlv(0x02, &[serial]),
            &alg_id(),
            &name(CA_NAME),
            &validity,
            &name(subject),
            &der_seq(&[&alg_id(), &public_key]),
            &der_tlv(0xA3, &der_seq(extensions)),
        ]);
        let signature = der_bit_string(&issuer.sign(&tbs).to_bytes());
        CertificateDer::from(der_seq(&[&tbs, &alg_id(), &signature]))
    }
}

const CA_NAME: &str = "layr0-test-ca";

fn basic_constraints(value: &[u8]) -> Vec<u8> {
    let oid = der_tlv(0x06, &[0x55, 0x1D, 0x13]);
    let critical = der_tlv(0x01, &[0xFF]);
    extension(&[&oid, &critical], value)
}
