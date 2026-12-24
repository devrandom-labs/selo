//! A self-issued P-256 certificate authority and one `localhost` leaf it signs, in the
//! base64-of-PEM form `bombay::remote::CredentialSource::Base64` takes. Every node of a
//! loopback deployment presents the leaf and trusts the authority, so its mTLS handshakes
//! are real.

use std::fmt::Write as _;
use std::net::TcpListener;

use bombay::remote::{ConnectionEndpoints, CredentialSource, Network, WireProfile};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};

use super::Fallible;

const OID_EC_PUBLIC_KEY: [u8; 9] = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_PRIME256V1: [u8; 10] = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_ECDSA_WITH_SHA256: [u8; 10] =
    [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_COMMON_NAME: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
const OID_BASIC_CONSTRAINTS: [u8; 5] = [0x06, 0x03, 0x55, 0x1D, 0x13];
const OID_KEY_USAGE: [u8; 5] = [0x06, 0x03, 0x55, 0x1D, 0x0F];
const OID_EXTENDED_KEY_USAGE: [u8; 5] = [0x06, 0x03, 0x55, 0x1D, 0x25];
const OID_SUBJECT_ALT_NAME: [u8; 5] = [0x06, 0x03, 0x55, 0x1D, 0x11];
const OID_SERVER_AUTH: [u8; 10] = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_CLIENT_AUTH: [u8; 10] = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
const CRITICAL: [u8; 3] = [0x01, 0x01, 0xFF];
const X509_V3: [u8; 3] = [0x02, 0x01, 0x02];
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn tlv(tag: u8, value: &[u8]) -> Fallible<Vec<u8>> {
    let mut encoded = vec![tag];
    match u16::try_from(value.len())?.to_be_bytes() {
        [0, short] if short < 0x80 => encoded.push(short),
        [0, long] => encoded.extend([0x81, long]),
        [high, low] => encoded.extend([0x82, high, low]),
    }
    encoded.extend_from_slice(value);
    Ok(encoded)
}

fn sequence(parts: &[&[u8]]) -> Fallible<Vec<u8>> {
    tlv(0x30, &parts.concat())
}

fn bit_string(bytes: &[u8]) -> Fallible<Vec<u8>> {
    tlv(0x03, &[&[0x00], bytes].concat())
}

fn common_name(name: &[u8]) -> Fallible<Vec<u8>> {
    let attribute = sequence(&[&OID_COMMON_NAME, &tlv(0x0C, name)?])?;
    sequence(&[&tlv(0x31, &attribute)?])
}

fn public_key_info(point: &[u8]) -> Fallible<Vec<u8>> {
    let algorithm = sequence(&[&OID_EC_PUBLIC_KEY, &OID_PRIME256V1])?;
    sequence(&[&algorithm, &bit_string(point)?])
}

fn critical_extension(oid: &[u8], value: &[u8]) -> Fallible<Vec<u8>> {
    sequence(&[oid, &CRITICAL, &tlv(0x04, value)?])
}

fn extension(oid: &[u8], value: &[u8]) -> Fallible<Vec<u8>> {
    sequence(&[oid, &tlv(0x04, value)?])
}

fn base64(input: &[u8]) -> String {
    let sextet = |word: u32, shift: u32| {
        BASE64
            .get(((word >> shift) & 0x3F) as usize)
            .map_or('=', |symbol| char::from(*symbol))
    };
    input
        .chunks(3)
        .flat_map(|chunk| {
            let word = chunk
                .iter()
                .zip([16_u32, 8, 0])
                .fold(0_u32, |word, (byte, shift)| {
                    word | (u32::from(*byte) << shift)
                });
            [
                sextet(word, 18),
                sextet(word, 12),
                if chunk.len() > 1 {
                    sextet(word, 6)
                } else {
                    '='
                },
                if chunk.len() > 2 {
                    sextet(word, 0)
                } else {
                    '='
                },
            ]
        })
        .collect()
}

fn pem(label: &str, der: &[u8]) -> Fallible<Box<str>> {
    let mut text = format!("-----BEGIN {label}-----\n");
    for line in base64(der).as_bytes().chunks(64) {
        writeln!(text, "{}", std::str::from_utf8(line)?)?;
    }
    writeln!(text, "-----END {label}-----")?;
    Ok(base64(text.as_bytes()).into_boxed_str())
}

/// What goes into one certificate's to-be-signed body.
struct CertificateBody<'a> {
    serial: u8,
    issuer: &'a [u8],
    subject: &'a [u8],
    public_point: &'a [u8],
    extensions: &'a [&'a [u8]],
}

fn signed_certificate(body: &CertificateBody<'_>, issuer_key: &SigningKey) -> Fallible<Vec<u8>> {
    let signature_algorithm = sequence(&[&OID_ECDSA_WITH_SHA256])?;
    let validity = sequence(&[
        &tlv(0x18, b"20200101000000Z")?,
        &tlv(0x18, b"20991231235959Z")?,
    ])?;
    let to_be_signed = sequence(&[
        &tlv(0xA0, &X509_V3)?,
        &[0x02, 0x01, body.serial],
        &signature_algorithm,
        body.issuer,
        &validity,
        body.subject,
        &public_key_info(body.public_point)?,
        &tlv(0xA3, &sequence(body.extensions)?)?,
    ])?;
    let signature: Signature = issuer_key.sign(&to_be_signed);
    sequence(&[
        &to_be_signed,
        &signature_algorithm,
        &bit_string(signature.to_der().as_bytes())?,
    ])
}

/// The certificate authority every node trusts and the leaf every node presents.
pub(crate) struct LoopbackTls {
    authority: Box<str>,
    certificate: Box<str>,
    private_key: Box<str>,
}

impl LoopbackTls {
    /// Issue an authority from `seed_byte` and a `localhost` / `127.0.0.1` leaf from the
    /// byte after it.
    pub(crate) fn issue(seed_byte: u8) -> Fallible<Self> {
        let leaf_scalar = [seed_byte
            .checked_add(1)
            .ok_or("seed byte has no successor")?; 32];
        let authority_key = SigningKey::from_slice(&[seed_byte; 32])?;
        let leaf_key = SigningKey::from_slice(&leaf_scalar)?;
        let authority_point = authority_key.verifying_key().to_encoded_point(false);
        let leaf_point = leaf_key.verifying_key().to_encoded_point(false);
        let authority_name = common_name(b"selo-loopback-ca")?;

        let authority = signed_certificate(
            &CertificateBody {
                serial: 1,
                issuer: &authority_name,
                subject: &authority_name,
                public_point: authority_point.as_bytes(),
                extensions: &[
                    &critical_extension(&OID_BASIC_CONSTRAINTS, &sequence(&[&CRITICAL])?)?,
                    &critical_extension(&OID_KEY_USAGE, &[0x03, 0x02, 0x01, 0x06])?,
                ],
            },
            &authority_key,
        )?;
        let alternative_names =
            sequence(&[&tlv(0x82, b"localhost")?, &tlv(0x87, &[127, 0, 0, 1])?])?;
        let certificate = signed_certificate(
            &CertificateBody {
                serial: 2,
                issuer: &authority_name,
                subject: &common_name(b"localhost")?,
                public_point: leaf_point.as_bytes(),
                extensions: &[
                    &critical_extension(&OID_BASIC_CONSTRAINTS, &sequence(&[])?)?,
                    &critical_extension(&OID_KEY_USAGE, &[0x03, 0x02, 0x07, 0x80])?,
                    &extension(
                        &OID_EXTENDED_KEY_USAGE,
                        &sequence(&[&OID_SERVER_AUTH, &OID_CLIENT_AUTH])?,
                    )?,
                    &extension(&OID_SUBJECT_ALT_NAME, &alternative_names)?,
                ],
            },
            &authority_key,
        )?;
        let sec1_key = sequence(&[
            &[0x02, 0x01, 0x01],
            &tlv(0x04, &leaf_scalar)?,
            &tlv(0xA1, &bit_string(leaf_point.as_bytes())?)?,
        ])?;
        let private_key = sequence(&[
            &[0x02, 0x01, 0x00],
            &sequence(&[&OID_EC_PUBLIC_KEY, &OID_PRIME256V1])?,
            &tlv(0x04, &sec1_key)?,
        ])?;
        Ok(Self {
            authority: pem("CERTIFICATE", &authority)?,
            certificate: pem("CERTIFICATE", &certificate)?,
            private_key: pem("PRIVATE KEY", &private_key)?,
        })
    }

    fn endpoints(&self, port: u16) -> ConnectionEndpoints {
        ConnectionEndpoints {
            addresses: vec![format!("127.0.0.1:{port}")],
            certificate: CredentialSource::Base64(self.certificate.clone()),
            private_key: CredentialSource::Base64(self.private_key.clone()),
        }
    }

    fn roots(&self) -> CredentialSource {
        CredentialSource::Base64(self.authority.clone())
    }

    /// The node every other node connects to, listening on `port`.
    pub(crate) fn listening(&self, port: u16) -> Network {
        Network::router(self.endpoints(port), None, self.roots())
            .with_wire_profile(WireProfile::HighAssurance)
    }

    /// A node that connects out to the listener on `port`.
    pub(crate) fn connecting(&self, port: u16) -> Network {
        Network::client(self.endpoints(port), self.roots())
            .with_wire_profile(WireProfile::HighAssurance)
    }
}

/// A loopback TCP port that was free a moment ago.
pub(crate) fn free_port() -> Fallible<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}
