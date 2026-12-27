//! What a token's public key attributes say about the key: its algorithm and its raw public
//! key, as PKCS#11 encodes them for elliptic-curve keys (OASIS PKCS #11 Specification v3.0,
//! sections 2.3.3 and 2.3.5) and for ML-DSA keys (v3.2, `CKA_PARAMETER_SET` and `CKA_VALUE`).

use cesr::crypto::{
    KeyError, MaterialLengthError, MlDsaParameterSet, Secp256r1, SignatureAlgorithm,
    VerifyingKeyMaterial,
};
use cryptoki::object::{Attribute, AttributeType, KeyType, MlDsaParameterSetType};
use selo_core::KmsSignatureAlgorithm;

/// `CKA_EC_PARAMS` of an Edwards key named by curve: DER `PrintableString("edwards25519")`.
const EDWARDS25519_NAME: &[u8] = b"\x13\x0cedwards25519";

/// `CKA_EC_PARAMS` of an Edwards key named by OID: DER `id-Ed25519` (`1.3.101.112`, RFC 8410).
const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2B, 0x65, 0x70];

/// `CKA_EC_PARAMS` of a P-256 key: DER `secp256r1` (`1.2.840.10045.3.1.7`, RFC 5480).
const SECP256R1_OID: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// The DER tag of an `OCTET STRING`.
const OCTET_STRING: u8 = 0x04;

/// Why a key's attributes name no key the sidecar signs with.
#[derive(Debug, thiserror::Error)]
pub enum KeyMaterialRefusal {
    /// The key is of a type the sidecar does not sign with.
    #[error("the sidecar signs with no key of type {key_type}")]
    UnsupportedKeyType {
        /// The key's `CKA_KEY_TYPE`.
        key_type: KeyType,
    },
    /// The key is on a curve the sidecar does not sign with.
    #[error("the sidecar signs with no {key_type} key on the key's curve")]
    UnsupportedCurve {
        /// The key's `CKA_KEY_TYPE`.
        key_type: KeyType,
    },
    /// The ML-DSA key is of another parameter set than ML-DSA-65.
    #[error("the ML-DSA key is of parameter set {parameter_set}, not CKP_ML_DSA_65")]
    UnsupportedParameterSet {
        /// The key's `CKA_PARAMETER_SET`.
        parameter_set: MlDsaParameterSetType,
    },
    /// The token does not tell an attribute the key's type calls for.
    #[error("the public key has no {attribute}")]
    MissingAttribute {
        /// The attribute.
        attribute: AttributeType,
    },
    /// The public point is not of a length keys of the algorithm have.
    #[error("the public point of the {algorithm:?} key has {found} bytes")]
    PointLength {
        /// The key's algorithm.
        algorithm: KmsSignatureAlgorithm,
        /// Length of `CKA_EC_POINT`.
        found: usize,
    },
    /// The public point is not on the key's curve.
    #[error("the public point is not on the key's curve")]
    OffCurve(#[source] KeyError),
    /// The ML-DSA public key is not of the length its parameter set has.
    #[error("the ML-DSA public key does not read")]
    KeyLength(#[source] MaterialLengthError),
}

/// A signing key's algorithm and the raw public key CESR codes for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TokenPublicKey {
    /// The algorithm the key signs with.
    pub(crate) algorithm: KmsSignatureAlgorithm,
    /// The raw public key: 32 bytes for Ed25519, a 33-byte compressed point for P-256, and
    /// 1952 bytes for ML-DSA-65.
    pub(crate) raw: Vec<u8>,
}

impl TokenPublicKey {
    /// The attributes that tell the algorithm and public key of a key of `key_type`.
    ///
    /// They differ by type, and a token may fail the read of an attribute a type has not.
    ///
    /// # Errors
    /// Returns [`KeyMaterialRefusal::UnsupportedKeyType`] for a type the sidecar does not
    /// sign with.
    pub(crate) fn attributes_of(
        key_type: KeyType,
    ) -> Result<[AttributeType; 2], KeyMaterialRefusal> {
        if key_type == KeyType::EC_EDWARDS || key_type == KeyType::EC {
            Ok([AttributeType::EcParams, AttributeType::EcPoint])
        } else if key_type == KeyType::ML_DSA {
            Ok([AttributeType::ParameterSet, AttributeType::Value])
        } else {
            Err(KeyMaterialRefusal::UnsupportedKeyType { key_type })
        }
    }

    /// The key of `key_type` whose [`Self::attributes_of`] are `attributes`.
    ///
    /// # Errors
    /// Returns [`KeyMaterialRefusal`] if the attributes name no key the sidecar signs with.
    pub(crate) fn read(
        key_type: KeyType,
        attributes: &[Attribute],
    ) -> Result<Self, KeyMaterialRefusal> {
        if key_type == KeyType::ML_DSA {
            Self::read_ml_dsa(attributes)
        } else {
            Self::read_elliptic_curve(key_type, attributes)
        }
    }

    fn read_ml_dsa(attributes: &[Attribute]) -> Result<Self, KeyMaterialRefusal> {
        let parameter_set =
            found(
                attributes,
                AttributeType::ParameterSet,
                |attribute| match attribute {
                    Attribute::ParameterSet(read) => Some(MlDsaParameterSetType::from(*read)),
                    _ => None,
                },
            )?;
        if parameter_set != MlDsaParameterSetType::ML_DSA_65 {
            return Err(KeyMaterialRefusal::UnsupportedParameterSet { parameter_set });
        }
        let value = found(
            attributes,
            AttributeType::Value,
            |attribute| match attribute {
                Attribute::Value(read) => Some(read),
                _ => None,
            },
        )?;
        let algorithm = KmsSignatureAlgorithm::MlDsa65;
        let key = VerifyingKeyMaterial::from_raw(signature_algorithm(algorithm), value)
            .map_err(KeyMaterialRefusal::KeyLength)?;
        Ok(Self {
            algorithm,
            raw: key.as_bytes().to_vec(),
        })
    }

    fn read_elliptic_curve(
        key_type: KeyType,
        attributes: &[Attribute],
    ) -> Result<Self, KeyMaterialRefusal> {
        let params = found(
            attributes,
            AttributeType::EcParams,
            |attribute| match attribute {
                Attribute::EcParams(read) => Some(read.as_slice()),
                _ => None,
            },
        )?;
        let point = found(
            attributes,
            AttributeType::EcPoint,
            |attribute| match attribute {
                Attribute::EcPoint(read) => Some(read.as_slice()),
                _ => None,
            },
        )?;
        if key_type == KeyType::EC_EDWARDS && [EDWARDS25519_NAME, ED25519_OID].contains(&params) {
            let algorithm = KmsSignatureAlgorithm::Ed25519;
            let raw = point_of_length(point, 32).ok_or_else(|| point_length(algorithm, point))?;
            Ok(Self {
                algorithm,
                raw: raw.to_vec(),
            })
        } else if key_type == KeyType::EC && params == SECP256R1_OID {
            let algorithm = KmsSignatureAlgorithm::EcdsaP256LowS;
            let sec1 = point_of_length(point, 65)
                .or_else(|| point_of_length(point, 33))
                .ok_or_else(|| point_length(algorithm, point))?;
            let raw = Secp256r1::compress_sec1_public_key(sec1)
                .map_err(KeyMaterialRefusal::OffCurve)?
                .to_vec();
            Ok(Self { algorithm, raw })
        } else {
            Err(KeyMaterialRefusal::UnsupportedCurve { key_type })
        }
    }

    /// The CESR signature algorithm of the key.
    pub(crate) const fn signature_algorithm(&self) -> SignatureAlgorithm {
        signature_algorithm(self.algorithm)
    }
}

/// What `read` finds in the attribute among `attributes` that is the `wanted` one.
fn found<'attributes, Read>(
    attributes: &'attributes [Attribute],
    wanted: AttributeType,
    read: impl FnMut(&'attributes Attribute) -> Option<Read>,
) -> Result<Read, KeyMaterialRefusal> {
    attributes
        .iter()
        .find_map(read)
        .ok_or(KeyMaterialRefusal::MissingAttribute { attribute: wanted })
}

const fn point_length(algorithm: KmsSignatureAlgorithm, point: &[u8]) -> KeyMaterialRefusal {
    KeyMaterialRefusal::PointLength {
        algorithm,
        found: point.len(),
    }
}

/// The CESR signature algorithm a wire algorithm names.
pub(crate) const fn signature_algorithm(algorithm: KmsSignatureAlgorithm) -> SignatureAlgorithm {
    match algorithm {
        KmsSignatureAlgorithm::Ed25519 => SignatureAlgorithm::Ed25519,
        KmsSignatureAlgorithm::EcdsaP256LowS => SignatureAlgorithm::Secp256r1,
        KmsSignatureAlgorithm::MlDsa65 => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
    }
}

/// The `length` bytes of the point `ec_point` holds, whether the token wrapped them in a DER
/// `OCTET STRING` (as PKCS#11 v3.0 requires) or returned them bare.
fn point_of_length(ec_point: &[u8], length: usize) -> Option<&[u8]> {
    let wrapped = match ec_point {
        [OCTET_STRING, declared, content @ ..] if usize::from(*declared) == content.len() => {
            Some(content)
        }
        _ => None,
    };
    wrapped
        .filter(|content| content.len() == length)
        .or_else(|| (ec_point.len() == length).then_some(ec_point))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mismatched_key_type_and_curve_oid_are_refused() {
        let ed_on_ec = TokenPublicKey::read(
            KeyType::EC,
            &[
                Attribute::EcParams(ED25519_OID.to_vec()),
                Attribute::EcPoint(vec![0x11; 32]),
            ],
        );
        assert!(
            matches!(
                ed_on_ec,
                Err(KeyMaterialRefusal::UnsupportedCurve { key_type }) if key_type == KeyType::EC
            ),
            "expected UnsupportedCurve for EC + Ed25519 OID, got {ed_on_ec:?}"
        );

        let p256_on_edwards = TokenPublicKey::read(
            KeyType::EC_EDWARDS,
            &[
                Attribute::EcParams(SECP256R1_OID.to_vec()),
                Attribute::EcPoint(vec![0x02; 33]),
            ],
        );
        assert!(
            matches!(
                p256_on_edwards,
                Err(KeyMaterialRefusal::UnsupportedCurve { key_type })
                    if key_type == KeyType::EC_EDWARDS
            ),
            "expected UnsupportedCurve for EC_EDWARDS + P-256 OID, got {p256_on_edwards:?}"
        );
    }

    #[test]
    fn point_of_length_accepts_exact_der_or_bare_and_refuses_mismatched_der_length() {
        let mut valid_der = vec![OCTET_STRING, 32];
        valid_der.extend_from_slice(&[0xAB; 32]);
        assert_eq!(point_of_length(&valid_der, 32), Some(&[0xAB; 32][..]));

        let mut wrong_declared_der = vec![OCTET_STRING, 5];
        wrong_declared_der.extend_from_slice(&[0xCD; 32]);
        assert_eq!(
            point_of_length(&wrong_declared_der, 32),
            None,
            "34-byte buffer with wrong DER declared length 5 must not strip 2-byte prefix"
        );

        let mut bare_starting_with_0x04 = vec![OCTET_STRING, 0x99];
        bare_starting_with_0x04.extend_from_slice(&[0xEF; 30]);
        assert_eq!(
            point_of_length(&bare_starting_with_0x04, 32),
            Some(bare_starting_with_0x04.as_slice()),
            "32-byte bare point whose first byte happens to equal 0x04 must read bare"
        );
    }
}
