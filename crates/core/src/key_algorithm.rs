//! Signature algorithms of controller and infrastructure keys. Each names the `cesr`
//! algorithm that derives its keys, encodes them and signs for it (HLD §4.2).

use cesr::core::indexer::code::{IndexMode, IndexedSigCode};
use cesr::core::matter::code::VerKeyCode;
use cesr::crypto::{MlDsaParameterSet, SignatureAlgorithm, SlhDsaParameterSet};
use serde::{Deserialize, Serialize};

/// Supported cryptographic signature algorithms for controller and infrastructure keys.
///
/// Every variant delegates key derivation, CESR codes and signing to the `cesr`
/// [`SignatureAlgorithm`] it names through [`KeyAlgorithm::signature_algorithm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// Ed25519 (RFC 8032).
    Ed25519,
    /// ECDSA over NIST P-256 (`secp256r1`) with mandatory low-$S$ normalization.
    Secp256r1,
    /// ML-DSA-65 (FIPS 204), signed hedged.
    MlDsa65,
    /// ML-DSA-87 (FIPS 204), signed hedged.
    MlDsa87,
    /// SLH-DSA-SHAKE-128s (FIPS 205), signed hedged.
    SlhDsaShake128s,
    /// SLH-DSA-SHAKE-192s (FIPS 205), signed hedged.
    SlhDsaShake192s,
    /// SLH-DSA-SHAKE-256s (FIPS 205), signed hedged.
    SlhDsaShake256s,
}

impl KeyAlgorithm {
    /// The `cesr` signature algorithm that derives, encodes and signs for this key algorithm.
    #[must_use]
    pub const fn signature_algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::Ed25519 => SignatureAlgorithm::Ed25519,
            Self::Secp256r1 => SignatureAlgorithm::Secp256r1,
            Self::MlDsa65 => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
            Self::MlDsa87 => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
            Self::SlhDsaShake128s => SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake128s),
            Self::SlhDsaShake192s => SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake192s),
            Self::SlhDsaShake256s => SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake256s),
        }
    }

    pub(crate) const fn domain_tag(self) -> u8 {
        match self {
            Self::Ed25519 => 1,
            Self::Secp256r1 => 2,
            Self::MlDsa65 => 3,
            Self::MlDsa87 => 4,
            Self::SlhDsaShake128s => 5,
            Self::SlhDsaShake192s => 6,
            Self::SlhDsaShake256s => 7,
        }
    }

    pub(crate) const fn from_domain_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Ed25519),
            2 => Some(Self::Secp256r1),
            3 => Some(Self::MlDsa65),
            4 => Some(Self::MlDsa87),
            5 => Some(Self::SlhDsaShake128s),
            6 => Some(Self::SlhDsaShake192s),
            7 => Some(Self::SlhDsaShake256s),
            _ => None,
        }
    }

    pub(crate) const fn verkey_code(self, transferability: KeyTransferability) -> VerKeyCode {
        match transferability {
            KeyTransferability::Transferable => self.signature_algorithm().verkey_code(),
            KeyTransferability::NonTransferable => {
                self.signature_algorithm().nontransferable_verkey_code()
            }
        }
    }

    const fn wide_dual_index_code(self) -> IndexedSigCode {
        match self {
            Self::Ed25519 => IndexedSigCode::Ed25519Big,
            Self::Secp256r1 => IndexedSigCode::ECDSA256r1Big,
            Self::MlDsa65 => IndexedSigCode::MlDsa65Big,
            Self::MlDsa87 => IndexedSigCode::MlDsa87Big,
            Self::SlhDsaShake128s => IndexedSigCode::SlhDsaShake128sBig,
            Self::SlhDsaShake192s => IndexedSigCode::SlhDsaShake192sBig,
            Self::SlhDsaShake256s => IndexedSigCode::SlhDsaShake256sBig,
        }
    }

    // keripy `Signer.sign` picks the narrow dual-index code only when the prior-next
    // index repeats the signing index and both fit; anything else is the wide code.
    pub(crate) const fn indexed_sig_code(self, index: u32, ondex: Option<u32>) -> IndexedSigCode {
        let algorithm = self.signature_algorithm();
        let Some(prior_next_index) = ondex else {
            return algorithm
                .indexed_code(IndexMode::CurrentOnly)
                .for_index(index);
        };
        let narrow = algorithm.indexed_code(IndexMode::Both);
        if prior_next_index == index && index <= narrow.max_index() {
            narrow
        } else {
            self.wide_dual_index_code()
        }
    }
}

/// Transferability class of a CESR verifying key prefix (`D...`/`1AAJ...` vs `B...`/`1AAI...`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum KeyTransferability {
    /// Transferable key suitable for `icp`/`dip`/`rot`/`drt` controllers.
    Transferable,
    /// Non-transferable basic prefix suitable for infrastructure `NodeAid` bootstrap (HLD §2.3).
    NonTransferable,
}

#[cfg(test)]
mod tests {
    use super::KeyAlgorithm;
    use cesr::core::indexer::code::IndexedSigCode;

    struct AlgorithmCodes {
        algorithm: KeyAlgorithm,
        wire_tag: u8,
        current_only: IndexedSigCode,
        wide_current_only: IndexedSigCode,
        narrow: IndexedSigCode,
        wide: IndexedSigCode,
    }

    const ALGORITHM_CODES: [AlgorithmCodes; 7] = [
        AlgorithmCodes {
            algorithm: KeyAlgorithm::Ed25519,
            wire_tag: 1,
            current_only: IndexedSigCode::Ed25519Crt,
            wide_current_only: IndexedSigCode::Ed25519BigCrt,
            narrow: IndexedSigCode::Ed25519,
            wide: IndexedSigCode::Ed25519Big,
        },
        AlgorithmCodes {
            algorithm: KeyAlgorithm::Secp256r1,
            wire_tag: 2,
            current_only: IndexedSigCode::ECDSA256r1Crt,
            wide_current_only: IndexedSigCode::ECDSA256r1BigCrt,
            narrow: IndexedSigCode::ECDSA256r1,
            wide: IndexedSigCode::ECDSA256r1Big,
        },
        AlgorithmCodes {
            algorithm: KeyAlgorithm::MlDsa65,
            wire_tag: 3,
            current_only: IndexedSigCode::MlDsa65Crt,
            wide_current_only: IndexedSigCode::MlDsa65BigCrt,
            narrow: IndexedSigCode::MlDsa65,
            wide: IndexedSigCode::MlDsa65Big,
        },
        AlgorithmCodes {
            algorithm: KeyAlgorithm::MlDsa87,
            wire_tag: 4,
            current_only: IndexedSigCode::MlDsa87Crt,
            wide_current_only: IndexedSigCode::MlDsa87BigCrt,
            narrow: IndexedSigCode::MlDsa87,
            wide: IndexedSigCode::MlDsa87Big,
        },
        AlgorithmCodes {
            algorithm: KeyAlgorithm::SlhDsaShake128s,
            wire_tag: 5,
            current_only: IndexedSigCode::SlhDsaShake128sCrt,
            wide_current_only: IndexedSigCode::SlhDsaShake128sBigCrt,
            narrow: IndexedSigCode::SlhDsaShake128s,
            wide: IndexedSigCode::SlhDsaShake128sBig,
        },
        AlgorithmCodes {
            algorithm: KeyAlgorithm::SlhDsaShake192s,
            wire_tag: 6,
            current_only: IndexedSigCode::SlhDsaShake192sCrt,
            wide_current_only: IndexedSigCode::SlhDsaShake192sBigCrt,
            narrow: IndexedSigCode::SlhDsaShake192s,
            wide: IndexedSigCode::SlhDsaShake192sBig,
        },
        AlgorithmCodes {
            algorithm: KeyAlgorithm::SlhDsaShake256s,
            wire_tag: 7,
            current_only: IndexedSigCode::SlhDsaShake256sCrt,
            wide_current_only: IndexedSigCode::SlhDsaShake256sBigCrt,
            narrow: IndexedSigCode::SlhDsaShake256s,
            wide: IndexedSigCode::SlhDsaShake256sBig,
        },
    ];

    #[test]
    fn every_algorithm_picks_the_indexed_code_its_indices_need() {
        for codes in ALGORITHM_CODES {
            let algorithm = codes.algorithm;
            assert_eq!(algorithm.indexed_sig_code(0, None), codes.current_only);
            assert_eq!(algorithm.indexed_sig_code(63, None), codes.current_only);
            assert_eq!(
                algorithm.indexed_sig_code(64, None),
                codes.wide_current_only
            );
            assert_eq!(algorithm.indexed_sig_code(0, Some(0)), codes.narrow);
            assert_eq!(algorithm.indexed_sig_code(63, Some(63)), codes.narrow);
            assert_eq!(algorithm.indexed_sig_code(64, Some(64)), codes.wide);
            assert_eq!(algorithm.indexed_sig_code(1, Some(0)), codes.wide);
            assert_eq!(algorithm.indexed_sig_code(0, Some(1)), codes.wide);
        }
    }

    #[test]
    fn every_algorithm_keeps_its_wire_tag() {
        for codes in ALGORITHM_CODES {
            assert_eq!(codes.algorithm.domain_tag(), codes.wire_tag);
            assert_eq!(
                KeyAlgorithm::from_domain_tag(codes.wire_tag),
                Some(codes.algorithm)
            );
        }
        for unassigned in [0, 8, u8::MAX] {
            assert_eq!(KeyAlgorithm::from_domain_tag(unassigned), None);
        }
    }
}
