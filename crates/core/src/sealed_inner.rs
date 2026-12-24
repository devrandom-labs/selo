//! Plaintext framing inside a sealed frame:
//! `version || signature count || (length || indexed signature)* || plaintext length || plaintext`.

use alloc::vec::Vec;
use core::convert::Infallible;

use cesr::core::indexer::IndexerBuilder;
use cesr::core::primitives::Siger;
use zeroize::Zeroizing;

use crate::error::RelayCryptoError;
use crate::is_cesr_qb64_ascii;

/// Maximum number of KERI indexed signatures accepted inside one sealed inner payload.
pub const MAX_INNER_SIGNATURES: usize = 16;

const INNER_VERSION_V1: u8 = 0x01;

/// Bytes of the inner payload that do not depend on its signatures or
/// plaintext: version, signature count, and the plaintext length.
const INNER_FIXED_BYTES: usize = 1 + 1 + 4;

/// Bytes of the length prefix in front of each indexed signature.
const SIGNATURE_LENGTH_BYTES: usize = 2;

/// Append `bytes` behind their big-endian 16-bit length.
pub(crate) fn append_u16_prefixed<E: core::error::Error>(
    out: &mut Vec<u8>,
    bytes: &[u8],
) -> Result<(), RelayCryptoError<E>> {
    let len = u16::try_from(bytes.len())
        .ok()
        .ok_or(RelayCryptoError::InvalidContextEncoding)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Exact encoded length of the inner payload holding `signatures` and `plaintext`.
pub(crate) fn inner_payload_len<E: core::error::Error>(
    signatures: &[Siger<'static>],
    plaintext: &[u8],
) -> Result<usize, RelayCryptoError<E>> {
    signatures
        .iter()
        .try_fold(INNER_FIXED_BYTES, |total, sig| {
            total
                .checked_add(SIGNATURE_LENGTH_BYTES)?
                .checked_add(sig.to_qb64().len())
        })
        .and_then(|total| total.checked_add(plaintext.len()))
        .ok_or(RelayCryptoError::WireLengthOverflow)
}

pub(crate) fn encode_inner_payload<E: core::error::Error>(
    signatures: &[Siger<'static>],
    plaintext: &[u8],
    capacity: usize,
) -> Result<Zeroizing<Vec<u8>>, RelayCryptoError<E>> {
    let sig_count =
        u8::try_from(signatures.len())
            .ok()
            .ok_or(RelayCryptoError::InvalidSignatureCount {
                actual: signatures.len(),
                max: MAX_INNER_SIGNATURES,
            })?;
    let pt_len = u32::try_from(plaintext.len())
        .ok()
        .ok_or(RelayCryptoError::InvalidContextEncoding)?;

    let mut buf = Zeroizing::new(Vec::with_capacity(capacity));
    buf.push(INNER_VERSION_V1);
    buf.push(sig_count);
    for sig in signatures {
        let qb64 = sig.to_qb64();
        append_u16_prefixed(&mut buf, qb64.as_bytes())?;
    }
    buf.extend_from_slice(&pt_len.to_be_bytes());
    buf.extend_from_slice(plaintext);
    Ok(buf)
}

pub(crate) struct ParsedInnerPayload {
    pub(crate) signatures: Vec<Siger<'static>>,
    pub(crate) plaintext: Zeroizing<Vec<u8>>,
}

pub(crate) fn parse_inner_payload(
    bytes: &[u8],
) -> Result<ParsedInnerPayload, RelayCryptoError<Infallible>> {
    let (&version, rest) = bytes
        .split_first()
        .ok_or(RelayCryptoError::MalformedInnerPayload)?;
    if version != INNER_VERSION_V1 {
        return Err(RelayCryptoError::MalformedInnerPayload);
    }
    let (&sig_count_u8, mut cursor) = rest
        .split_first()
        .ok_or(RelayCryptoError::MalformedInnerPayload)?;
    let sig_count = usize::from(sig_count_u8);
    if sig_count == 0 || sig_count > MAX_INNER_SIGNATURES {
        return Err(RelayCryptoError::MalformedInnerPayload);
    }

    let mut signatures = Vec::with_capacity(sig_count);
    for _ in 0..sig_count {
        let (len_bytes, after_len) = cursor
            .split_at_checked(2)
            .ok_or(RelayCryptoError::MalformedInnerPayload)?;
        let sig_len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
        let (sig_bytes, after_sig) = after_len
            .split_at_checked(sig_len)
            .ok_or(RelayCryptoError::MalformedInnerPayload)?;
        cursor = after_sig;
        signatures.push(parse_canonical_siger(sig_bytes)?);
    }

    let (pt_len_bytes, after_pt_len) = cursor
        .split_at_checked(4)
        .ok_or(RelayCryptoError::MalformedInnerPayload)?;
    let pt_len = usize::try_from(u32::from_be_bytes([
        pt_len_bytes[0],
        pt_len_bytes[1],
        pt_len_bytes[2],
        pt_len_bytes[3],
    ]))
    .ok()
    .ok_or(RelayCryptoError::MalformedInnerPayload)?;
    let (pt_bytes, trailing) = after_pt_len
        .split_at_checked(pt_len)
        .ok_or(RelayCryptoError::MalformedInnerPayload)?;
    if !trailing.is_empty() {
        return Err(RelayCryptoError::MalformedInnerPayload);
    }

    Ok(ParsedInnerPayload {
        signatures,
        plaintext: Zeroizing::new(pt_bytes.to_vec()),
    })
}

fn parse_canonical_siger(bytes: &[u8]) -> Result<Siger<'static>, RelayCryptoError<Infallible>> {
    if !is_cesr_qb64_ascii(bytes) {
        return Err(RelayCryptoError::MalformedInnerPayload);
    }
    let (indexer, consumed) = IndexerBuilder::new()
        .from_qb64(bytes)
        .ok()
        .ok_or(RelayCryptoError::MalformedInnerPayload)?;
    if consumed != bytes.len() {
        return Err(RelayCryptoError::MalformedInnerPayload);
    }
    if indexer.to_qb64().as_bytes() != bytes {
        return Err(RelayCryptoError::MalformedInnerPayload);
    }
    Ok(Siger::new(indexer))
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec;

    use super::*;
    use crate::custody::Signer;
    use crate::key_algorithm::KeyAlgorithm;
    use crate::secret_seed::SecretSeed;
    use crate::software_key_pair::SoftwareKeyPair;

    #[test]
    fn parse_inner_payload_rejects_malformed_headers() {
        let cases: &[&[u8]] = &[
            &[],
            &[0x02, 1],
            &[INNER_VERSION_V1],
            &[INNER_VERSION_V1, 0],
            &[INNER_VERSION_V1, 0, 0, 0, 0, 0],
            &[INNER_VERSION_V1, 17],
            &[INNER_VERSION_V1, 18],
            &[INNER_VERSION_V1, 1, 0],
            &[INNER_VERSION_V1, 1, 0, 4, b'A', b'A', b'A', b'A'],
        ];
        for raw in cases {
            assert!(matches!(
                parse_inner_payload(raw),
                Err(RelayCryptoError::MalformedInnerPayload)
            ));
        }
    }

    #[test]
    fn parse_inner_payload_accepts_max_signatures_and_rejects_trailing_siger_bytes()
    -> Result<(), Box<dyn core::error::Error>> {
        let mut raw_seed = [0x11u8; 32];
        let seed = SecretSeed::from_bytes(&mut raw_seed)?;
        let pair = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed)?;
        let sig = pair.sign_indexed(b"msg", 0, None)?;

        let max_sigs = vec![sig.clone(); MAX_INNER_SIGNATURES];
        let max_cap = inner_payload_len::<Infallible>(&max_sigs, b"max-sigs")?;
        let encoded_max = encode_inner_payload::<Infallible>(&max_sigs, b"max-sigs", max_cap)?;
        let parsed_max = parse_inner_payload(encoded_max.as_slice())?;
        assert_eq!(parsed_max.signatures.len(), MAX_INNER_SIGNATURES);
        assert_eq!(parsed_max.plaintext.as_slice(), b"max-sigs");

        let mut sig_with_trailing = sig.to_qb64().into_bytes();
        sig_with_trailing.extend_from_slice(b"AAAA");
        assert!(matches!(
            parse_canonical_siger(&sig_with_trailing),
            Err(RelayCryptoError::MalformedInnerPayload)
        ));
        Ok(())
    }

    #[test]
    fn parse_inner_payload_round_trip_and_rejects_trailing_or_bad_sig()
    -> Result<(), Box<dyn core::error::Error>> {
        let mut raw_seed = [0x11u8; 32];
        let seed = SecretSeed::from_bytes(&mut raw_seed)?;
        let pair = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed)?;
        let sig = pair.sign_indexed(b"msg", 0, None)?;
        let cap = inner_payload_len::<Infallible>(core::slice::from_ref(&sig), b"hello")?;
        let encoded = encode_inner_payload::<Infallible>(&[sig], b"hello", cap)?;
        let parsed = parse_inner_payload(encoded.as_slice())?;
        assert_eq!(parsed.plaintext.as_slice(), b"hello");
        assert_eq!(parsed.signatures.len(), 1);

        let mut trailing = encoded.as_slice().to_vec();
        trailing.push(0xFF);
        assert!(matches!(
            parse_inner_payload(&trailing),
            Err(RelayCryptoError::MalformedInnerPayload)
        ));

        let truncated = &encoded.as_slice()[..encoded.len() - 1];
        assert!(matches!(
            parse_inner_payload(truncated),
            Err(RelayCryptoError::MalformedInnerPayload)
        ));

        let mut bad_sig = vec![INNER_VERSION_V1, 1, 0, 88];
        bad_sig.extend_from_slice(&[b'!'; 88]);
        bad_sig.extend_from_slice(&0u32.to_be_bytes());
        assert!(matches!(
            parse_inner_payload(&bad_sig),
            Err(RelayCryptoError::MalformedInnerPayload)
        ));
        Ok(())
    }
}
