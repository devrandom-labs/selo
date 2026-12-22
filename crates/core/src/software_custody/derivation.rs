//! Keyed-`BLAKE3` derivation of each generation's key pair and of the promotion ticket
//! from the custody's derivation seed.

use zeroize::Zeroizing;

use crate::custody::PromotionTicket;
use crate::error::CustodyError;
use crate::key_algorithm::KeyAlgorithm;
use crate::rotation::RotationCommandId;
use crate::secret_seed::SecretSeed;
use crate::software_key_pair::SoftwareKeyPair;

const GEN_DERIVATION_DOMAIN: &[u8] = b"selo-core.software-custody.gen.v1\0";
const TICKET_KEY_DOMAIN: &[u8] = b"selo-core.software-custody.ticket-key.v1\0";
const TICKET_MAC_DOMAIN: &[u8] = b"selo-core.software-custody.ticket.v1\0";
const MAX_P256_DERIVATION_ATTEMPTS: u32 = 256;

pub(super) struct TicketInputs<'a> {
    pub(super) command_id: RotationCommandId,
    pub(super) aid_qb64: &'a str,
    pub(super) prior_said_qb64: &'a str,
    pub(super) next_sn: u128,
    pub(super) active_generation: u64,
    pub(super) next_key_algorithm: KeyAlgorithm,
}

pub(super) fn derive_generation_keypair(
    derivation_seed: &SecretSeed,
    generation: u64,
    algorithm: KeyAlgorithm,
) -> Result<SoftwareKeyPair, CustodyError> {
    for counter in 0..MAX_P256_DERIVATION_ATTEMPTS {
        let mut raw = derive_candidate_seed(derivation_seed, generation, algorithm, counter);
        let Ok(seed) = SecretSeed::from_bytes(&mut raw) else {
            continue;
        };
        match SoftwareKeyPair::from_seed(algorithm, seed) {
            Ok(pair) => return Ok(pair),
            Err(CustodyError::InvalidP256Scalar) => {}
            Err(err) => return Err(err),
        }
    }
    Err(CustodyError::InvalidP256Scalar)
}

pub(super) fn derive_candidate_seed(
    derivation_seed: &SecretSeed,
    generation: u64,
    algorithm: KeyAlgorithm,
    counter: u32,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(derivation_seed.expose()));
    hasher.update(GEN_DERIVATION_DOMAIN);
    hasher.update(&generation.to_le_bytes());
    hasher.update(&[algorithm.domain_tag()]);
    hasher.update(&counter.to_le_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    Zeroizing::new(hasher.finalize_xof()).fill(&mut *out);
    out
}

pub(super) fn compute_promotion_ticket(
    derivation_seed: &SecretSeed,
    inputs: &TicketInputs<'_>,
) -> Result<PromotionTicket, CustodyError> {
    let mut key_hasher = Zeroizing::new(blake3::Hasher::new_keyed(derivation_seed.expose()));
    key_hasher.update(TICKET_KEY_DOMAIN);
    let mut ticket_key = Zeroizing::new([0u8; 32]);
    Zeroizing::new(key_hasher.finalize_xof()).fill(&mut *ticket_key);

    let mut mac_hasher = Zeroizing::new(blake3::Hasher::new_keyed(&ticket_key));
    mac_hasher.update(TICKET_MAC_DOMAIN);
    mac_hasher.update(inputs.command_id.as_bytes());
    update_len_prefixed(&mut mac_hasher, inputs.aid_qb64.as_bytes());
    update_len_prefixed(&mut mac_hasher, inputs.prior_said_qb64.as_bytes());
    mac_hasher.update(&inputs.next_sn.to_le_bytes());
    mac_hasher.update(&inputs.active_generation.to_le_bytes());
    mac_hasher.update(&[inputs.next_key_algorithm.domain_tag()]);
    let tag = mac_hasher.finalize();
    PromotionTicket::new(tag.as_bytes().to_vec())
}

pub(super) fn update_len_prefixed(hasher: &mut blake3::Hasher, field: &[u8]) {
    let len = u64::try_from(field.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(field);
}
