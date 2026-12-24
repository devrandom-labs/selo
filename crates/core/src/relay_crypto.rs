//! RFC 9180 HPKE (`XWing` / `MLKEM768-X25519` + `HkdfSha256` + `AesGcm256`) Relay E2EE
//! and dedicated `Push-Decrypt Subkey` (`<= 2 KiB`) teaser cryptography, with KERI
//! sender-signed inner authentication (HLD §4.2, §5.2).

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;

use bytes::Bytes;
use cesr::core::primitives::Siger;
use hpke::aead::{AeadTag, AesGcm256};
use hpke::inout::InOutBuf;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWingRejectNonContrib;
use hpke::rand_core::CryptoRng;
use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable, single_shot_open_inout_detached,
    single_shot_seal_with_rng,
};
use keri::Authority;
use keri_events::{Identifier, SigningThreshold};
use selo_verify::VerifiedKel;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::custody::Signer;
use crate::envelope_context::{
    EnvelopeContext, PushTeaserContext, append_context_fields, append_teaser_context_fields,
};
use crate::error::RelayCryptoError;
use crate::identifiers::{EnvelopeSaid, InfraNodeAid, SenderAid};
use crate::sealed_inner::{
    MAX_INNER_SIGNATURES, encode_inner_payload, inner_payload_len, parse_inner_payload,
};
use crate::sealed_wire::{
    MIN_SEALED_WIRE_BYTES, OUTER_OVERHEAD_BYTES, SealedLayout, SealedPushTeaser,
    SealedRelayEnvelope, WIRE_VERSION_V1, check_wire_upper_bound,
};
use crate::xwing_keyring::{DecryptionKeySlot, XWingEncryptionKeyring};
use crate::xwing_keys::{
    HPKE_AEAD_TAG_BYTES, KEY_HASH_BYTES, XWING_ENCAPPED_KEY_BYTES, XWingKeyPurpose, XWingPublicKey,
};

const BLAKE3_512_BYTES: usize = 64;

const HPKE_INFO_DOMAIN: &[u8] = b"selo.hpke.info.v1\0";
const HPKE_AAD_DOMAIN: &[u8] = b"selo.hpke.aad.v1\0";
const PLAINTEXT_DIGEST_DOMAIN: &[u8] = b"selo.e2ee.pt.v1\0";
const SIGNING_TRANSCRIPT_DOMAIN: &[u8] = b"selo.e2ee.sig.v1\0";

const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
const _: () = assert_zeroize_on_drop::<aes_gcm::Aes256Gcm>();

/// What a sealed frame's associated data and its sender's signed transcript cover.
#[derive(Clone, Copy)]
enum SealedBinding<'a> {
    /// A relay envelope, bound to its routing context.
    RelayEnvelope(&'a EnvelopeContext),
    /// A push teaser, bound to its envelope's routing context and SAID.
    PushTeaser(&'a PushTeaserContext),
}

impl<'a> SealedBinding<'a> {
    const fn purpose(self) -> XWingKeyPurpose {
        match self {
            Self::RelayEnvelope(_) => XWingKeyPurpose::RelayEnvelope,
            Self::PushTeaser(_) => XWingKeyPurpose::PushTeaser,
        }
    }

    /// Routing context of the envelope: the frame's own, or the one a teaser announces.
    const fn envelope(self) -> &'a EnvelopeContext {
        match self {
            Self::RelayEnvelope(context) => context,
            Self::PushTeaser(teaser) => teaser.envelope(),
        }
    }

    /// Append the purpose tag and then every field this binding covers.
    fn append_to<E: core::error::Error>(
        self,
        out: &mut Vec<u8>,
    ) -> Result<(), RelayCryptoError<E>> {
        out.push(self.purpose().tag());
        match self {
            Self::RelayEnvelope(context) => append_context_fields(out, context),
            Self::PushTeaser(teaser) => append_teaser_context_fields(out, teaser),
        }
    }
}

/// Sender signing capability paired with its active KERI key index (single-signer scope;
/// multisig senders use [`envelope_signing_transcript`] + [`seal_relay_with_signatures`] or
/// [`push_teaser_signing_transcript`] + [`seal_push_teaser_with_signatures`]).
pub struct SenderSigningSlot<'a, S: Signer> {
    signer: &'a S,
    key_index: u32,
    expected_aid: Option<SenderAid>,
}

impl<'a, S: Signer> SenderSigningSlot<'a, S> {
    /// Sign using key index `0` (standard single-key controller or basic prefix).
    #[must_use]
    pub const fn single_key(signer: &'a S) -> Self {
        Self {
            signer,
            key_index: 0,
            expected_aid: None,
        }
    }

    /// Sign using an explicit active key index `key_index`.
    #[must_use]
    pub const fn at_index(signer: &'a S, key_index: u32) -> Self {
        Self {
            signer,
            key_index,
            expected_aid: None,
        }
    }

    /// Locate `signer`'s active verifying key inside `sender_kel` and latch `sender_kel`'s AID
    /// so `seal_*` fails fast if `context.sender_aid()` disagrees.
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::Signer`] or [`RelayCryptoError::SenderKeyNotActive`].
    pub fn from_verified_kel(
        signer: &'a S,
        sender_kel: &VerifiedKel,
    ) -> Result<Self, RelayCryptoError<S::Error>> {
        let vk = signer
            .current_verifying_key()
            .map_err(|source| RelayCryptoError::Signer { source })?;
        let position = sender_kel
            .state()
            .keys()
            .iter()
            .position(|candidate| candidate.to_qb64b() == vk.to_qb64b())
            .ok_or(RelayCryptoError::SenderKeyNotActive)?;
        let key_index = u32::try_from(position)
            .ok()
            .ok_or(RelayCryptoError::SenderKeyNotActive)?;
        Ok(Self {
            signer,
            key_index,
            expected_aid: Some(SenderAid::new(
                sender_kel.state().prefix().clone().into_static(),
            )),
        })
    }
}

/// How the sender an [`EnvelopeContext`] names proves its inner signatures on open.
///
/// # Trust Scope
/// `VerifiedKel` authenticates against the terminal key state of the supplied
/// log; because `selo-core` is stateless, callers own log completeness,
/// freshness, and witness policy (`selo_verify::Verifier`) so a truncated
/// pre-rotation log is not replayed. `InfraNode` authenticates an
/// infrastructure node as its own public key; callers own which nodes the
/// deployment trusts.
#[derive(Clone, Copy, Debug)]
pub enum SenderAuthority<'a> {
    /// Transferable identifier authenticated through its verified key event log.
    VerifiedKel(&'a VerifiedKel),
    /// Infrastructure node authenticated as its own non-transferable public key.
    InfraNode(&'a InfraNodeAid),
}

impl<'a> From<&'a VerifiedKel> for SenderAuthority<'a> {
    fn from(kel: &'a VerifiedKel) -> Self {
        Self::VerifiedKel(kel)
    }
}

impl<'a> From<&'a InfraNodeAid> for SenderAuthority<'a> {
    fn from(node: &'a InfraNodeAid) -> Self {
        Self::InfraNode(node)
    }
}

/// Decrypted and sender-authenticated Relay envelope (`ZeroizeOnDrop`, redacted `Debug`).
pub struct OpenedRelayEnvelope {
    plaintext: Zeroizing<Vec<u8>>,
    context: EnvelopeContext,
    decrypted_with: DecryptionKeySlot,
    verified_signature_count: usize,
}

impl ZeroizeOnDrop for OpenedRelayEnvelope {}

impl fmt::Debug for OpenedRelayEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedRelayEnvelope")
            .field("plaintext_len", &self.plaintext.len())
            .field("context", &self.context)
            .field("decrypted_with", &self.decrypted_with)
            .field("verified_signature_count", &self.verified_signature_count)
            .finish()
    }
}

impl OpenedRelayEnvelope {
    /// Borrow the authenticated plaintext bytes.
    #[must_use]
    pub fn plaintext(&self) -> &[u8] {
        self.plaintext.as_slice()
    }

    /// Consume into the owned [`Zeroizing<Vec<u8>>`] plaintext buffer without copying.
    #[must_use]
    pub fn into_plaintext(self) -> Zeroizing<Vec<u8>> {
        self.plaintext
    }

    /// Authenticated [`EnvelopeContext`] bound to HPKE AAD and the sender's KERI signature.
    #[must_use]
    pub const fn context(&self) -> &EnvelopeContext {
        &self.context
    }

    /// Keyring slot (`Active` or `Previous`) that decrypted this envelope.
    #[must_use]
    pub const fn decrypted_with(&self) -> DecryptionKeySlot {
        self.decrypted_with
    }

    /// Count of distinct verified KERI controller key indices (`u32`) authenticating this envelope.
    #[must_use]
    pub const fn verified_signature_count(&self) -> usize {
        self.verified_signature_count
    }
}

/// Decrypted and sender-authenticated Push Teaser (`ZeroizeOnDrop`, redacted `Debug`).
pub struct OpenedPushTeaser {
    plaintext: Zeroizing<Vec<u8>>,
    context: PushTeaserContext,
    decrypted_with: DecryptionKeySlot,
    verified_signature_count: usize,
}

impl ZeroizeOnDrop for OpenedPushTeaser {}

impl fmt::Debug for OpenedPushTeaser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedPushTeaser")
            .field("plaintext_len", &self.plaintext.len())
            .field("context", &self.context)
            .field("decrypted_with", &self.decrypted_with)
            .field("verified_signature_count", &self.verified_signature_count)
            .finish()
    }
}

impl OpenedPushTeaser {
    /// Borrow the authenticated teaser plaintext bytes.
    #[must_use]
    pub fn plaintext(&self) -> &[u8] {
        self.plaintext.as_slice()
    }

    /// Consume into the owned [`Zeroizing<Vec<u8>>`] plaintext buffer without copying.
    #[must_use]
    pub fn into_plaintext(self) -> Zeroizing<Vec<u8>> {
        self.plaintext
    }

    /// Authenticated [`PushTeaserContext`] bound to HPKE AAD and the sender's KERI signature.
    #[must_use]
    pub const fn context(&self) -> &PushTeaserContext {
        &self.context
    }

    /// SAID of the envelope this teaser was sealed and signed for.
    ///
    /// A teaser delivered beside a queued envelope announces that envelope only when this
    /// equals the envelope's SAID.
    #[must_use]
    pub const fn bound_envelope_said(&self) -> &EnvelopeSaid {
        self.context.envelope_said()
    }

    /// Keyring slot (`Active` or `Previous`) that decrypted this teaser.
    #[must_use]
    pub const fn decrypted_with(&self) -> DecryptionKeySlot {
        self.decrypted_with
    }

    /// Count of distinct verified KERI controller key indices (`u32`) authenticating this teaser.
    #[must_use]
    pub const fn verified_signature_count(&self) -> usize {
        self.verified_signature_count
    }
}

/// Compute the canonical transcript the sender of a Relay envelope signs, for multisig or
/// external HSM co-signing.
///
/// # Errors
/// Returns [`RelayCryptoError::KeyPurposeMismatch`] or [`RelayCryptoError::InvalidContextEncoding`].
pub fn envelope_signing_transcript(
    context: &EnvelopeContext,
    recipient_key: &XWingPublicKey,
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RelayCryptoError<Infallible>> {
    signing_transcript(
        SealedBinding::RelayEnvelope(context),
        recipient_key,
        plaintext,
    )
}

/// Compute the canonical transcript the sender of a Push Teaser signs, for multisig or
/// external HSM co-signing. It covers the SAID of the envelope the teaser announces.
///
/// # Errors
/// Returns [`RelayCryptoError::KeyPurposeMismatch`] or [`RelayCryptoError::InvalidContextEncoding`].
pub fn push_teaser_signing_transcript(
    context: &PushTeaserContext,
    recipient_push_key: &XWingPublicKey,
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RelayCryptoError<Infallible>> {
    signing_transcript(
        SealedBinding::PushTeaser(context),
        recipient_push_key,
        plaintext,
    )
}

fn signing_transcript(
    binding: SealedBinding<'_>,
    recipient_key: &XWingPublicKey,
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RelayCryptoError<Infallible>> {
    check_key_purpose(binding.purpose(), recipient_key.purpose())?;
    build_signing_transcript(binding, recipient_key.key_hash(), plaintext)
}

/// Sign and seal a Relay envelope of up to `128 KiB` on the wire using RFC 9180 HPKE
/// `XWingRejectNonContrib + HkdfSha256 + AesGcm256` with KERI sender-signed inner authentication.
///
/// # Errors
/// Returns [`RelayCryptoError`] if key purpose mismatches, sender AID disagrees with a latched
/// KEL or infrastructure node key, the sealed frame would exceed `131,072` bytes, signing
/// fails, or HPKE fails.
pub fn seal_relay<S: Signer, R: CryptoRng>(
    context: &EnvelopeContext,
    recipient_key: &XWingPublicKey,
    sender: &SenderSigningSlot<'_, S>,
    plaintext: &[u8],
    csprng: &mut R,
) -> Result<SealedRelayEnvelope, RelayCryptoError<S::Error>> {
    let wire = seal_with_signer(
        SealedBinding::RelayEnvelope(context),
        recipient_key,
        sender,
        plaintext,
        csprng,
    )?;
    SealedRelayEnvelope::admit(Bytes::from(wire))
}

/// Seal a Relay envelope using pre-collected KERI indexed signatures over
/// [`envelope_signing_transcript`] (supports multisig AIDs and external co-signing).
///
/// # Errors
/// Returns [`RelayCryptoError`] if key purpose mismatches, signature count is out of `1..=16`,
/// the sealed frame would exceed `131,072` bytes, or HPKE sealing fails.
pub fn seal_relay_with_signatures<R: CryptoRng>(
    context: &EnvelopeContext,
    recipient_key: &XWingPublicKey,
    signatures: &[Siger<'static>],
    plaintext: &[u8],
    csprng: &mut R,
) -> Result<SealedRelayEnvelope, RelayCryptoError<Infallible>> {
    let wire = seal_with_pre_signed(
        SealedBinding::RelayEnvelope(context),
        recipient_key,
        signatures,
        plaintext,
        csprng,
    )?;
    SealedRelayEnvelope::admit(Bytes::from(wire))
}

/// Decrypt and sender-authenticate a [`SealedRelayEnvelope`] using `keyring`'s `(active, previous)`
/// slots with constant-time key lookup and zero network I/O.
///
/// # Trust Scope
/// Callers own KEL completeness, freshness, and witness-quorum policy for
/// [`SenderAuthority::VerifiedKel`], and which infrastructure nodes the deployment trusts for
/// [`SenderAuthority::InfraNode`].
///
/// # Errors
/// Returns [`RelayCryptoError`] on purpose mismatch, sender AID mismatch, unknown recipient
/// key, HPKE/AEAD failure, malformed inner payload, or failed KERI signature verification.
pub fn open_relay(
    context: &EnvelopeContext,
    keyring: &XWingEncryptionKeyring,
    sender: SenderAuthority<'_>,
    sealed: &SealedRelayEnvelope,
) -> Result<OpenedRelayEnvelope, RelayCryptoError<Infallible>> {
    let opened = open_sealed(
        SealedBinding::RelayEnvelope(context),
        keyring,
        sender,
        sealed.layout(),
    )?;
    Ok(OpenedRelayEnvelope {
        plaintext: opened.plaintext,
        context: context.clone(),
        decrypted_with: opened.decrypted_with,
        verified_signature_count: opened.verified_signature_count,
    })
}

/// Sign and seal a `<= 2 KiB` Push Teaser to a recipient's dedicated Push-Decrypt Subkey
/// (`XWingKeyPurpose::PushTeaser`), bound to the envelope `context` names.
///
/// # Errors
/// Returns [`RelayCryptoError::PushTeaserTooLarge`] if the sealed wire frame would exceed
/// `2,048` bytes, or another [`RelayCryptoError`] if key purpose, signing, or HPKE fails.
pub fn seal_push_teaser<S: Signer, R: CryptoRng>(
    context: &PushTeaserContext,
    recipient_push_key: &XWingPublicKey,
    sender: &SenderSigningSlot<'_, S>,
    plaintext: &[u8],
    csprng: &mut R,
) -> Result<SealedPushTeaser, RelayCryptoError<S::Error>> {
    let wire = seal_with_signer(
        SealedBinding::PushTeaser(context),
        recipient_push_key,
        sender,
        plaintext,
        csprng,
    )?;
    SealedPushTeaser::admit(Bytes::from(wire))
}

/// Seal a `<= 2 KiB` Push Teaser using pre-collected KERI indexed signatures over
/// [`push_teaser_signing_transcript`] (supports multisig AIDs and external co-signing).
///
/// # Errors
/// Returns [`RelayCryptoError::PushTeaserTooLarge`] if the sealed wire frame would exceed
/// `2,048` bytes, or another [`RelayCryptoError`] on validation or HPKE failure.
pub fn seal_push_teaser_with_signatures<R: CryptoRng>(
    context: &PushTeaserContext,
    recipient_push_key: &XWingPublicKey,
    signatures: &[Siger<'static>],
    plaintext: &[u8],
    csprng: &mut R,
) -> Result<SealedPushTeaser, RelayCryptoError<Infallible>> {
    let wire = seal_with_pre_signed(
        SealedBinding::PushTeaser(context),
        recipient_push_key,
        signatures,
        plaintext,
        csprng,
    )?;
    SealedPushTeaser::admit(Bytes::from(wire))
}

/// Decrypt and sender-authenticate a `<= 2 KiB` [`SealedPushTeaser`] with zero network I/O
/// (runs directly inside iOS Notification Service Extension and Android `FirebaseMessagingService`).
///
/// The teaser opens only under the envelope SAID it was sealed and signed for: handed the
/// SAID of any other envelope, it fails as any tampered frame does.
///
/// # Trust Scope
/// Callers own KEL completeness, freshness, and witness-quorum policy for
/// [`SenderAuthority::VerifiedKel`], and which infrastructure nodes the deployment trusts for
/// [`SenderAuthority::InfraNode`].
///
/// # Errors
/// Returns [`RelayCryptoError`] on purpose mismatch, sender AID mismatch, unknown recipient
/// key, HPKE/AEAD failure, malformed inner payload, or failed KERI signature verification.
pub fn open_push_teaser(
    context: &PushTeaserContext,
    push_keyring: &XWingEncryptionKeyring,
    sender: SenderAuthority<'_>,
    sealed: &SealedPushTeaser,
) -> Result<OpenedPushTeaser, RelayCryptoError<Infallible>> {
    let opened = open_sealed(
        SealedBinding::PushTeaser(context),
        push_keyring,
        sender,
        sealed.layout(),
    )?;
    Ok(OpenedPushTeaser {
        plaintext: opened.plaintext,
        context: context.clone(),
        decrypted_with: opened.decrypted_with,
        verified_signature_count: opened.verified_signature_count,
    })
}

struct OpenedCore {
    plaintext: Zeroizing<Vec<u8>>,
    decrypted_with: DecryptionKeySlot,
    verified_signature_count: usize,
}

fn seal_with_signer<S: Signer, R: CryptoRng>(
    binding: SealedBinding<'_>,
    recipient_key: &XWingPublicKey,
    sender: &SenderSigningSlot<'_, S>,
    plaintext: &[u8],
    csprng: &mut R,
) -> Result<Vec<u8>, RelayCryptoError<S::Error>> {
    let purpose = binding.purpose();
    check_key_purpose(purpose, recipient_key.purpose())?;
    // Pre-check plaintext ceiling before hashing or invoking hardware Signer.
    let min_single_sig_wire = MIN_SEALED_WIRE_BYTES
        .checked_add(plaintext.len())
        .ok_or(RelayCryptoError::WireLengthOverflow)?;
    check_wire_upper_bound(purpose, min_single_sig_wire)?;
    validate_sender_signing_slot(binding.envelope(), sender)?;

    let transcript = build_signing_transcript(binding, recipient_key.key_hash(), plaintext)?;
    let sig = sender
        .signer
        .sign_indexed(transcript.as_slice(), sender.key_index, None)
        .map_err(|source| RelayCryptoError::Signer { source })?;
    drop(transcript);

    seal_with_pre_signed(binding, recipient_key, &[sig], plaintext, csprng)
}

fn validate_sender_signing_slot<S: Signer>(
    context: &EnvelopeContext,
    sender: &SenderSigningSlot<'_, S>,
) -> Result<(), RelayCryptoError<S::Error>> {
    if let Some(ref expected) = sender.expected_aid
        && expected != context.sender_aid()
    {
        return Err(RelayCryptoError::SenderAidMismatch);
    }
    if let Identifier::Basic(prefix) = context.sender_aid().as_identifier()
        && !prefix.as_matter().code().is_transferable()
    {
        if sender.key_index != 0 {
            return Err(RelayCryptoError::SenderKeyNotActive);
        }
        let vk = sender
            .signer
            .current_verifying_key()
            .map_err(|source| RelayCryptoError::Signer { source })?;
        if vk.to_qb64b() != prefix.as_matter().to_qb64b() {
            return Err(RelayCryptoError::SenderAidMismatch);
        }
    }
    Ok(())
}

fn seal_with_pre_signed<E: core::error::Error, R: CryptoRng>(
    binding: SealedBinding<'_>,
    recipient_key: &XWingPublicKey,
    signatures: &[Siger<'static>],
    plaintext: &[u8],
    csprng: &mut R,
) -> Result<Vec<u8>, RelayCryptoError<E>> {
    let purpose = binding.purpose();
    check_key_purpose(purpose, recipient_key.purpose())?;
    if signatures.is_empty() || signatures.len() > MAX_INNER_SIGNATURES {
        return Err(RelayCryptoError::InvalidSignatureCount {
            actual: signatures.len(),
            max: MAX_INNER_SIGNATURES,
        });
    }
    let inner_len = inner_payload_len(signatures, plaintext)?;
    let expected_wire = OUTER_OVERHEAD_BYTES
        .checked_add(inner_len)
        .ok_or(RelayCryptoError::WireLengthOverflow)?;
    check_wire_upper_bound(purpose, expected_wire)?;
    let inner = encode_inner_payload(signatures, plaintext, inner_len)?;

    let hpke_pk = recipient_key.to_hpke_public_key()?;
    let info = build_hpke_info(purpose, recipient_key.key_hash());
    let aad = build_hpke_aad(binding, recipient_key.key_hash())?;
    let (encapped_key, ciphertext) =
        single_shot_seal_with_rng::<AesGcm256, HkdfSha256, XWingRejectNonContrib>(
            &OpModeS::Base,
            &hpke_pk,
            &info,
            inner.as_slice(),
            &aad,
            csprng,
        )
        .map_err(|source| RelayCryptoError::HpkeSeal { source })?;
    drop(inner);

    let mut wire = Vec::with_capacity(expected_wire);
    wire.push(WIRE_VERSION_V1);
    wire.push(purpose.tag());
    wire.extend_from_slice(recipient_key.key_id().as_bytes());
    let mut encapped_buf = [0u8; XWING_ENCAPPED_KEY_BYTES];
    encapped_key.write_exact(&mut encapped_buf);
    wire.extend_from_slice(&encapped_buf);
    wire.extend_from_slice(&ciphertext);
    Ok(wire)
}

fn open_sealed(
    binding: SealedBinding<'_>,
    keyring: &XWingEncryptionKeyring,
    sender: SenderAuthority<'_>,
    sealed: SealedLayout<'_>,
) -> Result<OpenedCore, RelayCryptoError<Infallible>> {
    let purpose = binding.purpose();
    check_key_purpose(purpose, keyring.purpose())?;
    validate_sender_authority_pre_decap(binding.envelope(), sender)?;

    let resolved = keyring.resolve_key_slot(sealed.recipient_key_id())?;
    let recipient_key_hash = resolved.slot.public_key().key_hash();
    let sk = resolved.slot.key_pair().private_key()?;

    let encapped =
        <XWingRejectNonContrib as hpke::Kem>::EncappedKey::from_bytes(sealed.encapped_key())
            .map_err(|source| RelayCryptoError::HpkeOpen { source })?;
    let ciphertext = sealed.ciphertext();
    let tag_split = ciphertext
        .len()
        .checked_sub(HPKE_AEAD_TAG_BYTES)
        .ok_or(RelayCryptoError::MalformedInnerPayload)?;
    let (ct_body, tag_bytes) = ciphertext.split_at(tag_split);
    let tag = AeadTag::<AesGcm256>::from_bytes(tag_bytes)
        .map_err(|source| RelayCryptoError::HpkeOpen { source })?;

    let info = build_hpke_info(purpose, recipient_key_hash);
    let aad = build_hpke_aad(binding, recipient_key_hash)?;
    let mut decrypted = Zeroizing::new(ct_body.to_vec());
    single_shot_open_inout_detached::<AesGcm256, HkdfSha256, XWingRejectNonContrib>(
        &OpModeR::Base,
        sk,
        &encapped,
        &info,
        InOutBuf::from(decrypted.as_mut_slice()),
        &aad,
        &tag,
    )
    .map_err(|source| RelayCryptoError::HpkeOpen { source })?;

    let parsed = parse_inner_payload(decrypted.as_slice())?;
    drop(decrypted);

    let transcript = build_signing_transcript(binding, recipient_key_hash, &parsed.plaintext)?;
    let verified_signature_count =
        verify_sender_signatures(sender, transcript.as_slice(), &parsed.signatures)?;
    drop(transcript);

    Ok(OpenedCore {
        plaintext: parsed.plaintext,
        decrypted_with: resolved.descriptor,
        verified_signature_count,
    })
}

fn validate_sender_authority_pre_decap(
    context: &EnvelopeContext,
    sender: SenderAuthority<'_>,
) -> Result<(), RelayCryptoError<Infallible>> {
    let named = context.sender_aid().as_identifier();
    let proves_named = match sender {
        SenderAuthority::VerifiedKel(kel) => kel.state().prefix() == named,
        SenderAuthority::InfraNode(node) => named.as_prefixer() == Some(node.as_basic_prefix()),
    };
    if proves_named {
        Ok(())
    } else {
        Err(RelayCryptoError::SenderAidMismatch)
    }
}

fn verify_sender_signatures(
    sender: SenderAuthority<'_>,
    transcript: &[u8],
    signatures: &[Siger<'static>],
) -> Result<usize, RelayCryptoError<Infallible>> {
    let node_key;
    let node_threshold = SigningThreshold::Simple(1);
    let authority = match sender {
        SenderAuthority::VerifiedKel(kel) => {
            Authority::new(kel.state().keys(), kel.state().threshold())
        }
        SenderAuthority::InfraNode(node) => {
            node_key = [node.verifying_key()];
            Authority::new(&node_key, &node_threshold)
        }
    };
    let verified = authority
        .verify(transcript, signatures)
        .map_err(|source| RelayCryptoError::SenderAuthenticationFailed { source })?;
    let distinct_indices: BTreeSet<u32> = verified.sigs().iter().map(|sig| sig.index()).collect();
    Ok(distinct_indices.len())
}

fn check_key_purpose<E: core::error::Error>(
    expected: XWingKeyPurpose,
    actual: XWingKeyPurpose,
) -> Result<(), RelayCryptoError<E>> {
    if expected != actual {
        return Err(RelayCryptoError::KeyPurposeMismatch { expected, actual });
    }
    Ok(())
}

fn build_hpke_info(
    purpose: XWingKeyPurpose,
    recipient_key_hash: &[u8; KEY_HASH_BYTES],
) -> [u8; 18 + 1 + KEY_HASH_BYTES] {
    let mut info = [0u8; 18 + 1 + KEY_HASH_BYTES];
    info[..18].copy_from_slice(HPKE_INFO_DOMAIN);
    info[18] = purpose.tag();
    info[19..].copy_from_slice(recipient_key_hash);
    info
}

fn build_hpke_aad<E: core::error::Error>(
    binding: SealedBinding<'_>,
    recipient_key_hash: &[u8; KEY_HASH_BYTES],
) -> Result<Vec<u8>, RelayCryptoError<E>> {
    let mut aad = Vec::new();
    aad.extend_from_slice(HPKE_AAD_DOMAIN);
    binding.append_to(&mut aad)?;
    aad.extend_from_slice(recipient_key_hash);
    Ok(aad)
}

fn build_signing_transcript<E: core::error::Error>(
    binding: SealedBinding<'_>,
    recipient_key_hash: &[u8; KEY_HASH_BYTES],
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RelayCryptoError<E>> {
    let mut hasher = Zeroizing::new(blake3::Hasher::new());
    hasher.update(PLAINTEXT_DIGEST_DOMAIN);
    hasher.update(plaintext);
    let mut xof = Zeroizing::new(hasher.finalize_xof());
    let mut pt_digest = Zeroizing::new([0u8; BLAKE3_512_BYTES]);
    xof.fill(pt_digest.as_mut_slice());
    drop(xof);
    drop(hasher);

    let pt_len = u64::try_from(plaintext.len())
        .ok()
        .ok_or(RelayCryptoError::InvalidContextEncoding)?;

    let mut transcript = Zeroizing::new(Vec::new());
    transcript.extend_from_slice(SIGNING_TRANSCRIPT_DOMAIN);
    binding.append_to(&mut transcript)?;
    transcript.extend_from_slice(recipient_key_hash);
    transcript.extend_from_slice(&pt_len.to_be_bytes());
    transcript.extend_from_slice(pt_digest.as_slice());
    Ok(transcript)
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;

    use super::*;
    use crate::secret_seed::SecretSeed;
    use crate::xwing_keyring::{RetirePreviousOutcome, XWingKeySlot};
    use crate::xwing_keys::{XWingKeyId, XWingKeyPair};

    #[test]
    fn build_hpke_info_matches_normative_v1_layout() -> Result<(), Box<dyn core::error::Error>> {
        let mut raw_seed = [0x77u8; 32];
        let seed = SecretSeed::from_bytes(&mut raw_seed)?;
        let kp = XWingKeyPair::from_seed(XWingKeyPurpose::PushTeaser, seed)?;
        let info = build_hpke_info(XWingKeyPurpose::PushTeaser, kp.public_key().key_hash());
        assert_eq!(&info[..18], b"selo.hpke.info.v1\0");
        assert_eq!(info[18], 0x02);
        assert_eq!(&info[19..], kp.public_key().key_hash());
        Ok(())
    }

    #[test]
    fn drop_glue_invariants_for_secret_and_copy_types() {
        assert!(core::mem::needs_drop::<XWingKeyPair>());
        assert!(core::mem::needs_drop::<XWingKeySlot>());
        assert!(core::mem::needs_drop::<XWingEncryptionKeyring>());
        assert!(core::mem::needs_drop::<OpenedRelayEnvelope>());
        assert!(core::mem::needs_drop::<OpenedPushTeaser>());
        assert!(core::mem::needs_drop::<SecretSeed>());
        assert!(!core::mem::needs_drop::<XWingKeyId>());
        assert!(!core::mem::needs_drop::<XWingKeyPurpose>());
        assert!(!core::mem::needs_drop::<DecryptionKeySlot>());
        assert!(!core::mem::needs_drop::<RetirePreviousOutcome>());
    }
}
