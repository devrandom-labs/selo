//! One largest-size command the deployment's controller seals to its phone, and the phone's
//! keys that open it.

use std::convert::Infallible;

use selo_bombay::{MailboxEnqueue, RelayQueuedItem};
use selo_core::{
    CommandSaid, EnvelopeContext, EnvelopeSaid, HIGH_ASSURANCE_MAX_FRAME_BYTES,
    MIN_SEALED_WIRE_BYTES, SecretSeed, SenderAid, SenderAuthority, SenderSigningSlot, TryCryptoRng,
    TryRng, WakeClass, XWingEncryptionKeyring, XWingKeyPair, XWingKeyPurpose, open_relay,
    seal_relay,
};

use super::{Deployment, Fallible};

const PHONE_RELAY_KEY_SEED: u8 = 0x73;
const ENVELOPE_SAID: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB";

/// A deterministic stand-in for the sender's random source, so a sealed frame is the same on
/// every run.
struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    fn from_tag(tag: &[u8]) -> Self {
        let state = tag.iter().fold(0x9E37_79B9_7F4A_7C15_u64, |state, byte| {
            state.rotate_left(7) ^ u64::from(*byte).wrapping_mul(0xBF58_476D_1CE4_E5B9)
        });
        Self { state }
    }

    fn next_word(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mixed = (self.state ^ (self.state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^ (mixed >> 31)
    }

    fn fill(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let word = self.next_word().to_le_bytes();
            chunk
                .iter_mut()
                .zip(word)
                .for_each(|(slot, byte)| *slot = byte);
        }
    }
}

impl TryRng for DeterministicRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut word = [0_u8; 4];
        self.fill(&mut word);
        Ok(u32::from_le_bytes(word))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next_word())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for DeterministicRng {}

/// A command sealed by the controller for its phone, sized so the sealed frame is exactly
/// `HIGH_ASSURANCE_MAX_FRAME_BYTES`.
pub(crate) struct SealedCommand {
    /// The enqueue call that offers the sealed command to the phone's mailbox.
    pub(crate) enqueue: MailboxEnqueue,
    /// What the controller sealed.
    pub(crate) plaintext: Vec<u8>,
    phone_keys: XWingEncryptionKeyring,
}

impl SealedCommand {
    /// Seal the largest command the relay carries, signed with the controller's current key.
    pub(crate) fn seal(deployment: &Deployment) -> Fallible<Self> {
        let mut seed = [PHONE_RELAY_KEY_SEED; 32];
        let phone_keys = XWingEncryptionKeyring::new(XWingKeyPair::from_seed(
            XWingKeyPurpose::RelayEnvelope,
            SecretSeed::from_bytes(&mut seed)?,
        )?);
        let plaintext = vec![b'C'; HIGH_ASSURANCE_MAX_FRAME_BYTES - MIN_SEALED_WIRE_BYTES];
        let sender_aid = SenderAid::from(deployment.controller().clone());
        let recipient_node = deployment.phone().clone();
        let command_said = CommandSaid::derive(&sender_aid, &recipient_node, &plaintext)?;
        let context = EnvelopeContext::new(
            sender_aid.clone(),
            recipient_node.clone(),
            command_said.clone(),
            WakeClass::UserActionRequired,
        );
        let custody = Deployment::controller_custody()?;
        let sealed_envelope = seal_relay(
            &context,
            phone_keys.active_public_key(),
            &SenderSigningSlot::from_verified_kel(&custody, deployment.controller_kel())?,
            &plaintext,
            &mut DeterministicRng::from_tag(b"selo.bombay.loopback.sealed-command"),
        )?;
        Ok(Self {
            enqueue: MailboxEnqueue {
                envelope_said: EnvelopeSaid::parse(ENVELOPE_SAID)?,
                recipient_node,
                sender_aid,
                command_said,
                wake_class: WakeClass::UserActionRequired,
                sealed_envelope,
                collapse_key: None,
                push_teaser: None,
            },
            plaintext,
            phone_keys,
        })
    }

    /// Open `item` as the phone does: under the context the relay handed on, against the
    /// controller's verified log.
    pub(crate) fn opened_by_the_phone(
        &self,
        deployment: &Deployment,
        item: &RelayQueuedItem,
    ) -> Fallible<Vec<u8>> {
        let opened = open_relay(
            &item.context(deployment.phone()),
            &self.phone_keys,
            SenderAuthority::from(deployment.controller_kel()),
            &item.sealed_envelope,
        )?;
        Ok(opened.plaintext().to_vec())
    }
}
