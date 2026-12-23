//! Distinct, well-formed identifiers and frames for the scenarios of a law.

use bytes::Bytes;
use selo_bombay::MailboxEnqueue;
use selo_core::{
    CesrFrame, CommandSaid, ControllerAid, DeviceNodeAid, EnvelopeSaid, EventSaid,
    SealedRelayEnvelope, SenderAid, WakeClass,
};

use crate::settlement::ConformanceError;

/// The 40 characters that complete a 44-character digest after its code, family and tag.
const DIGEST_TAIL: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// The bytes of every sample frame.
const FRAME_BYTES: usize = 8;

/// The bytes of every sample sealed envelope.
pub(crate) const ENVELOPE_BYTES: usize = 60_000;

/// The outer header of a sealed relay envelope: its wire version and its purpose.
const SEALED_ENVELOPE_HEADER: [u8; 2] = [0x01, 0x01];

/// The controller a sample envelope is sent by unless its law names another.
const SENDER: u8 = 90;

fn digest_qb64(family: char, tag: u8) -> String {
    format!("E{family}{:02}{DIGEST_TAIL}", tag % 100)
}

/// The controller numbered `tag`; tags below 100 name distinct controllers.
///
/// # Errors
/// Returns [`ConformanceError::Sample`] if the identifier is not well formed.
pub fn controller(tag: u8) -> Result<ControllerAid, ConformanceError> {
    Ok(ControllerAid::parse(&digest_qb64('A', tag))?)
}

/// The event SAID numbered `tag`; tags below 100 name distinct events.
///
/// # Errors
/// Returns [`ConformanceError::Sample`] if the SAID is not well formed.
pub fn event_said(tag: u8) -> Result<EventSaid, ConformanceError> {
    Ok(EventSaid::parse(&digest_qb64('B', tag))?)
}

/// A frame filled with `fill`; frames of different fills differ.
///
/// # Errors
/// Returns [`ConformanceError::SampleFrame`] if the frame is refused.
pub fn frame(fill: u8) -> Result<CesrFrame, ConformanceError> {
    Ok(CesrFrame::new(Bytes::from(vec![fill; FRAME_BYTES]))?)
}

/// The device numbered `tag`; tags below 100 name distinct devices.
///
/// # Errors
/// Returns [`ConformanceError::Sample`] if the identifier is not well formed.
pub fn device(tag: u8) -> Result<DeviceNodeAid, ConformanceError> {
    Ok(DeviceNodeAid::parse(&digest_qb64('C', tag))?)
}

/// A sealed envelope of [`ENVELOPE_BYTES`] bytes filled with `fill` after its header.
fn sealed_envelope(fill: u8) -> Result<SealedRelayEnvelope, ConformanceError> {
    let wire: Vec<u8> = SEALED_ENVELOPE_HEADER
        .into_iter()
        .chain(std::iter::repeat(fill))
        .take(ENVELOPE_BYTES)
        .collect();
    Ok(SealedRelayEnvelope::from_bytes(Bytes::from(wire))?)
}

/// The envelope numbered `said`, sealed to the device numbered `recipient`; envelopes of
/// different numbers differ in their SAID, their command and their sealed bytes.
///
/// # Errors
/// Returns [`ConformanceError::Sample`] or [`ConformanceError::SampleEnvelope`] if a part
/// of the envelope is not well formed.
pub fn mailbox_envelope(recipient: u8, said: u8) -> Result<MailboxEnqueue, ConformanceError> {
    mailbox_envelope_from(SENDER, recipient, said)
}

/// The envelope numbered `said`, sealed to the device numbered `recipient` and sent by the
/// controller numbered `sender`.
///
/// # Errors
/// Returns [`ConformanceError::Sample`] or [`ConformanceError::SampleEnvelope`] if a part
/// of the envelope is not well formed.
pub fn mailbox_envelope_from(
    sender: u8,
    recipient: u8,
    said: u8,
) -> Result<MailboxEnqueue, ConformanceError> {
    Ok(MailboxEnqueue {
        envelope_said: EnvelopeSaid::parse(&digest_qb64('D', said))?,
        recipient_node: device(recipient)?,
        sender_aid: SenderAid::from(controller(sender)?),
        command_said: CommandSaid::parse(&digest_qb64('F', said))?,
        wake_class: WakeClass::UserActionRequired,
        sealed_envelope: sealed_envelope(said)?,
        collapse_key: None,
        push_teaser: None,
    })
}
