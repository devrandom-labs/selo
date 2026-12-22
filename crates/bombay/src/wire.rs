//! Bounds every Selo mesh contract value obeys so a call or reply always fits
//! [`HIGH_ASSURANCE_MESH_WIRE_LIMITS`](bombay::remote::HIGH_ASSURANCE_MESH_WIRE_LIMITS).

use std::num::{NonZeroU16, NonZeroU64};

use selo_core::CesrFrame;
use serde::{Deserialize, Deserializer, Serialize, de};

/// Most frames one batch may carry.
pub const MAX_FRAME_BATCH_ITEMS: usize = 64;

/// Most frame bytes one batch may carry: one maximum-size frame and half of another.
///
/// The bound is what the mesh delivers promptly, not what its wire limit admits. Under
/// `Network::with_high_assurance_buffers` a link batch holds 65,535 bytes and
/// `bombay-rs 0.20.0` queues five of them per link (devrandom-labs/bombay#1009). Measured
/// over loopback mTLS:
///
/// - a message that fits four batches (262,140 bytes) is delivered and its query completes;
/// - a reply that needs the fifth is delivered, but a read-only query for it completes only
///   when the caller's timeout expires (259,750 frame bytes answered in 8 ms, 260,000 took
///   the whole timeout);
/// - a message that needs a sixth is dropped (320,072 frame bytes arrived, 330,072 never did).
///
/// Three quarters of the four prompt batches go to frames. The remaining 65,532 bytes carry
/// the per-item metadata, the envelope header, and the proof.
pub const MAX_FRAME_BATCH_BYTES: usize = 196_608;

/// Most key events one KEL range query may ask for.
pub const MAX_KEL_RANGE_EVENTS: u16 = 64;

/// Most queued envelopes one mailbox fetch may ask for.
pub const MAX_MAILBOX_FETCH_ITEMS: u16 = 64;

/// A contract value exceeded its wire bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum WireBoundError {
    /// A batch holds more items than [`MAX_FRAME_BATCH_ITEMS`].
    #[error("batch holds {len} items, above the {MAX_FRAME_BATCH_ITEMS}-item bound")]
    BatchItems {
        /// Number of items offered.
        len: usize,
    },
    /// A batch carries more frame bytes than [`MAX_FRAME_BATCH_BYTES`].
    #[error("batch carries more than {MAX_FRAME_BATCH_BYTES} frame bytes")]
    BatchBytes,
    /// A requested item limit is zero or above its maximum.
    #[error("limit {requested} is outside 1..={max}")]
    Limit {
        /// Limit the caller asked for.
        requested: u16,
        /// Largest limit the contract admits.
        max: u16,
    },
}

/// Check one batch against the shared item and byte budget.
pub(crate) fn check_batch_budget(
    items: usize,
    frame_sizes: impl Iterator<Item = usize>,
) -> Result<(), WireBoundError> {
    if items > MAX_FRAME_BATCH_ITEMS {
        return Err(WireBoundError::BatchItems { len: items });
    }
    frame_sizes
        .into_iter()
        .try_fold(0_usize, |total, size| {
            total
                .checked_add(size)
                .filter(|sum| *sum <= MAX_FRAME_BATCH_BYTES)
        })
        .map(|_total| ())
        .ok_or(WireBoundError::BatchBytes)
}

/// Frames returned together, bounded so the reply fits the high-assurance wire.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct FrameBatch {
    frames: Vec<CesrFrame>,
}

impl FrameBatch {
    /// Bound `frames` to [`MAX_FRAME_BATCH_ITEMS`] and [`MAX_FRAME_BATCH_BYTES`].
    ///
    /// # Errors
    /// Returns [`WireBoundError`] if either bound is exceeded.
    pub fn new(frames: Vec<CesrFrame>) -> Result<Self, WireBoundError> {
        check_batch_budget(
            frames.len(),
            frames.iter().map(|frame| frame.as_bytes().len()),
        )?;
        Ok(Self { frames })
    }

    /// Borrow the frames in order.
    #[must_use]
    pub fn frames(&self) -> &[CesrFrame] {
        &self.frames
    }

    /// Take the frames in order.
    #[must_use]
    pub fn into_frames(self) -> Vec<CesrFrame> {
        self.frames
    }
}

impl<'de> Deserialize<'de> for FrameBatch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<CesrFrame>::deserialize(deserializer)
            .and_then(|frames| Self::new(frames).map_err(de::Error::custom))
    }
}

macro_rules! item_limit {
    ($(#[$doc:meta])* $name:ident, $max:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
        #[serde(try_from = "u16", into = "u16")]
        pub struct $name(NonZeroU16);

        impl $name {
            /// Admit `requested` when it lies in `1..=` the contract maximum.
            ///
            /// # Errors
            /// Returns [`WireBoundError::Limit`] for zero or an above-maximum limit.
            pub fn new(requested: u16) -> Result<Self, WireBoundError> {
                NonZeroU16::new(requested)
                    .filter(|limit| limit.get() <= $max)
                    .map(Self)
                    .ok_or(WireBoundError::Limit {
                        requested,
                        max: $max,
                    })
            }

            /// The admitted limit.
            #[must_use]
            pub const fn get(self) -> u16 {
                self.0.get()
            }
        }

        impl TryFrom<u16> for $name {
            type Error = WireBoundError;

            fn try_from(requested: u16) -> Result<Self, Self::Error> {
                Self::new(requested)
            }
        }

        impl From<$name> for u16 {
            fn from(limit: $name) -> Self {
                limit.get()
            }
        }
    };
}

item_limit!(
    /// How many key events a KEL range query asks for (`1..=`[`MAX_KEL_RANGE_EVENTS`]).
    KelRangeLimit,
    MAX_KEL_RANGE_EVENTS
);

item_limit!(
    /// How many queued envelopes a mailbox fetch asks for (`1..=`[`MAX_MAILBOX_FETCH_ITEMS`]).
    MailboxFetchLimit,
    MAX_MAILBOX_FETCH_ITEMS
);

/// Position of one queued envelope in a device's mailbox, counted from 1.
///
/// Zero is not a position: "before every queued envelope" is
/// [`MailboxCursor::Start`], so no receipt or queued item can name it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MailboxSeq(NonZeroU64);

impl MailboxSeq {
    /// Position of the first envelope a mailbox ever queues.
    pub const FIRST: Self = Self(NonZeroU64::MIN);

    /// Brand a mailbox position.
    #[must_use]
    pub const fn new(position: NonZeroU64) -> Self {
        Self(position)
    }

    /// The mailbox position.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0.get()
    }

    /// The position after this one, or `None` once positions are exhausted.
    #[must_use]
    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}

/// How far a device has already received its mailbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum MailboxCursor {
    /// Nothing is received yet.
    Start,
    /// Every envelope through this position is received.
    After(MailboxSeq),
}

impl MailboxCursor {
    /// Whether `seq` lies past this cursor.
    #[must_use]
    pub fn precedes(self, seq: MailboxSeq) -> bool {
        match self {
            Self::Start => true,
            Self::After(received) => received < seq,
        }
    }
}
