//! How a device's mailbox divides the sealed bytes it holds among those who send to it.
//!
//! A mailbox has three slices, one for each [`MailboxSenderClass`]. Bytes are charged to the
//! slice of the class an envelope was sent as, so a slice that fills never takes room from
//! another. Within the two slices that many senders share, each sender also has a cap of
//! its own, so one sender never takes the whole slice from the others.

const KIBIBYTE: u32 = 1024;
const MEBIBYTE: u32 = 1024 * KIBIBYTE;

/// What a sender is to the owner of the mailbox it sends to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailboxSenderClass {
    /// The controller that owns the mailbox's device.
    OwnerController,
    /// A sender on the allowlist the owner's root keys signed.
    TrustedAllowlisted,
    /// Any other sender.
    OpenExternal,
}

/// The sealed bytes one device's mailbox holds for each class of sender, and for one sender
/// of a class that many senders share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxQuotaPolicy {
    /// The bytes reserved for the owner's own controller.
    pub owner_reserved_bytes: u32,
    /// The bytes reserved for the senders on the owner's allowlist, together.
    pub trusted_reserved_bytes: u32,
    /// The bytes one sender on the allowlist may hold of the trusted slice.
    pub trusted_per_sender_cap_bytes: u32,
    /// The bytes every other sender shares.
    pub open_external_bytes: u32,
    /// The bytes one other sender may hold of the open slice.
    pub open_per_sender_cap_bytes: u32,
}

impl Default for MailboxQuotaPolicy {
    /// A 10 MiB mailbox: 2 MiB for the owner, 4 MiB for the allowlist at no more than 1 MiB
    /// a sender, and 4 MiB for everyone else at no more than 256 KiB a sender.
    fn default() -> Self {
        Self {
            owner_reserved_bytes: 2 * MEBIBYTE,
            trusted_reserved_bytes: 4 * MEBIBYTE,
            trusted_per_sender_cap_bytes: MEBIBYTE,
            open_external_bytes: 4 * MEBIBYTE,
            open_per_sender_cap_bytes: 256 * KIBIBYTE,
        }
    }
}

/// Why a mailbox has no room for an envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MailboxQuotaRefusal {
    /// The envelope does not fit what is left of the owner slice.
    #[error("the envelope does not fit the {budget_bytes}-byte owner slice")]
    OwnerSliceFull {
        /// The owner slice's budget.
        budget_bytes: u32,
    },
    /// The envelope does not fit what is left of the trusted slice.
    #[error("the envelope does not fit the {budget_bytes}-byte trusted slice")]
    TrustedSliceFull {
        /// The trusted slice's budget.
        budget_bytes: u32,
    },
    /// The envelope takes its sender past what one sender may hold of the trusted slice.
    #[error("the envelope takes its sender past the {cap_bytes} bytes one trusted sender holds")]
    TrustedSenderCapReached {
        /// What one sender may hold of the trusted slice.
        cap_bytes: u32,
    },
    /// The envelope does not fit what is left of the open slice.
    #[error("the envelope does not fit the {budget_bytes}-byte open slice")]
    OpenSliceFull {
        /// The open slice's budget.
        budget_bytes: u32,
    },
    /// The envelope takes its sender past what one sender may hold of the open slice.
    #[error("the envelope takes its sender past the {cap_bytes} bytes one open sender holds")]
    OpenSenderCapReached {
        /// What one sender may hold of the open slice.
        cap_bytes: u32,
    },
}

/// A mailbox counts fewer held bytes than an envelope it queues has.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error(
    "a mailbox queues an envelope its counts of {slice_bytes} slice bytes and {sender_bytes} \
     sender bytes do not include"
)]
pub struct MailboxUsageUndercounted {
    /// The bytes the mailbox counts for the envelope's slice.
    pub slice_bytes: u32,
    /// The bytes the mailbox counts for the envelope's sender within that slice.
    pub sender_bytes: u32,
}

/// The sealed bytes one slice of a mailbox holds, and how many of them one sender queued.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SliceUsage {
    /// The bytes the slice holds, from every sender of its class.
    pub slice_bytes: u32,
    /// The bytes of them that one sender queued.
    pub sender_bytes: u32,
}

impl SliceUsage {
    /// This usage without an acknowledged envelope of `sealed_bytes`.
    ///
    /// # Errors
    /// Returns [`MailboxUsageUndercounted`] when either count is of fewer bytes than the
    /// envelope has.
    pub fn released(self, sealed_bytes: usize) -> Result<Self, MailboxUsageUndercounted> {
        u32::try_from(sealed_bytes)
            .ok()
            .and_then(|fewer| {
                Some(Self {
                    slice_bytes: self.slice_bytes.checked_sub(fewer)?,
                    sender_bytes: self.sender_bytes.checked_sub(fewer)?,
                })
            })
            .ok_or(MailboxUsageUndercounted {
                slice_bytes: self.slice_bytes,
                sender_bytes: self.sender_bytes,
            })
    }
}

/// The two bounds an envelope of one class is admitted under, and the refusal past each.
struct ClassBounds {
    sender_cap_bytes: u32,
    past_sender_cap: MailboxQuotaRefusal,
    slice_budget_bytes: u32,
    past_slice_budget: MailboxQuotaRefusal,
}

impl MailboxQuotaPolicy {
    /// `held` with an envelope of `sealed_bytes`, sent as `class`, charged to it.
    ///
    /// The sender's own cap is judged before the slice's budget, so a sender past its cap is
    /// told so whether or not the slice has room. A total too large to count is past every
    /// bound.
    ///
    /// # Errors
    /// Returns the [`MailboxQuotaRefusal`] of the first bound the envelope does not fit.
    pub fn charged(
        &self,
        class: MailboxSenderClass,
        held: SliceUsage,
        sealed_bytes: usize,
    ) -> Result<SliceUsage, MailboxQuotaRefusal> {
        let bounds = self.bounds(class);
        let more = u32::try_from(sealed_bytes).ok();
        let within = |held_bytes: u32, bound_bytes: u32| {
            more.and_then(|more| held_bytes.checked_add(more))
                .filter(|total| *total <= bound_bytes)
        };
        let sender_bytes =
            within(held.sender_bytes, bounds.sender_cap_bytes).ok_or(bounds.past_sender_cap)?;
        let slice_bytes =
            within(held.slice_bytes, bounds.slice_budget_bytes).ok_or(bounds.past_slice_budget)?;
        Ok(SliceUsage {
            slice_bytes,
            sender_bytes,
        })
    }

    const fn bounds(&self, class: MailboxSenderClass) -> ClassBounds {
        match class {
            // The owner slice has one sender, which may fill it.
            MailboxSenderClass::OwnerController => ClassBounds {
                sender_cap_bytes: self.owner_reserved_bytes,
                past_sender_cap: MailboxQuotaRefusal::OwnerSliceFull {
                    budget_bytes: self.owner_reserved_bytes,
                },
                slice_budget_bytes: self.owner_reserved_bytes,
                past_slice_budget: MailboxQuotaRefusal::OwnerSliceFull {
                    budget_bytes: self.owner_reserved_bytes,
                },
            },
            MailboxSenderClass::TrustedAllowlisted => ClassBounds {
                sender_cap_bytes: self.trusted_per_sender_cap_bytes,
                past_sender_cap: MailboxQuotaRefusal::TrustedSenderCapReached {
                    cap_bytes: self.trusted_per_sender_cap_bytes,
                },
                slice_budget_bytes: self.trusted_reserved_bytes,
                past_slice_budget: MailboxQuotaRefusal::TrustedSliceFull {
                    budget_bytes: self.trusted_reserved_bytes,
                },
            },
            MailboxSenderClass::OpenExternal => ClassBounds {
                sender_cap_bytes: self.open_per_sender_cap_bytes,
                past_sender_cap: MailboxQuotaRefusal::OpenSenderCapReached {
                    cap_bytes: self.open_per_sender_cap_bytes,
                },
                slice_budget_bytes: self.open_external_bytes,
                past_slice_budget: MailboxQuotaRefusal::OpenSliceFull {
                    budget_bytes: self.open_external_bytes,
                },
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MailboxQuotaPolicy, MailboxQuotaRefusal, MailboxSenderClass, MailboxUsageUndercounted,
        SliceUsage,
    };

    /// A policy whose five bounds are all different, so a refusal names the bound it met.
    const POLICY: MailboxQuotaPolicy = MailboxQuotaPolicy {
        owner_reserved_bytes: 1_000,
        trusted_reserved_bytes: 700,
        trusted_per_sender_cap_bytes: 300,
        open_external_bytes: 500,
        open_per_sender_cap_bytes: 200,
    };

    const fn usage(slice_bytes: u32, sender_bytes: u32) -> SliceUsage {
        SliceUsage {
            slice_bytes,
            sender_bytes,
        }
    }

    #[test]
    fn default_mailbox_is_ten_mebibytes_in_three_slices_with_two_sender_caps() {
        let policy = MailboxQuotaPolicy::default();

        assert_eq!(
            policy,
            MailboxQuotaPolicy {
                owner_reserved_bytes: 2_097_152,
                trusted_reserved_bytes: 4_194_304,
                trusted_per_sender_cap_bytes: 1_048_576,
                open_external_bytes: 4_194_304,
                open_per_sender_cap_bytes: 262_144,
            }
        );
        assert_eq!(
            u64::from(policy.owner_reserved_bytes)
                + u64::from(policy.trusted_reserved_bytes)
                + u64::from(policy.open_external_bytes),
            10 * 1024 * 1024
        );
    }

    #[test]
    fn envelope_is_charged_to_its_slice_and_to_its_sender() {
        assert_eq!(
            POLICY.charged(MailboxSenderClass::TrustedAllowlisted, usage(400, 100), 200),
            Ok(usage(600, 300))
        );
    }

    #[test]
    fn each_slice_holds_exactly_its_budget_and_refuses_one_byte_more() {
        let filling = [
            (MailboxSenderClass::OwnerController, usage(900, 900)),
            (MailboxSenderClass::TrustedAllowlisted, usage(600, 200)),
            (MailboxSenderClass::OpenExternal, usage(400, 100)),
        ];
        let full = [usage(1_000, 1_000), usage(700, 300), usage(500, 200)];
        let past = [
            MailboxQuotaRefusal::OwnerSliceFull {
                budget_bytes: 1_000,
            },
            MailboxQuotaRefusal::TrustedSenderCapReached { cap_bytes: 300 },
            MailboxQuotaRefusal::OpenSenderCapReached { cap_bytes: 200 },
        ];

        for (((class, held), full), past) in filling.into_iter().zip(full).zip(past) {
            assert_eq!(POLICY.charged(class, held, 100), Ok(full));
            assert_eq!(POLICY.charged(class, held, 101), Err(past));
        }
    }

    #[test]
    fn sender_under_its_cap_is_refused_by_a_full_slice() {
        assert_eq!(
            POLICY.charged(MailboxSenderClass::TrustedAllowlisted, usage(650, 0), 51),
            Err(MailboxQuotaRefusal::TrustedSliceFull { budget_bytes: 700 })
        );
        assert_eq!(
            POLICY.charged(MailboxSenderClass::OpenExternal, usage(450, 0), 51),
            Err(MailboxQuotaRefusal::OpenSliceFull { budget_bytes: 500 })
        );
    }

    #[test]
    fn sender_past_its_cap_is_told_so_even_when_the_slice_is_full_as_well() {
        assert_eq!(
            POLICY.charged(MailboxSenderClass::TrustedAllowlisted, usage(700, 300), 1),
            Err(MailboxQuotaRefusal::TrustedSenderCapReached { cap_bytes: 300 })
        );
        assert_eq!(
            POLICY.charged(MailboxSenderClass::OpenExternal, usage(500, 200), 1),
            Err(MailboxQuotaRefusal::OpenSenderCapReached { cap_bytes: 200 })
        );
    }

    #[test]
    fn total_too_large_to_count_is_past_every_bound() {
        let unbounded = MailboxQuotaPolicy {
            owner_reserved_bytes: u32::MAX,
            trusted_reserved_bytes: u32::MAX,
            trusted_per_sender_cap_bytes: u32::MAX,
            open_external_bytes: u32::MAX,
            open_per_sender_cap_bytes: u32::MAX,
        };
        let nearly_all = usage(u32::MAX - 1, 0);

        assert_eq!(
            unbounded.charged(MailboxSenderClass::OwnerController, nearly_all, 1),
            Ok(usage(u32::MAX, 1))
        );
        assert_eq!(
            unbounded.charged(MailboxSenderClass::OwnerController, nearly_all, 2),
            Err(MailboxQuotaRefusal::OwnerSliceFull {
                budget_bytes: u32::MAX
            })
        );
        assert_eq!(
            unbounded.charged(MailboxSenderClass::OpenExternal, usage(0, u32::MAX - 1), 2),
            Err(MailboxQuotaRefusal::OpenSenderCapReached {
                cap_bytes: u32::MAX
            })
        );
        if let Ok(over_u32) = usize::try_from(u64::from(u32::MAX) + 1) {
            assert_eq!(
                unbounded.charged(
                    MailboxSenderClass::TrustedAllowlisted,
                    usage(0, 0),
                    over_u32
                ),
                Err(MailboxQuotaRefusal::TrustedSenderCapReached {
                    cap_bytes: u32::MAX
                })
            );
        }
    }

    #[test]
    fn released_envelope_returns_its_bytes_to_the_slice_and_to_the_sender() {
        assert_eq!(usage(600, 300).released(200), Ok(usage(400, 100)));
        assert_eq!(usage(200, 200).released(200), Ok(usage(0, 0)));
    }

    #[test]
    fn usage_that_counts_fewer_bytes_than_the_envelope_has_cannot_release_it() {
        let undercounted = |slice_bytes, sender_bytes| {
            Err(MailboxUsageUndercounted {
                slice_bytes,
                sender_bytes,
            })
        };

        assert_eq!(usage(199, 300).released(200), undercounted(199, 300));
        assert_eq!(usage(300, 199).released(200), undercounted(300, 199));
        if let Ok(over_u32) = usize::try_from(u64::from(u32::MAX) + 1) {
            assert_eq!(
                usage(u32::MAX, u32::MAX).released(over_u32),
                undercounted(u32::MAX, u32::MAX)
            );
        }
    }
}
