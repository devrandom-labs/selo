//! The time a store is told, never the time a store reads.

use std::num::TryFromIntError;
use std::time::{Duration, SystemTime, SystemTimeError, UNIX_EPOCH};

/// Why a clock reading is not a time a store can be told.
#[derive(Debug, thiserror::Error)]
pub enum ClockFault {
    /// The clock reads a time before the Unix epoch.
    #[error("the clock reads a time before the Unix epoch")]
    BeforeEpoch(#[source] SystemTimeError),
    /// The clock reads more milliseconds after the Unix epoch than a reading holds.
    #[error("the clock reads a time too far after the Unix epoch")]
    PastRange(#[source] TryFromIntError),
}

/// The system clock's reading now.
///
/// # Errors
/// [`ClockFault`] when the system clock is set outside the times a reading holds.
pub fn system_clock() -> Result<StoreInstant, ClockFault> {
    StoreInstant::at(SystemTime::now())
}

/// A reading of the caller's clock, in milliseconds since the Unix epoch.
///
/// A store takes the time as part of an operation, so the same operations give the same
/// store on every backend and in every test.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct StoreInstant(u64);

impl StoreInstant {
    /// The reading `millis` milliseconds after the Unix epoch.
    #[must_use]
    pub const fn from_unix_millis(millis: u64) -> Self {
        Self(millis)
    }

    /// The reading of a clock showing `time`, to the millisecond below it.
    ///
    /// # Errors
    /// [`ClockFault`] when `time` is before the Unix epoch, or further after it than a
    /// reading holds.
    pub fn at(time: SystemTime) -> Result<Self, ClockFault> {
        let since_epoch = time
            .duration_since(UNIX_EPOCH)
            .map_err(ClockFault::BeforeEpoch)?;
        u64::try_from(since_epoch.as_millis())
            .map(Self)
            .map_err(ClockFault::PastRange)
    }

    /// Milliseconds since the Unix epoch.
    #[must_use]
    pub const fn unix_millis(self) -> u64 {
        self.0
    }

    /// How long after `earlier` this reading is, or `None` when it is before `earlier`.
    #[must_use]
    pub fn elapsed_since(self, earlier: Self) -> Option<Duration> {
        self.0.checked_sub(earlier.0).map(Duration::from_millis)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{ClockFault, StoreInstant, system_clock};

    type Failure = Box<dyn std::error::Error>;

    /// The time `after` past the Unix epoch.
    fn epoch_plus(after: Duration) -> Result<SystemTime, Failure> {
        UNIX_EPOCH
            .checked_add(after)
            .ok_or_else(|| "this platform's clock cannot show the time".into())
    }

    #[test]
    fn clock_reading_is_the_whole_milliseconds_since_the_epoch() -> Result<(), Failure> {
        let just_before_the_next_millisecond = Duration::new(1_700_000_000, 123_999_999);

        assert_eq!(StoreInstant::at(UNIX_EPOCH)?.unix_millis(), 0);
        assert_eq!(
            StoreInstant::at(epoch_plus(Duration::from_nanos(999_999))?)?.unix_millis(),
            0
        );
        assert_eq!(
            StoreInstant::at(epoch_plus(Duration::from_millis(1))?)?.unix_millis(),
            1
        );
        assert_eq!(
            StoreInstant::at(epoch_plus(just_before_the_next_millisecond)?)?.unix_millis(),
            1_700_000_000_123
        );
        Ok(())
    }

    #[test]
    fn clock_set_before_the_epoch_has_no_reading() -> Result<(), Failure> {
        let behind = Duration::from_nanos(1);
        let before = UNIX_EPOCH
            .checked_sub(behind)
            .ok_or("this platform's clock cannot show a time before the epoch")?;

        let fault = StoreInstant::at(before);

        assert!(
            matches!(&fault, Err(ClockFault::BeforeEpoch(by)) if by.duration() == behind),
            "a clock a nanosecond before the epoch read {fault:?}"
        );
        Ok(())
    }

    #[test]
    fn clock_reading_holds_up_to_the_last_millisecond_a_reading_counts() -> Result<(), Failure> {
        let last = Duration::from_millis(u64::MAX);
        let past_last = last
            .checked_add(Duration::from_millis(1))
            .ok_or("a duration holds one more millisecond")?;

        let too_many = u64::try_from(u128::MAX)
            .err()
            .ok_or("a reading holds fewer milliseconds than that")?;

        let at_last = StoreInstant::at(epoch_plus(last)?)?;
        let fault = StoreInstant::at(epoch_plus(past_last)?);

        assert_eq!(at_last.unix_millis(), u64::MAX);
        assert!(
            matches!(&fault, Err(ClockFault::PastRange(cause)) if *cause == too_many),
            "a clock one millisecond past the last reading read {fault:?}"
        );
        Ok(())
    }

    #[test]
    fn system_clock_reads_a_time_after_this_code_was_written() -> Result<(), Failure> {
        let written = StoreInstant::from_unix_millis(1_766_000_000_000);

        let now = system_clock()?;

        assert!(now > written, "the system clock read {now:?}");
        Ok(())
    }

    #[test]
    fn elapsed_is_the_difference_between_two_readings() {
        let earlier = StoreInstant::from_unix_millis(1_000);

        assert_eq!(
            StoreInstant::from_unix_millis(1_250).elapsed_since(earlier),
            Some(Duration::from_millis(250))
        );
        assert_eq!(earlier.elapsed_since(earlier), Some(Duration::ZERO));
        assert_eq!(
            StoreInstant::from_unix_millis(u64::MAX)
                .elapsed_since(StoreInstant::from_unix_millis(0)),
            Some(Duration::from_millis(u64::MAX))
        );
    }

    #[test]
    fn a_reading_before_the_earlier_one_has_no_elapsed_time() {
        let earlier = StoreInstant::from_unix_millis(1_000);

        assert_eq!(
            StoreInstant::from_unix_millis(999).elapsed_since(earlier),
            None
        );
        assert_eq!(
            StoreInstant::from_unix_millis(0)
                .elapsed_since(StoreInstant::from_unix_millis(u64::MAX)),
            None
        );
    }

    #[test]
    fn a_reading_reports_the_milliseconds_it_was_made_from() {
        assert_eq!(StoreInstant::from_unix_millis(0).unix_millis(), 0);
        assert_eq!(
            StoreInstant::from_unix_millis(u64::MAX).unix_millis(),
            u64::MAX
        );
    }
}
