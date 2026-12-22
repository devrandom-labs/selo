//! The time a store is told, never the time a store reads.

use std::time::Duration;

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
    use std::time::Duration;

    use super::StoreInstant;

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
