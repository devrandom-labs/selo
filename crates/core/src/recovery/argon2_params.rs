//! The validated Argon2id cost parameters a recovery kit is sealed under.

use argon2::Params;
use serde::{Deserialize, Deserializer, Serialize, de};

use crate::error::RecoveryError;

use super::{
    ARGON2_OUTPUT_BYTES, DEFAULT_ARGON2_ITERATIONS, DEFAULT_ARGON2_MEMORY_KIB,
    DEFAULT_ARGON2_PARALLELISM, MAX_ARGON2_ITERATIONS, MAX_ARGON2_MEMORY_KIB,
    MAX_ARGON2_PARALLELISM, MAX_ARGON2_WORK_FACTOR_KIB_ITERS, MIN_ARGON2_ITERATIONS,
    MIN_ARGON2_MEMORY_KIB, MIN_ARGON2_PARALLELISM,
};

/// Validated RFC 9106 Argon2id cost parameters with strict minimum security floors
/// and mobile/WASM denial-of-service ceilings.
///
/// Deserialization fails closed through [`Argon2Params::new`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Argon2Params {
    pub(super) memory_kib: u32,
    pub(super) iterations: u32,
    pub(super) parallelism: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Argon2ParamsWire {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

impl<'de> Deserialize<'de> for Argon2Params {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = Argon2ParamsWire::deserialize(deserializer)?;
        Self::new(wire.memory_kib, wire.iterations, wire.parallelism).map_err(de::Error::custom)
    }
}

impl Argon2Params {
    /// RFC 9106 §4 second recommended Argon2id profile (`64 MiB`, `t = 3`, `p = 4`).
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            memory_kib: DEFAULT_ARGON2_MEMORY_KIB,
            iterations: DEFAULT_ARGON2_ITERATIONS,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
        }
    }

    /// OWASP interactive floor for memory-constrained mobile or WASM environments
    /// (`19 MiB`, `t = 2`, `p = 1`).
    #[must_use]
    pub const fn constrained() -> Self {
        Self {
            memory_kib: MIN_ARGON2_MEMORY_KIB,
            iterations: MIN_ARGON2_ITERATIONS,
            parallelism: MIN_ARGON2_PARALLELISM,
        }
    }

    /// Construct validated Argon2id parameters enforcing RFC 9106 / OWASP floors,
    /// mobile/WASM ceilings, and combined work-factor limits.
    ///
    /// # Errors
    /// Returns [`RecoveryError::InvalidArgon2Params`] if any parameter or combined
    /// work factor falls outside safe bounds.
    pub fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self, RecoveryError> {
        let mem_ok = (MIN_ARGON2_MEMORY_KIB..=MAX_ARGON2_MEMORY_KIB).contains(&memory_kib);
        let iter_ok = (MIN_ARGON2_ITERATIONS..=MAX_ARGON2_ITERATIONS).contains(&iterations);
        let par_ok = (MIN_ARGON2_PARALLELISM..=MAX_ARGON2_PARALLELISM).contains(&parallelism);
        let lanes_ok = parallelism
            .checked_mul(8)
            .is_some_and(|min_mem| memory_kib >= min_mem);
        let work_ok = u64::from(memory_kib)
            .checked_mul(u64::from(iterations))
            .is_some_and(|work| work <= MAX_ARGON2_WORK_FACTOR_KIB_ITERS);

        if !mem_ok || !iter_ok || !par_ok || !lanes_ok || !work_ok {
            return Err(RecoveryError::InvalidArgon2Params);
        }

        let candidate = Self {
            memory_kib,
            iterations,
            parallelism,
        };
        let _ = candidate.to_argon2_params()?;
        Ok(candidate)
    }

    /// Memory cost in KiB.
    #[must_use]
    pub const fn memory_kib(&self) -> u32 {
        self.memory_kib
    }

    /// Time cost (number of Argon2id passes).
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Degree of lane parallelism.
    #[must_use]
    pub const fn parallelism(&self) -> u32 {
        self.parallelism
    }

    pub(super) fn to_argon2_params(self) -> Result<Params, RecoveryError> {
        Params::new(
            self.memory_kib,
            self.iterations,
            self.parallelism,
            Some(ARGON2_OUTPUT_BYTES),
        )
        .map_err(|reason| RecoveryError::Argon2 { reason })
    }

    #[cfg(test)]
    pub(super) const fn fast_test() -> Self {
        Self {
            memory_kib: 8,
            iterations: 1,
            parallelism: 1,
        }
    }
}
