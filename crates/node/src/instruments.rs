//! What a node reports about itself: each event is logged, and counted by a meter of the
//! global provider, which exports nothing until an OTLP collector is configured.
//!
//! The events are rare, so each instrument is looked up when it is used. One looked up before
//! the provider is installed would count for nothing.

use std::error::Error;
use std::iter::successors;

use opentelemetry::metrics::Counter;
use opentelemetry::trace::{Span as _, Status, Tracer as _};
use opentelemetry::{KeyValue, global};
use selo_actors::StoreFault;

use crate::kms_custody::{KmsCustodyError, KmsCustodyStanding};

const SCOPE: &str = "selo-node";

/// A change in the node's serving life.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ServingChange {
    /// The node announced that it serves.
    Announced,
    /// The node withdrew that for good, to stop.
    Retired,
}

impl ServingChange {
    const fn label(self) -> &'static str {
        match self {
            Self::Announced => "announced",
            Self::Retired => "retired",
        }
    }
}

const fn standing_label(standing: KmsCustodyStanding) -> &'static str {
    match standing {
        KmsCustodyStanding::Healthy => "healthy",
        KmsCustodyStanding::Degraded => "degraded",
    }
}

fn as_error(fault: &(impl Error + 'static)) -> &(dyn std::error::Error + 'static) {
    fault
}

/// What `fault` says, followed by what each of its causes says: a store fault names its cause
/// only as its source.
fn with_causes(fault: &StoreFault) -> String {
    successors(Some(as_error(fault)), |fault| (*fault).source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}

fn counter(name: &'static str) -> Counter<u64> {
    global::meter(SCOPE).u64_counter(name).build()
}

/// The node serving as `roles` went through `change`.
pub(crate) fn serving_changed(roles: &'static str, change: ServingChange) {
    let change = change.label();
    tracing::info!(roles, change, "the node's readiness changed");
    counter("selo.node.readiness.transitions").add(
        1,
        &[
            KeyValue::new("roles", roles),
            KeyValue::new("change", change),
        ],
    );
    let mut span = global::tracer(SCOPE).start("selo.node.readiness.transition");
    span.set_attribute(KeyValue::new("roles", roles));
    span.set_attribute(KeyValue::new("change", change));
    span.end();
}

/// A check found the witness key custody `standing`, another standing than before, because of
/// `fault` if it cannot sign.
pub(crate) fn custody_standing_changed(standing: KmsCustodyStanding, fault: Option<&StoreFault>) {
    let label = standing_label(standing);
    match standing {
        KmsCustodyStanding::Healthy => custody_recovered(),
        KmsCustodyStanding::Degraded => custody_lost(fault),
    }
    counter("selo.custody.standing.transitions").add(1, &[KeyValue::new("standing", label)]);
    let mut span = global::tracer(SCOPE).start("selo.custody.standing.transition");
    span.set_attribute(KeyValue::new("standing", label));
    if let Some(fault) = fault {
        span.set_status(Status::error(with_causes(fault)));
    }
    span.end();
}

fn custody_recovered() {
    tracing::info!("the witness key custody can sign");
}

fn custody_lost(fault: Option<&StoreFault>) {
    tracing::warn!(
        error = fault.map(as_error),
        "the witness key custody cannot sign"
    );
}

/// A signature asked of the key custody of the kind `custody` failed with `fault`.
pub(crate) fn signature_failed(custody: &'static str, fault: &KmsCustodyError) {
    tracing::warn!(
        custody,
        error = as_error(fault),
        "the witness key custody did not sign"
    );
    counter("selo.custody.signature.faults").add(1, &[KeyValue::new("custody", custody)]);
}

/// An escrow sweep ended, having evicted `evicted` expired events.
pub(crate) fn escrow_swept(evicted: u64) {
    tracing::debug!(evicted, "an escrow sweep completed");
    counter("selo.escrow.sweeps").add(1, &[KeyValue::new("outcome", "completed")]);
    counter("selo.escrow.evicted").add(evicted, &[]);
}

/// An escrow sweep failed; `fault` is the escrow's own error, or `None` if the clock did not
/// read and the escrow was never asked.
pub(crate) fn escrow_sweep_failed(fault: Option<&StoreFault>) {
    tracing::warn!(error = fault.map(as_error), "an escrow sweep failed");
    counter("selo.escrow.sweeps").add(1, &[KeyValue::new("outcome", "failed")]);
}
