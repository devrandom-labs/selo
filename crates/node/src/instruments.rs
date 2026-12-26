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
    match standing {
        KmsCustodyStanding::Healthy => log_custody_healthy(),
        KmsCustodyStanding::Degraded => log_custody_degraded(fault),
    }
    record_custody_standing_telemetry(standing_label(standing), fault);
}

fn log_custody_healthy() {
    tracing::info!("the witness key custody can sign");
}

fn log_custody_degraded(fault: Option<&StoreFault>) {
    tracing::warn!(
        error = fault.map(as_error),
        "the witness key custody cannot sign"
    );
}

fn record_custody_standing_telemetry(label: &'static str, fault: Option<&StoreFault>) {
    counter("selo.custody.standing.transitions").add(1, &[KeyValue::new("standing", label)]);
    let mut span = global::tracer(SCOPE).start("selo.custody.standing.transition");
    span.set_attribute(KeyValue::new("standing", label));
    if let Some(fault) = fault {
        span.set_status(Status::error(with_causes(fault)));
    }
    span.end();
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

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    fn read_http_post_body(mut stream: std::net::TcpStream) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            let n = std::io::Read::read(&mut stream, &mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let body_offset = header_end + 4;
                let headers = String::from_utf8_lossy(&buf[..header_end]);
                let expected_len = headers
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if buf.len() >= body_offset + expected_len {
                    break;
                }
            }
        }
        let _ = std::io::Write::write_all(
            &mut stream,
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        buf
    }

    #[test]
    fn custody_standing_transitions_export_otlp_counter_and_span()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let server = std::thread::spawn(move || {
            for _req in 0..2 {
                if let Ok((stream, _peer)) = listener.accept() {
                    let _ = tx.send(read_http_post_body(stream));
                }
            }
        });
        let guard = crate::init_otlp_telemetry(&crate::OtlpTelemetryConfig {
            endpoint: format!("http://{addr}"),
            service_name: "instruments-unit".to_owned(),
            export_interval: std::time::Duration::from_secs(60),
            export_timeout: std::time::Duration::from_secs(5),
        })?;
        let fault = StoreFault::new(io::Error::other("sidecar disconnected"));
        custody_standing_changed(KmsCustodyStanding::Degraded, Some(&fault));
        custody_standing_changed(KmsCustodyStanding::Healthy, None);
        guard.shutdown()?;
        let first = rx.recv_timeout(std::time::Duration::from_secs(5))?;
        let second = rx.recv_timeout(std::time::Duration::from_secs(5))?;
        let _ = server.join();
        let combined = [first, second].concat();
        let metric_wire = b"\x21selo.custody.standing.transitions";
        assert!(
            combined
                .windows(metric_wire.len())
                .any(|w| w == metric_wire),
            "OTLP export must include selo.custody.standing.transitions metric"
        );
        let span_wire = b"\x20selo.custody.standing.transition";
        assert!(
            combined.windows(span_wire.len()).any(|w| w == span_wire),
            "OTLP export must include selo.custody.standing.transition span"
        );
        Ok(())
    }
}
