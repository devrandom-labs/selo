//! Outbound OpenTelemetry export of the node's metrics and traces over OTLP/HTTP with
//! protobuf bodies.
//!
//! TLS to the collector runs on the *ring* provider of `rustls`, which this function installs
//! as the process default when none is installed yet.

use std::str::FromStr;
use std::time::Duration;

use opentelemetry::global;
use opentelemetry_otlp::{
    ExporterBuildError, MetricExporter, Protocol, SpanExporter, WithExportConfig,
};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::OTelSdkError;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::trace::SdkTracerProvider;
use reqwest::Url;

const TRACES_PATH: &str = "/v1/traces";
const METRICS_PATH: &str = "/v1/metrics";

/// Where and how often a node exports its telemetry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OtlpTelemetryConfig {
    /// Base URL of the collector.
    pub endpoint: String,
    /// Service name every metric and span is reported under.
    pub service_name: String,
    /// Time between two exports of the metrics.
    pub export_interval: Duration,
    /// Longest one export may take.
    pub export_timeout: Duration,
}

/// Why the URL of a collector or service endpoint is refused.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum EndpointUrlError {
    /// The URL does not parse.
    #[error("the endpoint URL does not parse")]
    Unparsable(#[source] <Url as FromStr>::Err),
    /// The URL is not an `http` or `https` URL.
    #[error("the endpoint URL has scheme `{scheme}`, not http or https")]
    Scheme {
        /// The URL's scheme.
        scheme: String,
    },
    /// The URL names no host.
    #[error("the endpoint URL names no host")]
    NoHost,
}

/// Why telemetry export did not start, or did not stop cleanly.
#[derive(Debug, thiserror::Error)]
pub enum OtlpTelemetryError {
    /// The collector URL is refused.
    #[error("the OTLP collector URL is refused")]
    Endpoint(#[from] EndpointUrlError),
    /// An exporter was not built.
    #[error("an OTLP exporter was not built")]
    Exporter(#[from] ExporterBuildError),
    /// A provider did not flush what it held.
    #[error("a telemetry provider did not flush")]
    Flush(#[from] OTelSdkError),
    /// Neither provider flushed what it held.
    #[error("neither telemetry provider flushed")]
    NeitherFlushed {
        /// Why the traces did not flush.
        #[source]
        traces: OTelSdkError,
        /// Why the metrics did not flush.
        metrics: OTelSdkError,
    },
    /// This build does not export telemetry. A build that exports it never returns this; it
    /// stays so that callers matching on it keep their meaning across builds.
    #[error("this build of selo-node does not export OTLP telemetry")]
    Unserved,
}

/// The running export of a node's telemetry.
#[derive(Debug)]
pub struct OtlpTelemetryGuard {
    meters: SdkMeterProvider,
    tracers: SdkTracerProvider,
}

impl OtlpTelemetryGuard {
    /// The provider of the meters whose measurements are exported.
    #[must_use]
    pub const fn meters(&self) -> &SdkMeterProvider {
        &self.meters
    }

    /// The provider of the tracers whose spans are exported.
    #[must_use]
    pub const fn tracers(&self) -> &SdkTracerProvider {
        &self.tracers
    }

    /// Export what is still held, then stop. It blocks until both exports finish, so call it
    /// off the async runtime's worker threads.
    ///
    /// # Errors
    /// Returns [`OtlpTelemetryError::Flush`] if one provider did not flush, and
    /// [`OtlpTelemetryError::NeitherFlushed`] if both did not.
    pub fn shutdown(self) -> Result<(), OtlpTelemetryError> {
        match (self.tracers.shutdown(), self.meters.shutdown()) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(traces), Ok(())) => Err(OtlpTelemetryError::Flush(traces)),
            (Ok(()), Err(metrics)) => Err(OtlpTelemetryError::Flush(metrics)),
            (Err(traces), Err(metrics)) => {
                Err(OtlpTelemetryError::NeitherFlushed { traces, metrics })
            }
        }
    }
}

/// Install the *ring* provider of `rustls` as the process default, unless one is installed.
#[allow(
    deprecated,
    reason = "ring is the one rustls provider layer-isolation admits; aws-lc-rs is banned"
)]
pub(crate) fn install_ring_crypto() {
    // An `Err` means a default is installed already, which is what this ensures.
    drop(rustls::crypto::ring::default_provider().install_default());
}

/// The base URL `endpoint`, once it is an `http` or `https` URL naming a host, without a
/// trailing `/`.
///
/// # Errors
/// Returns [`EndpointUrlError`] for any other text.
pub(crate) fn endpoint_base_url(endpoint: &str) -> Result<&str, EndpointUrlError> {
    let url = Url::parse(endpoint).map_err(EndpointUrlError::Unparsable)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(EndpointUrlError::Scheme {
            scheme: url.scheme().to_owned(),
        });
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(EndpointUrlError::NoHost);
    }
    Ok(endpoint.trim_end_matches('/'))
}

/// Start exporting the node's metrics and traces as `config` says, through the global tracer
/// and meter providers.
///
/// # Errors
/// Returns [`OtlpTelemetryError::Endpoint`] for a collector URL that is not `http` or
/// `https`, and [`OtlpTelemetryError::Exporter`] if an exporter is not built.
pub fn init_otlp_telemetry(
    config: &OtlpTelemetryConfig,
) -> Result<OtlpTelemetryGuard, OtlpTelemetryError> {
    let base_url = endpoint_base_url(&config.endpoint)?;
    install_ring_crypto();
    let resource = Resource::builder()
        .with_service_name(config.service_name.clone())
        .build();
    let spans = SpanExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(format!("{base_url}{TRACES_PATH}"))
        .with_timeout(config.export_timeout)
        .build()?;
    let metrics = MetricExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(format!("{base_url}{METRICS_PATH}"))
        .with_timeout(config.export_timeout)
        .build()?;
    let tracers = SdkTracerProvider::builder()
        .with_batch_exporter(spans)
        .with_resource(resource.clone())
        .build();
    let meters = SdkMeterProvider::builder()
        .with_reader(
            PeriodicReader::builder(metrics)
                .with_interval(config.export_interval)
                .build(),
        )
        .with_resource(resource)
        .build();
    global::set_tracer_provider(tracers.clone());
    global::set_meter_provider(meters.clone());
    Ok(OtlpTelemetryGuard { meters, tracers })
}
