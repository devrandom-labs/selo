//! The readiness marker an orchestrator such as Kubernetes probes before routing traffic.
//!
//! Two parties decide whether it exists: the daemon, which announces the node once it serves
//! and retires it when it stops, and the witness key custody watch, which hides it while the
//! key cannot sign. The marker exists exactly while the node serves and its custody is up.
//!
//! One supervised actor is the marker's only writer. Each decision updates its state and then
//! brings the file in line; the actor reads the next decision only once that file operation
//! has ended, so a later decision is never overtaken by an earlier one. A caller is answered
//! once the file reflects its decision.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bombay::prelude::{
    ActorRef, Answer, App, AppLifecycle, LocalCallError, MethodCalls, ReplyHandle, ShutdownError,
    StartupError,
};
use tempfile::NamedTempFile;
use tokio::task::{JoinError, spawn_blocking};

use crate::kms_custody::KmsCustodyStanding;

/// Why the readiness marker could not be written or removed.
#[derive(Debug, thiserror::Error)]
pub enum ReadinessFault {
    /// The file operation on the marker failed.
    #[error("readiness marker I/O failed at `{path}`: {source}")]
    Io {
        /// The marker's path.
        path: PathBuf,
        /// The failed file operation.
        #[source]
        source: io::Error,
    },
    /// The file operation on the marker did not run to completion.
    #[error("the readiness marker file operation did not finish: {0}")]
    Interrupted(#[source] JoinError),
}

/// Why a readiness decision was not carried out.
#[derive(Debug, thiserror::Error)]
pub enum ReadinessError {
    /// The marker could not be brought in line with the decision.
    #[error(transparent)]
    Marker(#[from] ReadinessFault),
    /// The readiness actor is no longer running.
    #[error("the readiness actor stopped: {0}")]
    Stopped(#[from] LocalCallError),
}

/// Where the node is in its serving life.
#[derive(Clone, Debug)]
enum ServingPhase {
    Starting,
    Serving(Arc<[u8]>),
    Retired,
}

/// The single writer of a node's readiness marker.
///
/// A failed file operation is answered to the caller it was for; the next decision tries
/// again. A restarted actor has forgotten the announcement, so its next decision hides the
/// marker.
#[derive(Clone, Debug)]
struct ReadinessActor {
    path: Option<Arc<Path>>,
    phase: ServingPhase,
    custody: KmsCustodyStanding,
}

#[bombay::actor]
impl ReadinessActor {
    fn announce(
        &mut self,
        payload: Arc<[u8]>,
        reply: ReplyHandle<Result<(), ReadinessFault>>,
    ) -> Answer {
        if !matches!(self.phase, ServingPhase::Retired) {
            self.phase = ServingPhase::Serving(payload);
        }
        self.reconcile(reply)
    }

    fn custody(
        &mut self,
        standing: KmsCustodyStanding,
        reply: ReplyHandle<Result<(), ReadinessFault>>,
    ) -> Answer {
        self.custody = standing;
        self.reconcile(reply)
    }

    fn retire(&mut self, reply: ReplyHandle<Result<(), ReadinessFault>>) -> Answer {
        self.phase = ServingPhase::Retired;
        self.reconcile(reply)
    }
}

impl ReadinessActor {
    /// A node not yet announced, whose custody is taken to be able to sign.
    fn new(path: Option<PathBuf>) -> Self {
        Self {
            path: path.map(Arc::from),
            phase: ServingPhase::Starting,
            custody: KmsCustodyStanding::Healthy,
        }
    }

    /// The marker's contents, if it belongs on disk.
    fn marker(&self) -> Option<Arc<[u8]>> {
        match (&self.phase, self.custody) {
            (ServingPhase::Serving(payload), KmsCustodyStanding::Healthy) => {
                Some(Arc::clone(payload))
            }
            (ServingPhase::Serving(_), KmsCustodyStanding::Degraded)
            | (ServingPhase::Starting | ServingPhase::Retired, _) => None,
        }
    }

    /// Bring the file in line with the decisions, then answer `reply`.
    fn reconcile(&self, reply: ReplyHandle<Result<(), ReadinessFault>>) -> Answer {
        reply.respond_async(place_marker(self.path.clone(), self.marker()))
    }
}

/// Write `marker` at `path`, or remove the file for `None`; without a path there is no marker
/// to keep.
async fn place_marker(
    path: Option<Arc<Path>>,
    marker: Option<Arc<[u8]>>,
) -> Result<(), ReadinessFault> {
    let Some(path) = path else {
        return Ok(());
    };
    spawn_blocking(move || {
        marker
            .map_or_else(
                || remove_marker(&path),
                |payload| write_marker(&path, &payload),
            )
            .map_err(|source| ReadinessFault::Io {
                path: path.to_path_buf(),
                source,
            })
    })
    .await
    .map_err(ReadinessFault::Interrupted)?
}

/// Replace the marker at `path` with `payload` in one rename, after the bytes are on disk.
fn write_marker(path: &Path, payload: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = NamedTempFile::new_in(parent)?;
    temp.write_all(payload)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map(drop).map_err(|err| err.error)
}

/// Remove the marker at `path`; one already gone is removed.
fn remove_marker(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
}

/// A handle on a node's readiness actor, shared by every party that decides whether the
/// marker exists.
#[derive(Clone, Debug)]
pub struct ReadinessGate {
    actor: ActorRef<ReadinessActor>,
}

/// The application hosting a node's readiness actor, apart from the node's own so that the
/// marker can be retired after the node stops on its own.
pub struct ReadinessHost {
    lifecycle: AppLifecycle<()>,
}

/// A running readiness actor: the gate its deciders share, and the host its owner stops.
pub struct StartedReadiness {
    /// Decides whether the marker exists.
    pub gate: ReadinessGate,
    /// Stops the readiness actor.
    pub host: ReadinessHost,
}

impl ReadinessGate {
    /// Start the readiness actor over the marker at `path`, or keeping no marker for `None`.
    ///
    /// # Errors
    /// Returns [`StartupError`] if the hosting application does not start.
    pub async fn start(path: Option<PathBuf>) -> Result<StartedReadiness, StartupError> {
        let app = App::new()
            .actor(ReadinessActor::new(path).supervise())
            .start()
            .await?;
        Ok(StartedReadiness {
            gate: Self { actor: app.actor() },
            host: ReadinessHost {
                lifecycle: app.into_lifecycle(),
            },
        })
    }

    /// The node serves; write `payload` as the marker unless the custody is down. A retired
    /// gate stays retired.
    ///
    /// # Errors
    /// Returns [`ReadinessError`] if the marker cannot be brought in line.
    pub async fn announce(&self, payload: Vec<u8>) -> Result<(), ReadinessError> {
        Ok(self.actor.announce(Arc::from(payload)).await??)
    }

    /// The witness key custody was found `standing`.
    ///
    /// # Errors
    /// Returns [`ReadinessError`] if the marker cannot be brought in line.
    pub async fn custody(&self, standing: KmsCustodyStanding) -> Result<(), ReadinessError> {
        Ok(self.actor.custody(standing).await??)
    }

    /// The node is stopping; remove the marker for good. Once this returns `Ok`, nothing
    /// recreates the marker.
    ///
    /// # Errors
    /// Returns [`ReadinessError`] if the marker exists and cannot be removed.
    pub async fn retire(&self) -> Result<(), ReadinessError> {
        Ok(self.actor.retire().await??)
    }
}

impl ReadinessHost {
    /// Stop the readiness actor.
    ///
    /// # Errors
    /// Returns [`ShutdownError`] if the hosting application does not stop cleanly.
    pub async fn stop(self) -> Result<(), ShutdownError> {
        self.lifecycle.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fs;
    use std::sync::Arc;

    use tempfile::TempDir;
    use tokio::sync::Barrier;

    use super::{
        KmsCustodyStanding, ReadinessError, ReadinessFault, ReadinessGate, StartedReadiness,
    };

    type TestOutcome = Result<(), Box<dyn Error>>;

    #[tokio::test]
    async fn marker_exists_only_while_serving_with_custody_up() -> TestOutcome {
        let dir = TempDir::new()?;
        let path = dir.path().join("ready.json");
        let StartedReadiness { gate, host } = ReadinessGate::start(Some(path.clone())).await?;

        gate.custody(KmsCustodyStanding::Healthy).await?;
        assert!(!path.exists(), "no marker before the node announces itself");

        gate.announce(b"serving".to_vec()).await?;
        assert_eq!(fs::read(&path)?, b"serving");

        gate.custody(KmsCustodyStanding::Degraded).await?;
        assert!(!path.exists(), "custody down hides the marker");

        gate.custody(KmsCustodyStanding::Healthy).await?;
        assert_eq!(fs::read(&path)?, b"serving");

        gate.retire().await?;
        assert!(!path.exists(), "retiring removes the marker");
        gate.custody(KmsCustodyStanding::Healthy).await?;
        gate.announce(b"again".to_vec()).await?;
        assert!(
            !path.exists(),
            "a retired gate never writes the marker again"
        );
        host.stop().await?;
        Ok(())
    }

    #[tokio::test]
    async fn custody_down_before_announcement_withholds_the_marker() -> TestOutcome {
        let dir = TempDir::new()?;
        let path = dir.path().join("ready.json");
        let StartedReadiness { gate, host } = ReadinessGate::start(Some(path.clone())).await?;

        gate.custody(KmsCustodyStanding::Degraded).await?;
        gate.announce(b"serving".to_vec()).await?;
        assert!(
            !path.exists(),
            "announcing while custody is down writes no marker"
        );

        gate.custody(KmsCustodyStanding::Healthy).await?;
        assert_eq!(fs::read(&path)?, b"serving");
        host.stop().await?;
        Ok(())
    }

    #[tokio::test]
    async fn a_marker_that_cannot_be_written_is_reported_and_retried_on_the_next_decision()
    -> TestOutcome {
        let dir = TempDir::new()?;
        let path = dir.path().join("missing").join("ready.json");
        let StartedReadiness { gate, host } = ReadinessGate::start(Some(path.clone())).await?;

        let refused = gate.announce(b"serving".to_vec()).await;
        assert!(
            matches!(
                &refused,
                Err(ReadinessError::Marker(ReadinessFault::Io { path: failed, .. })) if *failed == path
            ),
            "unexpected announcement result: {refused:?}"
        );
        assert!(!path.exists());

        fs::create_dir(dir.path().join("missing"))?;
        gate.custody(KmsCustodyStanding::Healthy).await?;
        assert_eq!(fs::read(&path)?, b"serving");
        host.stop().await?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn retiring_while_custody_flaps_leaves_no_marker_behind() -> TestOutcome {
        const FLAPS: usize = 64;
        let dir = TempDir::new()?;
        let path = dir.path().join("ready.json");
        let StartedReadiness { gate, host } = ReadinessGate::start(Some(path.clone())).await?;
        gate.announce(b"serving".to_vec()).await?;
        assert_eq!(fs::read(&path)?, b"serving");

        let start = Arc::new(Barrier::new(3));
        let flappers =
            [KmsCustodyStanding::Degraded, KmsCustodyStanding::Healthy].map(|standing| {
                let gate = gate.clone();
                let start = Arc::clone(&start);
                tokio::spawn(async move {
                    start.wait().await;
                    for _ in 0..FLAPS {
                        gate.custody(standing).await?;
                    }
                    Ok::<(), ReadinessError>(())
                })
            });
        start.wait().await;
        gate.retire().await?;
        assert!(
            !path.exists(),
            "retire returned with the marker still on disk"
        );
        for flapper in flappers {
            flapper.await??;
        }
        assert!(
            !path.exists(),
            "a custody change after retire recreated the marker"
        );
        host.stop().await?;
        Ok(())
    }
}
