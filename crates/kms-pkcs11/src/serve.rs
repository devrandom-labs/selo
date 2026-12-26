//! The serve loop: every connection is a future polled by the one task that also accepts,
//! so no peer runs on a thread of its own and no lock guards the session.

use std::future::Future;
use std::io;
use std::num::NonZeroUsize;
use std::time::Duration;

use futures::stream::FuturesUnordered;
use futures::{SinkExt as _, StreamExt as _};
use rustix::process::geteuid;
use selo_core::{
    KMS_UDS_WIRE_VERSION, KmsWireEnvelope, KmsWireReply, KmsWireRequest, MAX_KMS_UDS_FRAME_BYTES,
};
use tokio::net::UnixStream;
use tokio::net::unix::SocketAddr;
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::timeout;
use tokio_util::bytes::Bytes;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

use crate::session::TokenLogin;
use crate::socket::{BoundSocket, peer_uid_matches};
use crate::token::TokenSigner;

/// Longest a peer may leave the sidecar waiting for its next frame before it is dropped, so
/// an idle or stalled peer holds no place another needs.
const FRAME_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Serve peers on `socket` until the process is told to stop, at most `max_clients` at once.
pub(crate) async fn serve_until_stopped<Login: TokenLogin>(
    socket: &BoundSocket,
    token: &TokenSigner<Login>,
    max_clients: NonZeroUsize,
) -> io::Result<()> {
    let stopped = stop_signal()?;
    tokio::pin!(stopped);
    let own_uid = geteuid().as_raw();
    let mut clients = FuturesUnordered::new();
    loop {
        tokio::select! {
            () = &mut stopped => return Ok(()),
            accepted = socket.listener().accept(), if clients.len() < max_clients.get() => {
                if let Some(stream) = admitted(accepted, own_uid) {
                    clients.push(serve_peer(stream, token));
                }
            }
            Some(()) = clients.next(), if !clients.is_empty() => {}
        }
    }
}

/// Resolves once the process receives `SIGTERM` or `SIGINT`.
fn stop_signal() -> io::Result<impl Future<Output = ()>> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

/// Why an incoming connection is not served.
#[derive(Debug, thiserror::Error)]
enum AcceptRefusal {
    /// The peer does not run as this user.
    #[error("refused a peer that does not run as this user")]
    ForeignUser,
    /// The connection could not be accepted.
    #[error("a connection was not accepted: {0}")]
    Accept(#[source] io::Error),
}

/// The accepted stream, when it is a peer running as `own_uid`.
fn admitted(accepted: io::Result<(UnixStream, SocketAddr)>, own_uid: u32) -> Option<UnixStream> {
    accepted
        .map_err(AcceptRefusal::Accept)
        .and_then(|(stream, _)| {
            peer_uid_matches(&stream, own_uid)
                .then_some(stream)
                .ok_or(AcceptRefusal::ForeignUser)
        })
        .inspect_err(|refusal| tracing::warn!(%refusal, "a peer is not served"))
        .ok()
}

/// Answer the frames of one peer until it leaves, sends what does not read, or stays idle.
async fn serve_peer<Login: TokenLogin>(stream: UnixStream, token: &TokenSigner<Login>) {
    let mut framed = LengthDelimitedCodec::builder()
        .max_frame_length(MAX_KMS_UDS_FRAME_BYTES)
        .new_framed(stream);
    while let Ok(Some(Ok(frame))) = timeout(FRAME_IDLE_TIMEOUT, framed.next()).await {
        let Ok(envelope) =
            ciborium::from_reader::<KmsWireEnvelope<KmsWireRequest>, _>(frame.as_ref())
        else {
            tracing::warn!("dropped a peer whose frame is not a request");
            return;
        };
        if send_reply(&mut framed, &reply_to(&envelope, token))
            .await
            .is_err()
        {
            return;
        }
    }
}

/// The reply to `envelope`, refusing a wire version this sidecar does not speak.
fn reply_to<Login: TokenLogin>(
    envelope: &KmsWireEnvelope<KmsWireRequest>,
    token: &TokenSigner<Login>,
) -> KmsWireEnvelope<KmsWireReply> {
    let message = if envelope.version == KMS_UDS_WIRE_VERSION {
        token.answer(&envelope.message)
    } else {
        KmsWireReply::Refused {
            reason: format!(
                "wire version {} is not {KMS_UDS_WIRE_VERSION}",
                envelope.version
            ),
        }
    };
    KmsWireEnvelope {
        version: KMS_UDS_WIRE_VERSION,
        request_id: envelope.request_id,
        message,
    }
}

async fn send_reply(
    framed: &mut Framed<UnixStream, LengthDelimitedCodec>,
    reply: &KmsWireEnvelope<KmsWireReply>,
) -> io::Result<()> {
    let mut encoded = Vec::new();
    ciborium::into_writer(reply, &mut encoded).map_err(io::Error::other)?;
    timeout(FRAME_IDLE_TIMEOUT, framed.send(Bytes::from(encoded)))
        .await
        .map_err(|elapsed| io::Error::new(io::ErrorKind::TimedOut, elapsed))?
}
