//! Native async `RemoteActor` + `RemoteFanOutActor` facades and ergonomic `RemoteRef`
//! clients for `WitnessRpc`, `RegistrarRpc`, and `RelayRpc`.
//!
//! Each actor uses plain `#[bombay::actor]` (without `remote`) to expose an instant
//! `Arc<dyn *Port>` handle, then implements [`RemoteActor`] and [`RemoteFanOutActor`]
//! directly so:
//! 1. `selo-node` (#56–#59) executes async `EntityRef` / `mnesis-postgres` / `mnesis-fjall`
//!    work natively without blocking Tokio worker threads or serializing unrelated AIDs.
//! 2. Verified [`CallerSession`] and [`ForwardingProvenance`] from [`InboundCall`] are
//!    preserved in [`RpcCallerContext`] for per-caller authorization (e.g. Relay
//!    `caller.principal == recipient_aid` on `fetch`/`ack` and `== sender_aid` on `enqueue`).
//! 3. `.workers(n).expose()`, `.supervise().expose()`, and graceful `Exposure::withdraw`
//!    continue to work unchanged.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bombay::ports::identity::{
    CallerSession, ForwardingProvenance, NodeAid, OperationPermission, PrincipalAid,
};
use bombay::remote::{
    CallOutput, ConfiguredIdentity, DispatchError, ExpectedEpoch, FanOutCaller, FanOutReadOutcome,
    InboundCall, MeshIdentity, OperationMutability, RemoteActor, RemoteCallError, RemoteCaller,
    RemoteFanOutActor, RemoteFanOutRef, RemoteRef, RemoteRefusal,
};
use bombay::{ActorRef, Registrations, RunningApp};
use selo_core::{SealedPushTeaser, WakeClass};

use crate::rpc_wire::{
    BoundRelayEnvelope, HandleClaimOutcome, HandleClaimRequest, HandleResolveOutcome,
    HandleResolveRequest, REGISTRAR_RPC_PROTOCOL, RELAY_RPC_PROTOCOL, RelayAckOutcome,
    RelayAckRequest, RelayEnqueueOutcome, RelayEnqueueRequest, RelayFetchOutcome,
    RelayFetchRequest, RpcWireError, WITNESS_RPC_PROTOCOL, WitnessKelPageOutcome,
    WitnessKelPageRequest, WitnessKeyStateOutcome, WitnessKeyStateRequest, WitnessSubmitOutcome,
    WitnessSubmitRequest,
};

const METHOD_SUBMIT_EVENT: &str = "submit_event";
const METHOD_GET_KEY_STATE: &str = "get_key_state";
const METHOD_GET_KEL_PAGE: &str = "get_kel_page";
const METHOD_CLAIM_HANDLE: &str = "claim_handle";
const METHOD_RESOLVE_HANDLE: &str = "resolve_handle";
const METHOD_ENQUEUE: &str = "enqueue";
const METHOD_FETCH: &str = "fetch";
const METHOD_ACK: &str = "ack";

/// Boxed `Send` future used by dyn-compatible async Selo RPC port traits.
pub type RpcFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Verified caller identity and optional two-hop forwarding provenance extracted
/// from [`InboundCall`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RpcCallerContext {
    /// Authenticated calling principal and runtime session.
    pub caller: CallerSession,
    /// Two-hop gateway forwarding provenance, when relayed through a router.
    pub forwarding: Option<ForwardingProvenance>,
}

impl RpcCallerContext {
    fn from_inbound(call: &InboundCall) -> Self {
        Self {
            caller: call.caller().clone(),
            forwarding: call.forwarding().cloned(),
        }
    }
}

/// Async domain port backing [`WitnessRpc`].
pub trait WitnessPort: Send + Sync + 'static {
    /// Validate, durably commit (`SyncAll` / `synchronous_commit = on`), and receipt an event.
    fn submit_event(
        &self,
        ctx: RpcCallerContext,
        request: WitnessSubmitRequest,
    ) -> RpcFuture<'_, WitnessSubmitOutcome>;

    /// Fetch the latest committed key state for `request.aid`.
    fn get_key_state(
        &self,
        ctx: RpcCallerContext,
        request: WitnessKeyStateRequest,
    ) -> RpcFuture<'_, WitnessKeyStateOutcome>;

    /// Fetch one bounded contiguous page of KEL records starting at `request.from_sn()`.
    fn get_kel_page(
        &self,
        ctx: RpcCallerContext,
        request: WitnessKelPageRequest,
    ) -> RpcFuture<'_, WitnessKelPageOutcome>;
}

/// Async domain port backing [`RegistrarRpc`].
pub trait RegistrarPort: Send + Sync + 'static {
    /// Serialize and commit a handle claim binding `(handle, owner_aid)` via signed BADA `rpy`.
    fn claim_handle(
        &self,
        ctx: RpcCallerContext,
        request: HandleClaimRequest,
    ) -> RpcFuture<'_, HandleClaimOutcome>;

    /// Resolve a normalized handle to its committed [`crate::HandleRecord`].
    fn resolve_handle(
        &self,
        ctx: RpcCallerContext,
        request: HandleResolveRequest,
    ) -> RpcFuture<'_, HandleResolveOutcome>;
}

/// Async domain port backing [`RelayRpc`].
pub trait RelayPort: Send + Sync + 'static {
    /// Enqueue an E2EE envelope with deterministic `(recipient_aid, command_id)` deduplication.
    fn enqueue(
        &self,
        ctx: RpcCallerContext,
        request: RelayEnqueueRequest,
    ) -> RpcFuture<'_, RelayEnqueueOutcome>;

    /// Drain one bounded ordered page of queued envelopes strictly after `after_seq_id`.
    fn fetch(
        &self,
        ctx: RpcCallerContext,
        request: RelayFetchRequest,
    ) -> RpcFuture<'_, RelayFetchOutcome>;

    /// Acknowledge and delete queued envelopes up to and including `up_to_seq_id`.
    fn ack(
        &self,
        ctx: RpcCallerContext,
        request: RelayAckRequest,
    ) -> RpcFuture<'_, RelayAckOutcome>;
}

/// Error returned by [`RelayClient::enqueue_encrypted`] when local context validation
/// fails or the remote Bombay call fails.
#[derive(Debug, thiserror::Error)]
pub enum RelayClientError<E: std::error::Error + Send + Sync + 'static> {
    /// Local context validation failed before any network send occurred.
    #[error("relay request failed local wire validation: {source}")]
    Wire {
        /// Underlying wire validation error.
        #[source]
        source: RpcWireError,
    },
    /// Underlying Bombay mesh remote call failure (preserving `Uncertain`).
    #[error("relay remote call failed: {source}")]
    Remote {
        /// Authoritative Bombay remote call error.
        #[source]
        source: RemoteCallError<E>,
    },
}

/// Exposable Bombay remote actor facade for the Witness role (`selo.witness`).
#[derive(Clone)]
pub struct WitnessRpc {
    port: Arc<dyn WitnessPort>,
}

impl fmt::Debug for WitnessRpc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessRpc").finish_non_exhaustive()
    }
}

impl WitnessRpc {
    /// Construct a new [`WitnessRpc`] facade delegating to `port`.
    #[must_use]
    pub fn new(port: Arc<dyn WitnessPort>) -> Self {
        Self { port }
    }
}

#[bombay::actor]
impl WitnessRpc {
    /// Borrow the underlying async [`WitnessPort`] handle without blocking the actor mailbox.
    #[must_use]
    pub fn port(&self) -> Arc<dyn WitnessPort> {
        Arc::clone(&self.port)
    }
}

impl RemoteActor for WitnessRpc {
    const PROTOCOL: &'static str = WITNESS_RPC_PROTOCOL;
    type RemoteClient<Id: MeshIdentity> = WitnessRemoteClient<Id>;

    fn operation_permission(method: &str) -> Option<OperationPermission> {
        match method {
            METHOD_SUBMIT_EVENT | METHOD_GET_KEY_STATE | METHOD_GET_KEL_PAGE => {
                Some(OperationPermission::Send)
            }
            _ => None,
        }
    }

    fn operation_mutability(method: &str) -> Option<OperationMutability> {
        match method {
            METHOD_SUBMIT_EVENT => Some(OperationMutability::Mutating),
            METHOD_GET_KEY_STATE | METHOD_GET_KEL_PAGE => Some(OperationMutability::ReadOnly),
            _ => None,
        }
    }

    async fn dispatch(
        actor: &ActorRef<Self>,
        call: InboundCall,
    ) -> Result<CallOutput, DispatchError> {
        let port = actor.port().await.map_err(DispatchError::Local)?;
        let ctx = RpcCallerContext::from_inbound(&call);
        match call.method() {
            METHOD_SUBMIT_EVENT => {
                let (request,) = call
                    .arguments::<(WitnessSubmitRequest,)>()
                    .map_err(DispatchError::Arguments)?;
                let output = port.submit_event(ctx, request).await;
                CallOutput::encode(&output).map_err(DispatchError::Output)
            }
            METHOD_GET_KEY_STATE => {
                let (request,) = call
                    .arguments::<(WitnessKeyStateRequest,)>()
                    .map_err(DispatchError::Arguments)?;
                let output = port.get_key_state(ctx, request).await;
                CallOutput::encode(&output).map_err(DispatchError::Output)
            }
            METHOD_GET_KEL_PAGE => {
                let (request,) = call
                    .arguments::<(WitnessKelPageRequest,)>()
                    .map_err(DispatchError::Arguments)?;
                let output = port.get_kel_page(ctx, request).await;
                CallOutput::encode(&output).map_err(DispatchError::Output)
            }
            other => Err(DispatchError::UnknownMethod(Box::from(other))),
        }
    }
}

impl RemoteFanOutActor for WitnessRpc {
    type RemoteFanOutClient<Id: MeshIdentity> = WitnessFanOutClient<Id>;
}

/// Generated-style remote client reached through `RemoteRef<WitnessRpc, Id>`.
pub struct WitnessRemoteClient<Id: MeshIdentity> {
    caller: RemoteCaller<Id>,
}

impl<Id: MeshIdentity> Clone for WitnessRemoteClient<Id> {
    fn clone(&self) -> Self {
        Self {
            caller: self.caller.clone(),
        }
    }
}

impl<Id: MeshIdentity> From<RemoteCaller<Id>> for WitnessRemoteClient<Id> {
    fn from(caller: RemoteCaller<Id>) -> Self {
        Self { caller }
    }
}

impl<Id: MeshIdentity> WitnessRemoteClient<Id> {
    /// Submit one signed KERI event frame to the remote witness.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`]; `Uncertain` means the witness may have committed.
    pub async fn submit_event(
        &self,
        request: WitnessSubmitRequest,
    ) -> Result<WitnessSubmitOutcome, RemoteCallError<Id::Error>> {
        self.caller
            .call_with_permission(METHOD_SUBMIT_EVENT, OperationPermission::Send, (request,))
            .await
    }

    /// Fetch the latest committed key state for an AID.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`].
    pub async fn get_key_state(
        &self,
        request: WitnessKeyStateRequest,
    ) -> Result<WitnessKeyStateOutcome, RemoteCallError<Id::Error>> {
        self.caller
            .call_read(METHOD_GET_KEY_STATE, (request,))
            .await
    }

    /// Fetch one bounded contiguous KEL page starting at `request.from_sn()`.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`].
    pub async fn get_kel_page(
        &self,
        request: WitnessKelPageRequest,
    ) -> Result<WitnessKelPageOutcome, RemoteCallError<Id::Error>> {
        self.caller.call_read(METHOD_GET_KEL_PAGE, (request,)).await
    }
}

/// Compile-time read-only fan-out client for [`WitnessRpc`].
///
/// Mutating operations such as `submit_event` do not exist on this client:
///
/// ```compile_fail,E0599
/// use bombay::remote::{MeshIdentity, RemoteFanOutRef};
/// use selo_bombay::{WitnessRpc, WitnessSubmitRequest};
///
/// async fn cannot_fan_out_submit<Id: MeshIdentity>(
///     fan_out: RemoteFanOutRef<WitnessRpc, Id>,
///     req: WitnessSubmitRequest,
/// ) {
///     let _ = fan_out.submit_event(req).await;
/// }
/// ```
pub struct WitnessFanOutClient<Id: MeshIdentity> {
    caller: FanOutCaller<Id>,
}

impl<Id: MeshIdentity> Clone for WitnessFanOutClient<Id> {
    fn clone(&self) -> Self {
        Self {
            caller: self.caller.clone(),
        }
    }
}

impl<Id: MeshIdentity> From<FanOutCaller<Id>> for WitnessFanOutClient<Id> {
    fn from(caller: FanOutCaller<Id>) -> Self {
        Self { caller }
    }
}

impl<Id: MeshIdentity> WitnessFanOutClient<Id> {
    /// Fan out `get_key_state` across the configured witness peers.
    ///
    /// # Errors
    /// Returns [`RemoteRefusal`] if the fan-out read was refused before sending.
    pub async fn get_key_state(
        &self,
        request: WitnessKeyStateRequest,
    ) -> Result<FanOutReadOutcome<WitnessKeyStateOutcome, Id::Error>, RemoteRefusal> {
        self.caller
            .read_fan_out(METHOD_GET_KEY_STATE, (request,))
            .await
    }

    /// Fan out `get_kel_page` across the configured witness peers.
    ///
    /// # Errors
    /// Returns [`RemoteRefusal`] if the fan-out read was refused before sending.
    pub async fn get_kel_page(
        &self,
        request: WitnessKelPageRequest,
    ) -> Result<FanOutReadOutcome<WitnessKelPageOutcome, Id::Error>, RemoteRefusal> {
        self.caller
            .read_fan_out(METHOD_GET_KEL_PAGE, (request,))
            .await
    }
}

/// Exposable Bombay remote actor facade for the Registrar role (`selo.registrar`).
#[derive(Clone)]
pub struct RegistrarRpc {
    port: Arc<dyn RegistrarPort>,
}

impl fmt::Debug for RegistrarRpc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrarRpc").finish_non_exhaustive()
    }
}

impl RegistrarRpc {
    /// Construct a new [`RegistrarRpc`] facade delegating to `port`.
    #[must_use]
    pub fn new(port: Arc<dyn RegistrarPort>) -> Self {
        Self { port }
    }
}

#[bombay::actor]
impl RegistrarRpc {
    /// Borrow the underlying async [`RegistrarPort`] handle without blocking the actor mailbox.
    #[must_use]
    pub fn port(&self) -> Arc<dyn RegistrarPort> {
        Arc::clone(&self.port)
    }
}

impl RemoteActor for RegistrarRpc {
    const PROTOCOL: &'static str = REGISTRAR_RPC_PROTOCOL;
    type RemoteClient<Id: MeshIdentity> = RegistrarRemoteClient<Id>;

    fn operation_permission(method: &str) -> Option<OperationPermission> {
        match method {
            METHOD_CLAIM_HANDLE | METHOD_RESOLVE_HANDLE => Some(OperationPermission::Send),
            _ => None,
        }
    }

    fn operation_mutability(method: &str) -> Option<OperationMutability> {
        match method {
            METHOD_CLAIM_HANDLE => Some(OperationMutability::Mutating),
            METHOD_RESOLVE_HANDLE => Some(OperationMutability::ReadOnly),
            _ => None,
        }
    }

    async fn dispatch(
        actor: &ActorRef<Self>,
        call: InboundCall,
    ) -> Result<CallOutput, DispatchError> {
        let port = actor.port().await.map_err(DispatchError::Local)?;
        let ctx = RpcCallerContext::from_inbound(&call);
        match call.method() {
            METHOD_CLAIM_HANDLE => {
                let (request,) = call
                    .arguments::<(HandleClaimRequest,)>()
                    .map_err(DispatchError::Arguments)?;
                let output = port.claim_handle(ctx, request).await;
                CallOutput::encode(&output).map_err(DispatchError::Output)
            }
            METHOD_RESOLVE_HANDLE => {
                let (request,) = call
                    .arguments::<(HandleResolveRequest,)>()
                    .map_err(DispatchError::Arguments)?;
                let output = port.resolve_handle(ctx, request).await;
                CallOutput::encode(&output).map_err(DispatchError::Output)
            }
            other => Err(DispatchError::UnknownMethod(Box::from(other))),
        }
    }
}

impl RemoteFanOutActor for RegistrarRpc {
    type RemoteFanOutClient<Id: MeshIdentity> = RegistrarFanOutClient<Id>;
}

/// Generated-style remote client reached through `RemoteRef<RegistrarRpc, Id>`.
pub struct RegistrarRemoteClient<Id: MeshIdentity> {
    caller: RemoteCaller<Id>,
}

impl<Id: MeshIdentity> Clone for RegistrarRemoteClient<Id> {
    fn clone(&self) -> Self {
        Self {
            caller: self.caller.clone(),
        }
    }
}

impl<Id: MeshIdentity> From<RemoteCaller<Id>> for RegistrarRemoteClient<Id> {
    fn from(caller: RemoteCaller<Id>) -> Self {
        Self { caller }
    }
}

impl<Id: MeshIdentity> RegistrarRemoteClient<Id> {
    /// Claim a normalized handle with a signed BADA `rpy` frame.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`]; `Uncertain` means the claim may have committed.
    pub async fn claim_handle(
        &self,
        request: HandleClaimRequest,
    ) -> Result<HandleClaimOutcome, RemoteCallError<Id::Error>> {
        self.caller
            .call_with_permission(METHOD_CLAIM_HANDLE, OperationPermission::Send, (request,))
            .await
    }

    /// Resolve a normalized handle to its committed record.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`].
    pub async fn resolve_handle(
        &self,
        request: HandleResolveRequest,
    ) -> Result<HandleResolveOutcome, RemoteCallError<Id::Error>> {
        self.caller
            .call_read(METHOD_RESOLVE_HANDLE, (request,))
            .await
    }
}

/// Compile-time read-only fan-out client for [`RegistrarRpc`].
///
/// Mutating operations such as `claim_handle` do not exist on this client:
///
/// ```compile_fail,E0599
/// use bombay::remote::{MeshIdentity, RemoteFanOutRef};
/// use selo_bombay::{HandleClaimRequest, RegistrarRpc};
///
/// async fn cannot_fan_out_claim<Id: MeshIdentity>(
///     fan_out: RemoteFanOutRef<RegistrarRpc, Id>,
///     req: HandleClaimRequest,
/// ) {
///     let _ = fan_out.claim_handle(req).await;
/// }
/// ```
pub struct RegistrarFanOutClient<Id: MeshIdentity> {
    caller: FanOutCaller<Id>,
}

impl<Id: MeshIdentity> Clone for RegistrarFanOutClient<Id> {
    fn clone(&self) -> Self {
        Self {
            caller: self.caller.clone(),
        }
    }
}

impl<Id: MeshIdentity> From<FanOutCaller<Id>> for RegistrarFanOutClient<Id> {
    fn from(caller: FanOutCaller<Id>) -> Self {
        Self { caller }
    }
}

impl<Id: MeshIdentity> RegistrarFanOutClient<Id> {
    /// Fan out `resolve_handle` across the configured registrar peers.
    ///
    /// # Errors
    /// Returns [`RemoteRefusal`] if the fan-out read was refused before sending.
    pub async fn resolve_handle(
        &self,
        request: HandleResolveRequest,
    ) -> Result<FanOutReadOutcome<HandleResolveOutcome, Id::Error>, RemoteRefusal> {
        self.caller
            .read_fan_out(METHOD_RESOLVE_HANDLE, (request,))
            .await
    }
}

/// Exposable Bombay remote actor facade for the Relay role (`selo.relay`).
#[derive(Clone)]
pub struct RelayRpc {
    port: Arc<dyn RelayPort>,
}

impl fmt::Debug for RelayRpc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayRpc").finish_non_exhaustive()
    }
}

impl RelayRpc {
    /// Construct a new [`RelayRpc`] facade delegating to `port`.
    #[must_use]
    pub fn new(port: Arc<dyn RelayPort>) -> Self {
        Self { port }
    }
}

#[bombay::actor]
impl RelayRpc {
    /// Borrow the underlying async [`RelayPort`] handle without blocking the actor mailbox.
    #[must_use]
    pub fn port(&self) -> Arc<dyn RelayPort> {
        Arc::clone(&self.port)
    }
}

impl RemoteActor for RelayRpc {
    const PROTOCOL: &'static str = RELAY_RPC_PROTOCOL;
    type RemoteClient<Id: MeshIdentity> = RelayRemoteClient<Id>;

    fn operation_permission(method: &str) -> Option<OperationPermission> {
        match method {
            METHOD_ENQUEUE | METHOD_FETCH | METHOD_ACK => Some(OperationPermission::Send),
            _ => None,
        }
    }

    fn operation_mutability(method: &str) -> Option<OperationMutability> {
        match method {
            METHOD_ENQUEUE | METHOD_ACK => Some(OperationMutability::Mutating),
            METHOD_FETCH => Some(OperationMutability::ReadOnly),
            _ => None,
        }
    }

    async fn dispatch(
        actor: &ActorRef<Self>,
        call: InboundCall,
    ) -> Result<CallOutput, DispatchError> {
        let port = actor.port().await.map_err(DispatchError::Local)?;
        let ctx = RpcCallerContext::from_inbound(&call);
        match call.method() {
            METHOD_ENQUEUE => {
                let (request,) = call
                    .arguments::<(RelayEnqueueRequest,)>()
                    .map_err(DispatchError::Arguments)?;
                let output = port.enqueue(ctx, request).await;
                CallOutput::encode(&output).map_err(DispatchError::Output)
            }
            METHOD_FETCH => {
                let (request,) = call
                    .arguments::<(RelayFetchRequest,)>()
                    .map_err(DispatchError::Arguments)?;
                let output = port.fetch(ctx, request).await;
                CallOutput::encode(&output).map_err(DispatchError::Output)
            }
            METHOD_ACK => {
                let (request,) = call
                    .arguments::<(RelayAckRequest,)>()
                    .map_err(DispatchError::Arguments)?;
                let output = port.ack(ctx, request).await;
                CallOutput::encode(&output).map_err(DispatchError::Output)
            }
            other => Err(DispatchError::UnknownMethod(Box::from(other))),
        }
    }
}

impl RemoteFanOutActor for RelayRpc {
    type RemoteFanOutClient<Id: MeshIdentity> = RelayFanOutClient<Id>;
}

/// Generated-style remote client reached through `RemoteRef<RelayRpc, Id>`.
pub struct RelayRemoteClient<Id: MeshIdentity> {
    caller: RemoteCaller<Id>,
}

impl<Id: MeshIdentity> Clone for RelayRemoteClient<Id> {
    fn clone(&self) -> Self {
        Self {
            caller: self.caller.clone(),
        }
    }
}

impl<Id: MeshIdentity> From<RemoteCaller<Id>> for RelayRemoteClient<Id> {
    fn from(caller: RemoteCaller<Id>) -> Self {
        Self { caller }
    }
}

impl<Id: MeshIdentity> RelayRemoteClient<Id> {
    /// Enqueue an encrypted Relay envelope onto the remote Relay mailbox.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`]; `Uncertain` means the enqueue may have committed.
    pub async fn enqueue(
        &self,
        request: RelayEnqueueRequest,
    ) -> Result<RelayEnqueueOutcome, RemoteCallError<Id::Error>> {
        self.caller
            .call_with_permission(METHOD_ENQUEUE, OperationPermission::Send, (request,))
            .await
    }

    /// Fetch one bounded ordered page of queued encrypted envelopes.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`].
    pub async fn fetch(
        &self,
        request: RelayFetchRequest,
    ) -> Result<RelayFetchOutcome, RemoteCallError<Id::Error>> {
        self.caller.call_read(METHOD_FETCH, (request,)).await
    }

    /// Acknowledge and delete queued envelopes up to and including `request.up_to_seq_id()`.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`]; `Uncertain` means the ack may have committed.
    pub async fn ack(
        &self,
        request: RelayAckRequest,
    ) -> Result<RelayAckOutcome, RemoteCallError<Id::Error>> {
        self.caller
            .call_with_permission(METHOD_ACK, OperationPermission::Send, (request,))
            .await
    }
}

/// Compile-time read-only fan-out client for [`RelayRpc`].
///
/// Mutating operations such as `enqueue` and `ack` do not exist on this client:
///
/// ```compile_fail,E0599
/// use bombay::remote::{MeshIdentity, RemoteFanOutRef};
/// use selo_bombay::{RelayEnqueueRequest, RelayRpc};
///
/// async fn cannot_fan_out_enqueue<Id: MeshIdentity>(
///     fan_out: RemoteFanOutRef<RelayRpc, Id>,
///     req: RelayEnqueueRequest,
/// ) {
///     let _ = fan_out.enqueue(req).await;
/// }
/// ```
///
/// ```compile_fail,E0599
/// use bombay::remote::{MeshIdentity, RemoteFanOutRef};
/// use selo_bombay::{RelayAckRequest, RelayRpc};
///
/// async fn cannot_fan_out_ack<Id: MeshIdentity>(
///     fan_out: RemoteFanOutRef<RelayRpc, Id>,
///     req: RelayAckRequest,
/// ) {
///     let _ = fan_out.ack(req).await;
/// }
/// ```
pub struct RelayFanOutClient<Id: MeshIdentity> {
    caller: FanOutCaller<Id>,
}

impl<Id: MeshIdentity> Clone for RelayFanOutClient<Id> {
    fn clone(&self) -> Self {
        Self {
            caller: self.caller.clone(),
        }
    }
}

impl<Id: MeshIdentity> From<FanOutCaller<Id>> for RelayFanOutClient<Id> {
    fn from(caller: FanOutCaller<Id>) -> Self {
        Self { caller }
    }
}

impl<Id: MeshIdentity> RelayFanOutClient<Id> {
    /// Fan out `fetch` across the configured relay peers.
    ///
    /// # Errors
    /// Returns [`RemoteRefusal`] if the fan-out read was refused before sending.
    pub async fn fetch(
        &self,
        request: RelayFetchRequest,
    ) -> Result<FanOutReadOutcome<RelayFetchOutcome, Id::Error>, RemoteRefusal> {
        self.caller.read_fan_out(METHOD_FETCH, (request,)).await
    }
}

/// Ergonomic `RemoteRef` client wrapper for [`WitnessRpc`] (no `Deref`).
pub struct WitnessClient<Id: MeshIdentity> {
    remote: RemoteRef<WitnessRpc, Id>,
}

impl<Id: MeshIdentity> Clone for WitnessClient<Id> {
    fn clone(&self) -> Self {
        Self {
            remote: self.remote.clone(),
        }
    }
}

impl<Id: MeshIdentity> fmt::Debug for WitnessClient<Id> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessClient")
            .field("remote", &self.remote)
            .finish()
    }
}

impl<Id: MeshIdentity> WitnessClient<Id> {
    /// Wrap a typed [`RemoteRef<WitnessRpc, Id>`].
    #[must_use]
    pub const fn new(remote: RemoteRef<WitnessRpc, Id>) -> Self {
        Self { remote }
    }

    /// Override the per-call reply timeout.
    #[must_use]
    pub fn with_timeout(self, timeout: Duration) -> Self {
        Self::new(self.remote.with_timeout(timeout))
    }

    /// Route calls through a two-hop forwarding gateway `gateway`.
    #[must_use]
    pub fn via(self, gateway: NodeAid) -> Self {
        Self::new(self.remote.via(gateway))
    }

    /// Require the responder's ownership epoch to satisfy `epoch`.
    #[must_use]
    pub fn with_expected_epoch(self, epoch: ExpectedEpoch) -> Self {
        Self::new(self.remote.with_expected_epoch(epoch))
    }

    /// Borrow the underlying [`RemoteRef<WitnessRpc, Id>`].
    #[must_use]
    pub const fn remote_ref(&self) -> &RemoteRef<WitnessRpc, Id> {
        &self.remote
    }

    /// Consume into the underlying [`RemoteRef<WitnessRpc, Id>`].
    #[must_use]
    pub fn into_remote_ref(self) -> RemoteRef<WitnessRpc, Id> {
        self.remote
    }

    /// Submit one signed KERI event frame to the remote witness.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`].
    pub async fn submit_event(
        &self,
        request: WitnessSubmitRequest,
    ) -> Result<WitnessSubmitOutcome, RemoteCallError<Id::Error>> {
        self.remote.submit_event(request).await
    }

    /// Fetch the latest committed key state for `request.aid`.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`].
    pub async fn get_key_state(
        &self,
        request: WitnessKeyStateRequest,
    ) -> Result<WitnessKeyStateOutcome, RemoteCallError<Id::Error>> {
        self.remote.get_key_state(request).await
    }

    /// Fetch one bounded contiguous page of KEL records starting at `request.from_sn()`.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`].
    pub async fn get_kel_page(
        &self,
        request: WitnessKelPageRequest,
    ) -> Result<WitnessKelPageOutcome, RemoteCallError<Id::Error>> {
        self.remote.get_kel_page(request).await
    }
}

/// Ergonomic `RemoteRef` client wrapper for [`RegistrarRpc`] (no `Deref`).
pub struct RegistrarClient<Id: MeshIdentity> {
    remote: RemoteRef<RegistrarRpc, Id>,
}

impl<Id: MeshIdentity> Clone for RegistrarClient<Id> {
    fn clone(&self) -> Self {
        Self {
            remote: self.remote.clone(),
        }
    }
}

impl<Id: MeshIdentity> fmt::Debug for RegistrarClient<Id> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrarClient")
            .field("remote", &self.remote)
            .finish()
    }
}

impl<Id: MeshIdentity> RegistrarClient<Id> {
    /// Wrap a typed [`RemoteRef<RegistrarRpc, Id>`].
    #[must_use]
    pub const fn new(remote: RemoteRef<RegistrarRpc, Id>) -> Self {
        Self { remote }
    }

    /// Override the per-call reply timeout.
    #[must_use]
    pub fn with_timeout(self, timeout: Duration) -> Self {
        Self::new(self.remote.with_timeout(timeout))
    }

    /// Route calls through a two-hop forwarding gateway `gateway`.
    #[must_use]
    pub fn via(self, gateway: NodeAid) -> Self {
        Self::new(self.remote.via(gateway))
    }

    /// Require the responder's ownership epoch to satisfy `epoch`.
    #[must_use]
    pub fn with_expected_epoch(self, epoch: ExpectedEpoch) -> Self {
        Self::new(self.remote.with_expected_epoch(epoch))
    }

    /// Borrow the underlying [`RemoteRef<RegistrarRpc, Id>`].
    #[must_use]
    pub const fn remote_ref(&self) -> &RemoteRef<RegistrarRpc, Id> {
        &self.remote
    }

    /// Consume into the underlying [`RemoteRef<RegistrarRpc, Id>`].
    #[must_use]
    pub fn into_remote_ref(self) -> RemoteRef<RegistrarRpc, Id> {
        self.remote
    }

    /// Claim a normalized handle with a signed BADA `rpy` frame.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`].
    pub async fn claim_handle(
        &self,
        request: HandleClaimRequest,
    ) -> Result<HandleClaimOutcome, RemoteCallError<Id::Error>> {
        self.remote.claim_handle(request).await
    }

    /// Resolve a normalized handle to its committed record.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`].
    pub async fn resolve_handle(
        &self,
        request: HandleResolveRequest,
    ) -> Result<HandleResolveOutcome, RemoteCallError<Id::Error>> {
        self.remote.resolve_handle(request).await
    }
}

/// Ergonomic `RemoteRef` client wrapper for [`RelayRpc`] (no `Deref`).
pub struct RelayClient<Id: MeshIdentity> {
    remote: RemoteRef<RelayRpc, Id>,
}

impl<Id: MeshIdentity> Clone for RelayClient<Id> {
    fn clone(&self) -> Self {
        Self {
            remote: self.remote.clone(),
        }
    }
}

impl<Id: MeshIdentity> fmt::Debug for RelayClient<Id> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayClient")
            .field("remote", &self.remote)
            .finish()
    }
}

impl<Id: MeshIdentity> RelayClient<Id> {
    /// Wrap a typed [`RemoteRef<RelayRpc, Id>`].
    #[must_use]
    pub const fn new(remote: RemoteRef<RelayRpc, Id>) -> Self {
        Self { remote }
    }

    /// Override the per-call reply timeout.
    #[must_use]
    pub fn with_timeout(self, timeout: Duration) -> Self {
        Self::new(self.remote.with_timeout(timeout))
    }

    /// Route calls through a two-hop forwarding gateway `gateway`.
    #[must_use]
    pub fn via(self, gateway: NodeAid) -> Self {
        Self::new(self.remote.via(gateway))
    }

    /// Require the responder's ownership epoch to satisfy `epoch`.
    #[must_use]
    pub fn with_expected_epoch(self, epoch: ExpectedEpoch) -> Self {
        Self::new(self.remote.with_expected_epoch(epoch))
    }

    /// Borrow the underlying [`RemoteRef<RelayRpc, Id>`].
    #[must_use]
    pub const fn remote_ref(&self) -> &RemoteRef<RelayRpc, Id> {
        &self.remote
    }

    /// Consume into the underlying [`RemoteRef<RelayRpc, Id>`].
    #[must_use]
    pub fn into_remote_ref(self) -> RemoteRef<RelayRpc, Id> {
        self.remote
    }

    /// Enqueue a validated [`RelayEnqueueRequest`].
    ///
    /// # Errors
    /// Returns [`RemoteCallError`].
    pub async fn enqueue(
        &self,
        request: RelayEnqueueRequest,
    ) -> Result<RelayEnqueueOutcome, RemoteCallError<Id::Error>> {
        self.remote.enqueue(request).await
    }

    /// Enqueue an encrypted [`BoundRelayEnvelope`] and optional `<= 2 KiB` push teaser,
    /// validating `recipient_aid` and `wake_class` against the envelope's bound context (HLD §8.2).
    ///
    /// # Errors
    /// Returns [`RelayClientError::Wire`] when `recipient_aid`, `wake_class`, or combined
    /// byte bounds fail validation, or [`RelayClientError::Remote`] on mesh call failure.
    pub async fn enqueue_encrypted(
        &self,
        recipient_aid: PrincipalAid,
        envelope: BoundRelayEnvelope,
        push_teaser: Option<SealedPushTeaser>,
        wake_class: WakeClass,
    ) -> Result<RelayEnqueueOutcome, RelayClientError<Id::Error>> {
        let context = envelope.context();
        if context.recipient_aid() != recipient_aid.as_ref() || context.wake_class() != wake_class {
            return Err(RelayClientError::Wire {
                source: RpcWireError::EnvelopeContextMismatch,
            });
        }
        let context = envelope.context().clone();
        let request = RelayEnqueueRequest::new(&context, envelope.into_sealed(), push_teaser)
            .map_err(|source| RelayClientError::Wire { source })?;
        self.remote
            .enqueue(request)
            .await
            .map_err(|source| RelayClientError::Remote { source })
    }

    /// Fetch one bounded ordered page of queued encrypted envelopes.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`].
    pub async fn fetch(
        &self,
        request: RelayFetchRequest,
    ) -> Result<RelayFetchOutcome, RemoteCallError<Id::Error>> {
        self.remote.fetch(request).await
    }

    /// Acknowledge and delete queued envelopes up to and including `request.up_to_seq_id()`.
    ///
    /// # Errors
    /// Returns [`RemoteCallError`].
    pub async fn ack(
        &self,
        request: RelayAckRequest,
    ) -> Result<RelayAckOutcome, RemoteCallError<Id::Error>> {
        self.remote.ack(request).await
    }
}

/// Extension trait attaching ergonomic Selo RPC client builders to a meshed [`RunningApp`].
pub trait SeloMeshExt {
    /// Mesh identity type configured on this running application.
    type Identity: MeshIdentity;

    /// Build a typed [`WitnessClient`] targeting `peer`.
    fn selo_witness(&self, peer: NodeAid) -> WitnessClient<Self::Identity>;

    /// Build a read-only fan-out handle over multiple [`WitnessRpc`] peers.
    ///
    /// # Errors
    /// Returns [`RemoteRefusal`] if `peers` is empty, duplicated, or exceeds fan-out limits.
    fn selo_witness_fan_out(
        &self,
        peers: Vec<NodeAid>,
    ) -> Result<RemoteFanOutRef<WitnessRpc, Self::Identity>, RemoteRefusal>;

    /// Build a typed [`RegistrarClient`] targeting `peer`.
    fn selo_registrar(&self, peer: NodeAid) -> RegistrarClient<Self::Identity>;

    /// Build a read-only fan-out handle over multiple [`RegistrarRpc`] peers.
    ///
    /// # Errors
    /// Returns [`RemoteRefusal`] if `peers` is empty, duplicated, or exceeds fan-out limits.
    fn selo_registrar_fan_out(
        &self,
        peers: Vec<NodeAid>,
    ) -> Result<RemoteFanOutRef<RegistrarRpc, Self::Identity>, RemoteRefusal>;

    /// Build a typed [`RelayClient`] targeting `peer`.
    fn selo_relay(&self, peer: NodeAid) -> RelayClient<Self::Identity>;
}

impl<Actors, Store, Id> SeloMeshExt for RunningApp<Actors, Store, ConfiguredIdentity<Id>>
where
    Actors: Registrations,
    Id: MeshIdentity,
{
    type Identity = Id;

    fn selo_witness(&self, peer: NodeAid) -> WitnessClient<Self::Identity> {
        WitnessClient::new(self.remote::<WitnessRpc>(peer))
    }

    fn selo_witness_fan_out(
        &self,
        peers: Vec<NodeAid>,
    ) -> Result<RemoteFanOutRef<WitnessRpc, Self::Identity>, RemoteRefusal> {
        self.remote_fan_out::<WitnessRpc>(peers)
    }

    fn selo_registrar(&self, peer: NodeAid) -> RegistrarClient<Self::Identity> {
        RegistrarClient::new(self.remote::<RegistrarRpc>(peer))
    }

    fn selo_registrar_fan_out(
        &self,
        peers: Vec<NodeAid>,
    ) -> Result<RemoteFanOutRef<RegistrarRpc, Self::Identity>, RemoteRefusal> {
        self.remote_fan_out::<RegistrarRpc>(peers)
    }

    fn selo_relay(&self, peer: NodeAid) -> RelayClient<Self::Identity> {
        RelayClient::new(self.remote::<RelayRpc>(peer))
    }
}
