//! Fail-closed subject standing & witness-tail verification shared across all
//! authenticated `selo-gateway` endpoints (`/oauth/authorize`, `/oauth/token`,
//! `/vp/verify`, and `/tel/events`).

use bombay::http::response::Response;
use bombay::http::types::StatusCode;
use bombay::remote::MeshIdentity;
use selo_actors::{ResolvedWitnessKel, WitnessTailStatus};
use selo_bombay::{DeviceStanding, DeviceStandingQuery, RegistrarRefusal};
use selo_core::{ControllerAid, DeviceNodeAid};

use super::{GatewayRouterState, error_response};

/// Verify that `delegate_aid` is actively `DeviceStanding::Listed` in `root_aid`'s
/// registrar BADA directory, mapping transient unavailability to `503 Service Unavailable`.
pub(super) async fn verify_delegate_standing<Id: MeshIdentity + 'static>(
    state: &GatewayRouterState<Id>,
    root_aid: &ControllerAid,
    delegate_aid: &DeviceNodeAid,
) -> Result<(), Response> {
    match state
        .registrar
        .device_standing(DeviceStandingQuery {
            controller: root_aid.clone(),
            device: delegate_aid.clone(),
        })
        .await
    {
        Ok(Ok(DeviceStanding::Listed)) => Ok(()),
        Ok(Ok(DeviceStanding::Withdrawn)) => Err(error_response(
            StatusCode::FORBIDDEN,
            "delegate device has been withdrawn",
        )),
        Ok(Ok(DeviceStanding::Unlisted)) => Err(error_response(
            StatusCode::FORBIDDEN,
            "delegate device is not listed in controller directory",
        )),
        Ok(Err(RegistrarRefusal::Unavailable | RegistrarRefusal::CommitUncertain)) => {
            Err(error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "registrar unavailable for device standing check",
            ))
        }
        Ok(Err(_refusal)) => Err(error_response(
            StatusCode::FORBIDDEN,
            "registrar refused device standing check",
        )),
        Err(_err) => Err(error_response(
            StatusCode::BAD_GATEWAY,
            "registrar mesh unavailable",
        )),
    }
}

/// Shared fail-closed guard for `/oauth/authorize`, `/oauth/token`, `/vp/verify`, and
/// `/tel/events` (`F3`, `H1`, `N5`):
/// - Requires `WitnessTailStatus::Clean` on BOTH the subject AND every ancestor delegator
///   in its chain (blocking pre-rotation keys while a `PendingTail` awaits witness quorum).
/// - For any delegated (`dip`) subject, verifies `DeviceStanding::Listed` at the registrar
///   under its verified delegator.
pub(super) async fn verify_resolved_subject_standing<Id: MeshIdentity + 'static>(
    state: &GatewayRouterState<Id>,
    resolved: &ResolvedWitnessKel,
) -> Result<(), Response> {
    if !matches!(resolved.tail_status, WitnessTailStatus::Clean) {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "subject key state has an unwitnessed pending tail",
        ));
    }
    if !matches!(resolved.ancestor_tail_status, WitnessTailStatus::Clean) {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "delegator key state has an unwitnessed pending tail",
        ));
    }
    if let Some(delegator_prefix) = resolved.verified.state().delegator() {
        let Ok(root_aid) = ControllerAid::new(delegator_prefix.clone().into_static()) else {
            return Err(error_response(
                StatusCode::FORBIDDEN,
                "subject delegator is not a transferable controller",
            ));
        };
        let Ok(delegate_aid) =
            DeviceNodeAid::new(resolved.verified.state().prefix().clone().into_static())
        else {
            return Err(error_response(
                StatusCode::FORBIDDEN,
                "delegated subject is not a valid device AID",
            ));
        };
        verify_delegate_standing(state, &root_aid, &delegate_aid).await?;
    }
    Ok(())
}
