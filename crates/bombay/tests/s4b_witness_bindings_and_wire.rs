//! Wave `S4-B1` red-team adversarial tests for witness transport-vs-receipt bindings (`H1`),
//! pinned Hub topic notices (`TelRevokedNotice`, `RegistrarCutNotice`), monotonic `TelCesrRange`
//! pagination invariants, and `selo_core::kms_wire` CBOR byte-string framing.

use std::collections::BTreeSet;
use std::error::Error;

use bombay::ports::identity::{
    IdentityNameError, NodeAid, PrincipalAid, ScopedActorId, TopicPublisherId,
};
use bytes::Bytes;
use ciborium::Value as CborValue;
use selo_bombay::{
    FrameBatch, HubNoticeRefusal, RedeemAuthCodeRpcRequest, RegistrarCutNotice, SeloIdentityError,
    SeloTopic, TelCesrRange, TelCesrRangeQuery, TelRangeCompleteness, TelRangeError, TelRangeLimit,
    TelRevokedNotice, TelStreamCursor, VerifiedRegistrarCutNotice, VerifiedTelRevokedNotice,
    VerifiedWitnessReceipted, WitnessBindingError, WitnessBindingRef, WitnessBindings,
    WitnessNoticeRefusal, WitnessPeerRef, WitnessReceipted, bootstrap_infra_node_aid,
    bootstrap_witness_infra_aid, device_mesh_node, infra_mesh_node,
};
use selo_core::{
    CesrFrame, CommandSaid, ControllerAid, DeviceNodeAid, EventSaid, InfraNodeAid,
    KMS_UDS_WIRE_VERSION, KeyAlgorithm, KeyTransferability, KmsSignatureAlgorithm, KmsWireEnvelope,
    KmsWireReply, KmsWireRequest, MAX_KMS_UDS_FRAME_BYTES, SecretSeed, SequenceNo, SoftwareKeyPair,
};

type TestOutcome = Result<(), Box<dyn Error>>;

const DIGEST_TAIL: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn name<N: TryFrom<Box<str>, Error = IdentityNameError>>(value: &str) -> Result<N, Box<dyn Error>> {
    N::try_from(Box::from(value))
        .map_err(|err| format!("invalid identity name {value}: {err:?}").into())
}

fn keypair(
    algorithm: KeyAlgorithm,
    transferability: KeyTransferability,
    seed_byte: u8,
) -> Result<SoftwareKeyPair, Box<dyn Error>> {
    let mut raw = [seed_byte; 32];
    let seed = SecretSeed::from_bytes(&mut raw)?;
    Ok(SoftwareKeyPair::from_seed_with_transferability(
        algorithm,
        transferability,
        seed,
    )?)
}

fn transport_node(seed_byte: u8) -> Result<InfraNodeAid, Box<dyn Error>> {
    Ok(bootstrap_infra_node_aid(&keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        seed_byte,
    )?)?)
}

fn mldsa65_nontransferable_aid(seed_byte: u8) -> Result<InfraNodeAid, Box<dyn Error>> {
    let pair = keypair(
        KeyAlgorithm::MlDsa65,
        KeyTransferability::NonTransferable,
        seed_byte,
    )?;
    Ok(InfraNodeAid::new(pair.basic_prefix())?)
}

fn sample_controller(tag: u8) -> Result<ControllerAid, Box<dyn Error>> {
    Ok(ControllerAid::parse(&format!(
        "EA{:02}{DIGEST_TAIL}",
        tag % 100
    ))?)
}

fn sample_event_said(tag: u8) -> Result<EventSaid, Box<dyn Error>> {
    Ok(EventSaid::parse(&format!(
        "EB{:02}{DIGEST_TAIL}",
        tag % 100
    ))?)
}

fn sample_device(tag: u8) -> Result<DeviceNodeAid, Box<dyn Error>> {
    Ok(DeviceNodeAid::parse(&format!(
        "EC{:02}{DIGEST_TAIL}",
        tag % 100
    ))?)
}

fn publisher_as_itself(node: NodeAid) -> Result<TopicPublisherId, Box<dyn Error>> {
    let principal = PrincipalAid::from(node.clone());
    Ok(TopicPublisherId {
        node,
        principal: principal.clone(),
        runtime: name("publisher-runtime")?,
        actor: ScopedActorId {
            controller: principal,
            name: name("publisher-actor")?,
        },
    })
}

fn publisher_with_principal(
    node: NodeAid,
    principal: PrincipalAid,
) -> Result<TopicPublisherId, Box<dyn Error>> {
    Ok(TopicPublisherId {
        node,
        principal: principal.clone(),
        runtime: name("publisher-runtime")?,
        actor: ScopedActorId {
            controller: principal,
            name: name("publisher-actor")?,
        },
    })
}

fn cbor_encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes)?;
    Ok(bytes)
}

fn cbor_decode<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, ciborium::de::Error<std::io::Error>> {
    ciborium::from_reader(bytes)
}

#[test]
fn bootstrap_witness_infra_aid_admits_ed25519n_p256n_and_2608_byte_mldsa65n_only() -> TestOutcome {
    let ed_n = keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        0x11,
    )?;
    let p256_n = keypair(
        KeyAlgorithm::Secp256r1,
        KeyTransferability::NonTransferable,
        0x12,
    )?;
    let mldsa_n = keypair(
        KeyAlgorithm::MlDsa65,
        KeyTransferability::NonTransferable,
        0x13,
    )?;
    assert_eq!(mldsa_n.verifying_key().to_qb64().len(), 2_608);

    for pair in [&ed_n, &p256_n, &mldsa_n] {
        let vk = pair.verifying_key();
        let aid = bootstrap_witness_infra_aid(&vk)?;
        assert_eq!(aid.to_qb64(), vk.to_qb64());
    }
    assert_eq!(
        bootstrap_witness_infra_aid(&mldsa_n.verifying_key())?
            .to_qb64()
            .len(),
        2_608
    );

    for algorithm in [
        KeyAlgorithm::Ed25519,
        KeyAlgorithm::Secp256r1,
        KeyAlgorithm::MlDsa65,
    ] {
        let transferable = keypair(algorithm, KeyTransferability::Transferable, 0x21)?;
        assert!(matches!(
            bootstrap_witness_infra_aid(&transferable.verifying_key()),
            Err(SeloIdentityError::UnsupportedInfraKey)
        ));
    }

    let mldsa87_n = keypair(
        KeyAlgorithm::MlDsa87,
        KeyTransferability::NonTransferable,
        0x22,
    )?;
    assert!(matches!(
        bootstrap_witness_infra_aid(&mldsa87_n.verifying_key()),
        Err(SeloIdentityError::UnsupportedInfraKey)
    ));
    Ok(())
}

#[test]
fn witness_peer_ref_parses_explicit_pair_and_bare_aid() -> TestOutcome {
    let transport_ed = transport_node(0x31)?;
    let transport_p256 = bootstrap_infra_node_aid(&keypair(
        KeyAlgorithm::Secp256r1,
        KeyTransferability::NonTransferable,
        0x32,
    )?)?;
    let witness_mldsa = mldsa65_nontransferable_aid(0x33)?;

    assert_eq!(
        WitnessPeerRef::parse(&format!("{transport_ed}={witness_mldsa}"))?,
        WitnessPeerRef {
            transport: transport_ed.clone(),
            witness: witness_mldsa.clone(),
        }
    );
    assert_eq!(
        WitnessPeerRef::parse(&format!("{transport_p256}={witness_mldsa}"))?,
        WitnessPeerRef {
            transport: transport_p256,
            witness: witness_mldsa,
        }
    );
    assert_eq!(
        WitnessPeerRef::parse(&transport_ed.to_qb64())?,
        WitnessPeerRef {
            transport: transport_ed.clone(),
            witness: transport_ed,
        }
    );
    Ok(())
}

#[test]
fn witness_peer_ref_rejects_oversized_transport_transferable_witness_and_malformed_specs()
-> TestOutcome {
    let transport_ed = transport_node(0x31)?;
    let witness_mldsa = mldsa65_nontransferable_aid(0x33)?;

    assert!(matches!(
        WitnessPeerRef::parse(&witness_mldsa.to_qb64()),
        Err(WitnessBindingError::InvalidTransportNode(_))
    ));
    assert!(matches!(
        WitnessPeerRef::parse(&format!("{witness_mldsa}={witness_mldsa}")),
        Err(WitnessBindingError::InvalidTransportNode(_))
    ));

    for transferable_alg in [
        KeyAlgorithm::Ed25519,
        KeyAlgorithm::Secp256r1,
        KeyAlgorithm::MlDsa65,
    ] {
        let transferable_qb64 = keypair(transferable_alg, KeyTransferability::Transferable, 0x34)?
            .verifying_key()
            .to_qb64();
        assert_eq!(
            WitnessPeerRef::parse(&format!("{transport_ed}={transferable_qb64}")),
            Err(WitnessBindingError::InvalidWitnessAid)
        );
    }

    let controller_said = sample_controller(1)?;
    for invalid_witness in [controller_said.to_qb64(), "not-a-cesr-aid".to_owned()] {
        assert_eq!(
            WitnessPeerRef::parse(&format!("{transport_ed}={invalid_witness}")),
            Err(WitnessBindingError::InvalidWitnessAid)
        );
    }

    for malformed in [
        String::new(),
        "=".to_owned(),
        format!("{transport_ed}="),
        format!("={witness_mldsa}"),
        format!("{transport_ed}={witness_mldsa}={transport_ed}"),
    ] {
        assert_eq!(
            WitnessPeerRef::parse(&malformed),
            Err(WitnessBindingError::MalformedSpec)
        );
    }
    Ok(())
}

#[test]
fn witness_bindings_lookups_pair_transports_and_witnesses() -> TestOutcome {
    let empty = WitnessBindings::try_from_peers(Vec::new())?;
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);

    assert_eq!(
        empty.iter().collect::<Vec<_>>(),
        Vec::<WitnessBindingRef<'_>>::new()
    );

    let transport_a = transport_node(0x41)?;
    let transport_b = transport_node(0x42)?;
    let unbound_c = transport_node(0x43)?;
    let witness_a = mldsa65_nontransferable_aid(0x44)?;

    let bindings = WitnessBindings::try_from_peers([
        WitnessPeerRef {
            transport: transport_a.clone(),
            witness: witness_a.clone(),
        },
        WitnessPeerRef {
            transport: transport_b.clone(),
            witness: transport_b.clone(),
        },
    ])?;

    assert!(!bindings.is_empty());
    assert_eq!(bindings.len(), 2);
    assert_eq!(
        bindings.witness_for_transport(&transport_a),
        Some(&witness_a)
    );
    assert_eq!(
        bindings.transport_for_witness(&witness_a),
        Some(&transport_a)
    );
    assert_eq!(
        bindings.witness_for_transport(&transport_b),
        Some(&transport_b)
    );
    assert_eq!(bindings.witness_for_transport(&unbound_c), None);
    assert_eq!(bindings.transport_for_witness(&unbound_c), None);

    let expected_refs = if transport_a <= transport_b {
        vec![
            WitnessBindingRef {
                transport: &transport_a,
                witness: &witness_a,
            },
            WitnessBindingRef {
                transport: &transport_b,
                witness: &transport_b,
            },
        ]
    } else {
        vec![
            WitnessBindingRef {
                transport: &transport_b,
                witness: &transport_b,
            },
            WitnessBindingRef {
                transport: &transport_a,
                witness: &witness_a,
            },
        ]
    };
    assert_eq!(bindings.iter().collect::<Vec<_>>(), expected_refs);
    Ok(())
}

#[test]
fn witness_bindings_rejects_duplicates_and_oversized_transport() -> TestOutcome {
    let transport_a = transport_node(0x41)?;
    let transport_b = transport_node(0x42)?;
    let witness_a = mldsa65_nontransferable_aid(0x44)?;
    let witness_b = transport_b.clone();

    assert_eq!(
        WitnessBindings::try_from_peers([
            WitnessPeerRef {
                transport: transport_a.clone(),
                witness: witness_a.clone(),
            },
            WitnessPeerRef {
                transport: transport_a.clone(),
                witness: witness_b,
            },
        ]),
        Err(WitnessBindingError::DuplicateTransport {
            transport: transport_a.clone(),
        })
    );

    assert_eq!(
        WitnessBindings::try_from_peers([
            WitnessPeerRef {
                transport: transport_a,
                witness: witness_a.clone(),
            },
            WitnessPeerRef {
                transport: transport_b,
                witness: witness_a.clone(),
            },
        ]),
        Err(WitnessBindingError::DuplicateWitness {
            witness: witness_a.clone(),
        })
    );

    assert!(matches!(
        WitnessBindings::try_from_peers([WitnessPeerRef {
            transport: witness_a.clone(),
            witness: witness_a,
        }]),
        Err(WitnessBindingError::InvalidTransportNode(_))
    ));
    Ok(())
}

#[test]
fn h1_admit_with_bindings_admits_bound_transport_for_mldsa65_witness() -> TestOutcome {
    let transport_a = transport_node(0x51)?;
    let witness_mldsa_a = mldsa65_nontransferable_aid(0x54)?;
    let bindings = WitnessBindings::try_from_peers([WitnessPeerRef {
        transport: transport_a.clone(),
        witness: witness_mldsa_a.clone(),
    }])?;

    let controller = sample_controller(1)?;
    let sn = SequenceNo::new(7);
    let event_said = sample_event_said(9)?;
    let notice = WitnessReceipted::new(
        controller.clone(),
        sn,
        event_said.clone(),
        witness_mldsa_a.clone(),
    );
    let publisher_a = publisher_as_itself(infra_mesh_node(&transport_a)?)?;

    let admitted = VerifiedWitnessReceipted::admit_with_bindings(&publisher_a, notice, &bindings)?;
    assert_eq!(admitted.witness(), &witness_mldsa_a);
    assert_eq!(admitted.aid(), &controller);
    assert_eq!(admitted.sn(), sn);
    assert_eq!(admitted.event_said(), &event_said);
    Ok(())
}

#[test]
fn h1_defect_inversion_admit_with_bindings_refuses_unbound_hub_and_spoofing() -> TestOutcome {
    let transport_a = transport_node(0x51)?;
    let transport_b = transport_node(0x52)?;
    let hub_b = transport_node(0x53)?;
    let witness_mldsa_a = mldsa65_nontransferable_aid(0x54)?;
    let witness_mldsa_b = mldsa65_nontransferable_aid(0x55)?;

    let bindings = WitnessBindings::try_from_peers([
        WitnessPeerRef {
            transport: transport_a.clone(),
            witness: witness_mldsa_a.clone(),
        },
        WitnessPeerRef {
            transport: transport_b.clone(),
            witness: witness_mldsa_b.clone(),
        },
    ])?;

    let controller = sample_controller(1)?;
    let sn = SequenceNo::new(7);
    let event_said = sample_event_said(9)?;
    let notice_for_a =
        WitnessReceipted::new(controller.clone(), sn, event_said.clone(), witness_mldsa_a);
    let notice_for_b = WitnessReceipted::new(controller.clone(), sn, event_said, witness_mldsa_b);

    // Trusted non-witness Hub/Gateway node `hub_b` (not in WitnessBindings) is refused (`H1`).
    let publisher_hub = publisher_as_itself(infra_mesh_node(&hub_b)?)?;
    assert_eq!(
        VerifiedWitnessReceipted::admit_with_bindings(
            &publisher_hub,
            notice_for_a.clone(),
            &bindings
        ),
        Err(WitnessNoticeRefusal::WitnessNotPublisher)
    );

    // `transport_a` naming `witness_mldsa_b` (!= witness_mldsa_a) is refused.
    let publisher_a = publisher_as_itself(infra_mesh_node(&transport_a)?)?;
    assert_eq!(
        VerifiedWitnessReceipted::admit_with_bindings(&publisher_a, notice_for_b, &bindings),
        Err(WitnessNoticeRefusal::WitnessNotPublisher)
    );

    // Non-infra device publisher or mismatched principal != node is refused.
    let device_publisher = publisher_as_itself(device_mesh_node(&sample_device(1)?)?)?;
    let delegated_principal: PrincipalAid = controller.to_qb64().parse()?;
    let mismatched_principal =
        publisher_with_principal(infra_mesh_node(&transport_a)?, delegated_principal)?;
    let cross_infra = publisher_with_principal(
        infra_mesh_node(&transport_a)?,
        PrincipalAid::from(infra_mesh_node(&transport_b)?),
    )?;

    for bad_publisher in [&device_publisher, &mismatched_principal, &cross_infra] {
        assert_eq!(
            VerifiedWitnessReceipted::admit_with_bindings(
                bad_publisher,
                notice_for_a.clone(),
                &bindings
            ),
            Err(WitnessNoticeRefusal::PublisherNotInfrastructure)
        );
    }
    Ok(())
}

#[test]
fn verified_tel_revoked_notice_enforces_pinned_hub_publishers() -> TestOutcome {
    assert_eq!(TelRevokedNotice::TOPIC, SeloTopic::TelRevoked);

    let pinned_hub = transport_node(0x61)?;
    let unpinned_hub = transport_node(0x62)?;
    let trusted_hubs = BTreeSet::from([pinned_hub.clone()]);

    let registry_said = sample_event_said(10)?;
    let subject_said = sample_event_said(11)?;
    let issuer = sample_controller(2)?;
    let tel_event_said = sample_event_said(12)?;
    let revoked_at_dt = "2026-04-19T12:00:00.000000+00:00".to_owned();
    let notice = TelRevokedNotice::new(
        registry_said.clone(),
        subject_said.clone(),
        issuer.clone(),
        2,
        tel_event_said.clone(),
        revoked_at_dt.clone(),
    );

    let hub_publisher = publisher_as_itself(infra_mesh_node(&pinned_hub)?)?;
    let verified = VerifiedTelRevokedNotice::admit(&hub_publisher, notice.clone(), &trusted_hubs)?;
    assert_eq!(verified.registry_said(), &registry_said);
    assert_eq!(verified.subject_said(), &subject_said);
    assert_eq!(verified.issuer(), &issuer);
    assert_eq!(verified.tel_sn(), 2);
    assert_eq!(verified.tel_event_said(), &tel_event_said);
    assert_eq!(verified.revoked_at_dt(), revoked_at_dt);
    assert_eq!(verified.publisher(), &pinned_hub);

    let stranger_publisher = publisher_as_itself(infra_mesh_node(&unpinned_hub)?)?;
    assert_eq!(
        VerifiedTelRevokedNotice::admit(&stranger_publisher, notice.clone(), &trusted_hubs),
        Err(HubNoticeRefusal::UntrustedHubPublisher)
    );

    let device_publisher = publisher_as_itself(device_mesh_node(&sample_device(5)?)?)?;
    let delegated_on_hub =
        publisher_with_principal(infra_mesh_node(&pinned_hub)?, issuer.to_qb64().parse()?)?;
    for non_infra in [&device_publisher, &delegated_on_hub] {
        assert_eq!(
            VerifiedTelRevokedNotice::admit(non_infra, notice.clone(), &trusted_hubs),
            Err(HubNoticeRefusal::PublisherNotInfrastructure)
        );
    }
    Ok(())
}

#[test]
fn verified_registrar_cut_notice_enforces_pinned_hub_publishers() -> TestOutcome {
    assert_eq!(RegistrarCutNotice::TOPIC, SeloTopic::RegistrarCut);

    let pinned_hub = transport_node(0x63)?;
    let unpinned_hub = transport_node(0x64)?;
    let trusted_hubs = BTreeSet::from([pinned_hub.clone()]);

    let controller = sample_controller(3)?;
    let cut_device = sample_device(6)?;
    let cut_sn = SequenceNo::new(4);
    let notice = RegistrarCutNotice::new(controller.clone(), cut_device.clone(), cut_sn);

    let hub_publisher = publisher_as_itself(infra_mesh_node(&pinned_hub)?)?;
    let verified =
        VerifiedRegistrarCutNotice::admit(&hub_publisher, notice.clone(), &trusted_hubs)?;
    assert_eq!(verified.controller(), &controller);
    assert_eq!(verified.device(), &cut_device);
    assert_eq!(verified.kel_sn(), cut_sn);
    assert_eq!(verified.publisher(), &pinned_hub);

    let stranger_publisher = publisher_as_itself(infra_mesh_node(&unpinned_hub)?)?;
    assert_eq!(
        VerifiedRegistrarCutNotice::admit(&stranger_publisher, notice.clone(), &trusted_hubs),
        Err(HubNoticeRefusal::UntrustedHubPublisher)
    );

    let device_publisher = publisher_as_itself(device_mesh_node(&cut_device)?)?;
    let delegated_on_hub =
        publisher_with_principal(infra_mesh_node(&pinned_hub)?, controller.to_qb64().parse()?)?;
    for non_infra in [&device_publisher, &delegated_on_hub] {
        assert_eq!(
            VerifiedRegistrarCutNotice::admit(non_infra, notice.clone(), &trusted_hubs),
            Err(HubNoticeRefusal::PublisherNotInfrastructure)
        );
    }
    Ok(())
}

#[test]
fn tel_cesr_range_advances_cursor_and_completes() -> TestOutcome {
    let sample_frame = CesrFrame::new(Bytes::from_static(b"telframe"))?;
    let non_empty = FrameBatch::new(vec![sample_frame.clone()])?;
    let empty = FrameBatch::new(Vec::new())?;

    let asked = TelCesrRangeQuery {
        registry_said: sample_event_said(20)?,
        cursor: TelStreamCursor {
            after_stream_version: 5,
        },
        limit: TelRangeLimit::new(16)?,
    };

    let page = TelCesrRange::new(
        non_empty.clone(),
        TelRangeCompleteness::More {
            resume_cursor: TelStreamCursor {
                after_stream_version: 8,
            },
        },
    )?;
    assert_eq!(page.frames(), &non_empty);
    assert_eq!(
        page.completeness(),
        TelRangeCompleteness::More {
            resume_cursor: TelStreamCursor {
                after_stream_version: 8,
            },
        }
    );
    assert_eq!(
        page.next_query(&asked)?,
        Some(TelCesrRangeQuery {
            registry_said: asked.registry_said.clone(),
            cursor: TelStreamCursor {
                after_stream_version: 8,
            },
            limit: asked.limit,
        })
    );

    let decoded_page: TelCesrRange = cbor_decode(&cbor_encode(&page)?)?;
    assert_eq!(decoded_page, page);
    assert_eq!(decoded_page.into_frames(), non_empty);

    for batch in [empty, FrameBatch::new(vec![sample_frame])?] {
        let complete = TelCesrRange::new(batch, TelRangeCompleteness::Complete)?;
        assert_eq!(complete.next_query(&asked)?, None);
    }
    Ok(())
}

#[test]
fn tel_cesr_range_rejects_empty_more_and_non_advancing_cursor() -> TestOutcome {
    let non_empty = FrameBatch::new(vec![CesrFrame::new(Bytes::from_static(b"telframe"))?])?;
    let empty = FrameBatch::new(Vec::new())?;
    let asked = TelCesrRangeQuery {
        registry_said: sample_event_said(21)?,
        cursor: TelStreamCursor {
            after_stream_version: 5,
        },
        limit: TelRangeLimit::new(16)?,
    };

    assert_eq!(
        TelCesrRange::new(
            empty,
            TelRangeCompleteness::More {
                resume_cursor: TelStreamCursor {
                    after_stream_version: 6,
                },
            }
        ),
        Err(TelRangeError::EmptyRangeClaimsMore)
    );

    let forged_empty_more = CborValue::Map(vec![
        (
            CborValue::Text("frames".to_owned()),
            CborValue::Array(Vec::new()),
        ),
        (
            CborValue::Text("completeness".to_owned()),
            CborValue::Map(vec![(
                CborValue::Text("More".to_owned()),
                CborValue::Map(vec![(
                    CborValue::Text("resume_cursor".to_owned()),
                    CborValue::Map(vec![(
                        CborValue::Text("after_stream_version".to_owned()),
                        CborValue::Integer(6.into()),
                    )]),
                )]),
            )]),
        ),
    ]);
    let forged_bytes = cbor_encode(&forged_empty_more)?;
    let Err(decode_err) = cbor_decode::<TelCesrRange>(&forged_bytes) else {
        return Err("empty More range must be rejected on CBOR decode".into());
    };
    assert!(
        decode_err
            .to_string()
            .contains(&TelRangeError::EmptyRangeClaimsMore.to_string()),
        "expected EmptyRangeClaimsMore message, got: {decode_err}"
    );

    for stale_version in [5_u64, 3_u64] {
        let stalled = TelCesrRange::new(
            non_empty.clone(),
            TelRangeCompleteness::More {
                resume_cursor: TelStreamCursor {
                    after_stream_version: stale_version,
                },
            },
        )?;
        assert_eq!(
            stalled.next_query(&asked),
            Err(TelRangeError::DidNotAdvance {
                asked_after: 5,
                resume_after: stale_version,
            })
        );
    }
    Ok(())
}

#[test]
fn kms_wire_cbor_round_trips_compactly_with_serde_bytes() -> TestOutcome {
    assert_eq!(KMS_UDS_WIRE_VERSION, 1);
    assert_eq!(MAX_KMS_UDS_FRAME_BYTES, 262_144);

    let sign_envelope = KmsWireEnvelope {
        version: KMS_UDS_WIRE_VERSION,
        request_id: 77,
        message: KmsWireRequest::Sign {
            key_label: "witness-slot-0".to_owned(),
            payload: vec![0xab; 1024],
        },
    };
    let sign_cbor = cbor_encode(&sign_envelope)?;
    assert!(
        sign_cbor.len() < 1_100,
        "1024B payload must encode in < 1,100 CBOR bytes, got {}",
        sign_cbor.len()
    );
    assert_eq!(
        cbor_decode::<KmsWireEnvelope<KmsWireRequest>>(&sign_cbor)?,
        sign_envelope
    );

    for request in [
        KmsWireRequest::PublicKey {
            key_label: "witness-slot-0".to_owned(),
        },
        KmsWireRequest::HealthCheck {
            key_label: "witness-slot-0".to_owned(),
        },
    ] {
        let envelope = KmsWireEnvelope {
            version: KMS_UDS_WIRE_VERSION,
            request_id: 78,
            message: request,
        };
        assert_eq!(
            cbor_decode::<KmsWireEnvelope<KmsWireRequest>>(&cbor_encode(&envelope)?)?,
            envelope
        );
    }

    for algorithm in [
        KmsSignatureAlgorithm::Ed25519,
        KmsSignatureAlgorithm::EcdsaP256LowS,
        KmsSignatureAlgorithm::MlDsa65,
    ] {
        let signed = KmsWireEnvelope {
            version: KMS_UDS_WIRE_VERSION,
            request_id: 99,
            message: KmsWireReply::Signed {
                algorithm,
                raw_signature: vec![0xcd; 3_309],
            },
        };
        let signed_bytes = cbor_encode(&signed)?;
        assert!(signed_bytes.len() < 3_400);
        assert_eq!(
            cbor_decode::<KmsWireEnvelope<KmsWireReply>>(&signed_bytes)?,
            signed
        );

        for reply in [
            KmsWireReply::PublicKey {
                algorithm,
                verifying_key_qb64: "Bsample".to_owned(),
            },
            KmsWireReply::Healthy {
                algorithm,
                slot_description: "SoftHSMv2 slot 0".to_owned(),
            },
            KmsWireReply::Refused {
                reason: "token unplugged".to_owned(),
            },
        ] {
            let envelope = KmsWireEnvelope {
                version: KMS_UDS_WIRE_VERSION,
                request_id: 100,
                message: reply,
            };
            assert_eq!(
                cbor_decode::<KmsWireEnvelope<KmsWireReply>>(&cbor_encode(&envelope)?)?,
                envelope
            );
        }
    }
    Ok(())
}

#[test]
fn kms_wire_cbor_denies_unknown_fields() -> TestOutcome {
    let envelope_with_extra = CborValue::Map(vec![
        (
            CborValue::Text("version".to_owned()),
            CborValue::Integer(1.into()),
        ),
        (
            CborValue::Text("request_id".to_owned()),
            CborValue::Integer(1.into()),
        ),
        (
            CborValue::Text("message".to_owned()),
            CborValue::Map(vec![(
                CborValue::Text("HealthCheck".to_owned()),
                CborValue::Map(vec![(
                    CborValue::Text("key_label".to_owned()),
                    CborValue::Text("k0".to_owned()),
                )]),
            )]),
        ),
        (
            CborValue::Text("extra_envelope_field".to_owned()),
            CborValue::Bool(true),
        ),
    ]);
    assert!(
        cbor_decode::<KmsWireEnvelope<KmsWireRequest>>(&cbor_encode(&envelope_with_extra)?)
            .is_err()
    );

    let request_with_extra = CborValue::Map(vec![(
        CborValue::Text("PublicKey".to_owned()),
        CborValue::Map(vec![
            (
                CborValue::Text("key_label".to_owned()),
                CborValue::Text("k0".to_owned()),
            ),
            (
                CborValue::Text("unexpected".to_owned()),
                CborValue::Integer(0.into()),
            ),
        ]),
    )]);
    assert!(cbor_decode::<KmsWireRequest>(&cbor_encode(&request_with_extra)?).is_err());

    let reply_with_extra = CborValue::Map(vec![(
        CborValue::Text("Refused".to_owned()),
        CborValue::Map(vec![
            (
                CborValue::Text("reason".to_owned()),
                CborValue::Text("denied".to_owned()),
            ),
            (
                CborValue::Text("unexpected".to_owned()),
                CborValue::Bool(false),
            ),
        ]),
    )]);
    assert!(cbor_decode::<KmsWireReply>(&cbor_encode(&reply_with_extra)?).is_err());
    Ok(())
}

#[test]
fn verified_witness_receipted_admit_rejects_mismatched_principal() -> TestOutcome {
    let witness_a = transport_node(0x71)?;
    let witness_b = transport_node(0x72)?;
    let controller = sample_controller(7)?;
    let notice = WitnessReceipted::new(
        controller.clone(),
        SequenceNo::new(2),
        sample_event_said(17)?,
        witness_a.clone(),
    );

    let controller_principal: PrincipalAid = controller.to_qb64().parse()?;
    let delegated_on_witness =
        publisher_with_principal(infra_mesh_node(&witness_a)?, controller_principal)?;
    let other_infra_on_witness = publisher_with_principal(
        infra_mesh_node(&witness_a)?,
        PrincipalAid::from(infra_mesh_node(&witness_b)?),
    )?;

    for mismatched in [&delegated_on_witness, &other_infra_on_witness] {
        assert_eq!(
            VerifiedWitnessReceipted::admit(mismatched, notice.clone()),
            Err(WitnessNoticeRefusal::PublisherNotInfrastructure)
        );
    }
    Ok(())
}

#[test]
fn redeem_auth_code_rpc_request_debug_redacts_pkce_code_verifier() -> TestOutcome {
    let secret_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-SUPER-SECRET";
    let request = RedeemAuthCodeRpcRequest {
        redemption_id: CommandSaid::parse(&format!("EF01{DIGEST_TAIL}"))?,
        code_hash_b64: "code-hash-visible".to_owned(),
        client_id: "client-visible".to_owned(),
        redirect_uri: "https://client.example/cb".to_owned(),
        pkce_code_verifier: secret_verifier.to_owned(),
    };

    let formatted = format!("{request:?}");
    assert!(
        formatted.contains("[REDACTED]"),
        "Debug output must contain [REDACTED], got: {formatted}"
    );
    assert!(
        !formatted.contains(secret_verifier) && !formatted.contains("SUPER-SECRET"),
        "Debug output must never leak pkce_code_verifier, got: {formatted}"
    );
    assert!(formatted.contains("client-visible"));
    Ok(())
}
