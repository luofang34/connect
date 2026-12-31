use connect_domain::ids::GrantId;
use connect_protocol::AppCredentialKey;
use connect_runtime::{
    ConnectRuntime, DemoServicePair, FileDurableStore, InMemoryStore, LocalNodeIdentity,
    SystemClock, TransportConfig, connect_and_handshake, generate_key_seed,
    perform_client_redemption, perform_client_service_request, start_provider,
    validate_http_request, validate_local_target,
};
use connect_sdk::{
    ConnectSdk, EnforcementState, GrantRequest, MandatoryRestrictionHook, ManualClock, OpenRequest,
    RenewRequest, RevokeRequest, SdkError, ServiceRegistration,
};
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;
use std::num::NonZeroU128;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_node(pid: u128, did: u128, cid: u128, name: &str, seed: u8) -> (LocalNodeIdentity, String) {
    let app_sk = SigningKey::from_bytes(&[seed; 32]);
    let app_pk_hex = hex::encode(app_sk.verifying_key().to_bytes());
    let transport_seed = [seed.wrapping_add(100); 32];
    let iroh_sk = iroh::SecretKey::from_bytes(&transport_seed);
    let tk_hex = hex::encode(iroh_sk.public().as_bytes());
    (
        LocalNodeIdentity {
            principal_id: pid,
            device_id: did,
            credential_id: cid,
            display_name: name.to_owned(),
            app_signing_key_hex: hex::encode([seed; 32]),
            transport_secret_key_hex: hex::encode(transport_seed),
            transport_public_key_hex: tk_hex,
            created_at_s: 100,
        },
        app_pk_hex,
    )
}

#[test]
fn strict_loopback_service_allowlist_and_http_guards() {
    assert!(validate_local_target("http://127.0.0.1:8080").is_ok());
    assert!(validate_local_target("http://[::1]:9000").is_ok());
    assert!(validate_local_target("127.0.0.1:5000").is_ok());
    for bad in [
        "http://0.0.0.0:8080",
        "http://example.com:80",
        "http://192.168.1.10:8080",
        "https://127.0.0.1:443",
        "http://127.0.0.1:0",
        "http://user:pass@127.0.0.1:8080",
        "http://127.0.0.1:8080/admin",
        "http://*.local:8080",
    ] {
        assert_eq!(
            validate_local_target(bad).unwrap_err().code(),
            "CONNECT_INVALID_SERVICE_TARGET",
            "should reject {bad}"
        );
    }
    assert!(validate_http_request("GET", "/status").is_ok());
    assert!(validate_http_request("CONNECT", "example.com:443").is_err());
    assert!(validate_http_request("GET", "/../secret").is_err());
    assert!(validate_http_request("GET", "http://evil.example/").is_err());
}

#[test]
fn single_use_redemption_idempotency_conflict_and_mandatory_hook() {
    let clock = ManualClock::new(100, 1000);
    let mut rt = ConnectRuntime::open(InMemoryStore::default(), clock).unwrap();
    let (owner_node, owner_pk) = make_node(1, 2, 3, "owner", 1);
    rt.initialize_local_node(owner_node, owner_pk).unwrap();
    let (guest_a, guest_a_pk) = make_node(10, 20, 30, "guest-a", 2);
    let (guest_b, guest_b_pk) = make_node(11, 21, 31, "guest-b", 3);
    rt.pair_device(
        guest_a.principal_id,
        Some(guest_a.device_id),
        Some(guest_a.credential_id),
        "guest-a".to_owned(),
        guest_a_pk,
        guest_a.transport_public_key_hex.clone(),
        3600,
    )
    .unwrap();
    rt.pair_device(
        guest_b.principal_id,
        Some(guest_b.device_id),
        Some(guest_b.credential_id),
        "guest-b".to_owned(),
        guest_b_pk,
        guest_b.transport_public_key_hex.clone(),
        3600,
    )
    .unwrap();

    let svc = rt
        .register_service(ServiceRegistration {
            service_id: 100,
            name: "status".to_owned(),
            local_target: "http://127.0.0.1:41001".to_owned(),
            allowed_profile_uri: None,
            mandatory_restrictions: Vec::new(),
            description: String::new(),
        })
        .unwrap();

    let inv = rt
        .invite_guest(1, svc.service_id, 60, 30, None, None, Vec::new())
        .unwrap();

    // First redemption succeeds.
    let first = rt
        .redeem_invitation(
            inv.invitation_id,
            svc.service_id,
            10,
            20,
            "idem-1",
            &BTreeMap::new(),
        )
        .unwrap();
    assert!(!first.idempotent_replay);

    // Lost-response retry by same recipient + same scope + same key returns ORIGINAL grant & deadline.
    rt.clock_mut().advance(5);
    let retry = rt
        .redeem_invitation(
            inv.invitation_id,
            svc.service_id,
            10,
            20,
            "idem-1",
            &BTreeMap::new(),
        )
        .unwrap();
    assert!(retry.idempotent_replay);
    assert_eq!(retry.grant.grant_id, first.grant.grant_id);
    assert_eq!(
        retry.grant.effective_deadline_s(),
        first.grant.effective_deadline_s()
    );

    // Altered idempotency key fails closed.
    let err = rt
        .redeem_invitation(
            inv.invitation_id,
            svc.service_id,
            10,
            20,
            "idem-other",
            &BTreeMap::new(),
        )
        .unwrap_err();
    assert_eq!(err.code(), "CONNECT_IDEMPOTENCY_CONFLICT");

    // Competing recipient fails closed.
    let err = rt
        .redeem_invitation(
            inv.invitation_id,
            svc.service_id,
            11,
            21,
            "idem-1",
            &BTreeMap::new(),
        )
        .unwrap_err();
    assert_eq!(err.code(), "CONNECT_INVITATION_ALREADY_REDEEMED");

    // Mandatory restriction hook fails closed when absent.
    let restricted_svc = rt
        .register_service(ServiceRegistration {
            service_id: 200,
            name: "restricted".to_owned(),
            local_target: "http://127.0.0.1:41002".to_owned(),
            allowed_profile_uri: None,
            mandatory_restrictions: vec!["dual_approval_required".to_owned()],
            description: String::new(),
        })
        .unwrap();
    let err = rt
        .issue_grant(GrantRequest {
            invitation_id: None,
            recipient_principal_id: 10,
            recipient_device_id: 20,
            service_id: restricted_svc.service_id,
            context_owner_principal_id: 1,
            starts_at_s: 100,
            grant_until_s: 200,
            credential_until_s: 200,
            session_until_s: 200,
            lease_until_s: 200,
            mandatory_restrictions: Vec::new(),
            restriction_metadata: BTreeMap::new(),
            idempotency_key: None,
        })
        .unwrap_err();
    assert_eq!(err.code(), "CONNECT_MANDATORY_RESTRICTION_REJECTED");

    struct ApproveIfPresent;
    impl MandatoryRestrictionHook for ApproveIfPresent {
        fn evaluate(
            &self,
            restriction: &str,
            _service_id: u128,
            _recipient_principal_id: u128,
            _recipient_device_id: u128,
            metadata: &BTreeMap<String, String>,
        ) -> Result<(), SdkError> {
            if restriction == "dual_approval_required"
                && metadata.get("approvals").map(String::as_str) == Some("a+b")
            {
                Ok(())
            } else {
                Err(SdkError::MandatoryRestrictionRejected(
                    "missing dual approval".to_owned(),
                ))
            }
        }
    }

    let mut rt_hook = rt.with_restriction_hook(Box::new(ApproveIfPresent));
    let mut meta = BTreeMap::new();
    meta.insert("approvals".to_owned(), "a+b".to_owned());
    let g = rt_hook
        .issue_grant(GrantRequest {
            invitation_id: None,
            recipient_principal_id: 10,
            recipient_device_id: 20,
            service_id: restricted_svc.service_id,
            context_owner_principal_id: 1,
            starts_at_s: 105,
            grant_until_s: 200,
            credential_until_s: 200,
            session_until_s: 200,
            lease_until_s: 200,
            mandatory_restrictions: Vec::new(),
            restriction_metadata: meta,
            idempotency_key: Some("restricted-1".to_owned()),
        })
        .unwrap();
    assert_eq!(g.service_id, 200);
}

#[test]
fn monotonic_anti_rollback_active_and_idle_revocation_and_restart_persistence() {
    let dir = temp_dir("sokoly-persist-test");
    let store = FileDurableStore::open(&dir).unwrap();
    let clock = ManualClock::new(1000, 0);
    let mut rt = ConnectRuntime::open(store, clock).unwrap();
    let (owner_node, owner_pk) = make_node(1, 2, 3, "owner", 1);
    rt.initialize_local_node(owner_node, owner_pk).unwrap();
    let (guest_node, guest_pk) = make_node(10, 20, 30, "guest", 2);
    rt.pair_device(
        10,
        Some(20),
        Some(30),
        "guest".to_owned(),
        guest_pk,
        guest_node.transport_public_key_hex.clone(),
        100,
    )
    .unwrap();
    rt.register_service(ServiceRegistration {
        service_id: 1,
        name: "svc1".to_owned(),
        local_target: "http://127.0.0.1:42001".to_owned(),
        allowed_profile_uri: None,
        mandatory_restrictions: Vec::new(),
        description: String::new(),
    })
    .unwrap();

    let grant = rt
        .issue_grant(GrantRequest {
            invitation_id: None,
            recipient_principal_id: 10,
            recipient_device_id: 20,
            service_id: 1,
            context_owner_principal_id: 1,
            starts_at_s: 1000,
            grant_until_s: 1030,
            credential_until_s: 1050,
            session_until_s: 1020,
            lease_until_s: 1010,
            mandatory_restrictions: Vec::new(),
            restriction_metadata: BTreeMap::new(),
            idempotency_key: None,
        })
        .unwrap();

    // Open active AND idle streams.
    let active = rt
        .open(OpenRequest {
            grant_id: grant.grant_id,
            session_id: 101,
            service_id: 1,
            recipient_principal_id: 10,
            recipient_device_id: 20,
            context_owner_principal_id: 1,
            session_binding_id_hex: "bind-a".to_owned(),
            is_idle: false,
        })
        .unwrap();
    let idle = rt
        .open(OpenRequest {
            grant_id: grant.grant_id,
            session_id: 102,
            service_id: 1,
            recipient_principal_id: 10,
            recipient_device_id: 20,
            context_owner_principal_id: 1,
            session_binding_id_hex: "bind-b".to_owned(),
            is_idle: true,
        })
        .unwrap();
    let active_rx = rt.subscribe_session_cancel(active.session_id).unwrap();
    let idle_rx = rt.subscribe_session_cancel(idle.session_id).unwrap();

    // Simulate wall-clock rollback while monotonic time passes the 10s lease.
    rt.clock_mut().rollback_utc(50, 11_000);
    assert_eq!(
        rt.check_session_alive(active.session_id)
            .unwrap_err()
            .code(),
        "CONNECT_MONOTONIC_DEADLINE_EXCEEDED"
    );
    // Renew fails after monotonic expiry.
    assert_eq!(
        rt.renew(RenewRequest {
            grant_id: grant.grant_id,
            session_id: active.session_id,
            requested_lease_until_s: 1020,
        })
        .unwrap_err()
        .code(),
        "CONNECT_MONOTONIC_DEADLINE_EXCEEDED"
    );

    // Manual revocation commits durable denial BEFORE acknowledgement and sends cancel to BOTH streams.
    let outcome = rt
        .revoke(RevokeRequest {
            grant_id: grant.grant_id,
            reason: "operator_revoke".to_owned(),
            step_up_verified: true,
        })
        .unwrap();
    assert!(outcome.durable_denial_committed);
    assert_eq!(outcome.receipts.len(), 2);
    assert!(
        outcome
            .receipts
            .iter()
            .all(|r| r.state == EnforcementState::Pending)
    );
    assert!(*active_rx.borrow());
    assert!(*idle_rx.borrow());

    // Mark one enforced and inspect via watch_enforcement.
    rt.record_enforcement_receipt(
        outcome.receipts[0].receipt_id,
        EnforcementState::Enforced,
        "stream closed".to_owned(),
    )
    .unwrap();
    let receipts = rt
        .watch_enforcement(GrantId(NonZeroU128::new(grant.grant_id).unwrap()))
        .unwrap();
    assert!(
        receipts
            .iter()
            .any(|r| r.state == EnforcementState::Enforced)
    );
    assert!(
        receipts
            .iter()
            .any(|r| r.state == EnforcementState::Pending)
    );

    // Remove device and rotate another device's transport key; verify persistence across restart.
    let (rot_node, rot_pk) = make_node(30, 40, 50, "rotatable", 3);
    rt.pair_device(
        30,
        Some(40),
        Some(50),
        "rotatable".to_owned(),
        rot_pk,
        rot_node.transport_public_key_hex.clone(),
        3600,
    )
    .unwrap();
    let new_tk = [0x77u8; 32];
    let rotated = rt.rotate_transport_key(40, new_tk).unwrap();
    assert_eq!(rotated.principal_id, 30);
    assert_eq!(rotated.device_id, 40);
    rt.remove_device(20).unwrap();

    drop(rt);

    // Reload from disk (simulates provider restart).
    let reopened = ConnectRuntime::open(
        FileDurableStore::open(&dir).unwrap(),
        ManualClock::new(1000, 0),
    )
    .unwrap();
    let mut reopened = reopened;
    assert_eq!(
        reopened
            .open(OpenRequest {
                grant_id: grant.grant_id,
                session_id: 999,
                service_id: 1,
                recipient_principal_id: 10,
                recipient_device_id: 20,
                context_owner_principal_id: 1,
                session_binding_id_hex: "bind-restart".to_owned(),
                is_idle: false,
            })
            .unwrap_err()
            .code(),
        "CONNECT_GRANT_REVOKED"
    );
    let dev20 = reopened.state().devices.get(&20).unwrap();
    assert!(dev20.removed);
    let dev40 = reopened.state().devices.get(&40).unwrap();
    assert_eq!(dev40.principal_id, 30);
    assert_eq!(dev40.device_id, 40);
    assert!(dev40.accepts_transport_key(&new_tk));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn live_iroh_two_metered_services_channel_bound_auth_and_rotation() {
    let demo = DemoServicePair::start().await.unwrap();
    let (owner_node, owner_pk) = make_node(1, 2, 3, "provider", 5);
    let (guest_node, guest_pk) = make_node(10, 20, 30, "guest", 6);

    let mut rt = ConnectRuntime::open(InMemoryStore::default(), SystemClock::new()).unwrap();
    let now_s = rt.now_utc_s();
    rt.initialize_local_node(owner_node, owner_pk.clone())
        .unwrap();
    rt.pair_device(
        guest_node.principal_id,
        Some(guest_node.device_id),
        Some(guest_node.credential_id),
        "guest".to_owned(),
        guest_pk.clone(),
        guest_node.transport_public_key_hex.clone(),
        3600,
    )
    .unwrap();
    rt.register_service(ServiceRegistration {
        service_id: 1,
        name: demo.service_one.name.clone(),
        local_target: demo.service_one.url(),
        allowed_profile_uri: None,
        mandatory_restrictions: Vec::new(),
        description: String::new(),
    })
    .unwrap();
    rt.register_service(ServiceRegistration {
        service_id: 2,
        name: demo.service_two.name.clone(),
        local_target: demo.service_two.url(),
        allowed_profile_uri: None,
        mandatory_restrictions: Vec::new(),
        description: String::new(),
    })
    .unwrap();
    let inv = rt
        .invite_guest(1, 1, 120, 60, Some(10), Some(20), Vec::new())
        .unwrap();

    let shared = Arc::new(Mutex::new(rt));
    let provider = start_provider(Arc::clone(&shared), TransportConfig::default())
        .await
        .unwrap();

    let server_cred = AppCredentialKey {
        credential_id: 3,
        public_key_hex: owner_pk,
        valid_from_s: 0,
        valid_until_s: now_s + 3600,
        revoked: false,
    };

    // 1. Live channel-bound handshake succeeds.
    let session = connect_and_handshake(
        &guest_node,
        Some(&server_cred),
        &provider.endpoint_id,
        Some(provider.listen_addr),
        &TransportConfig::default(),
        now_s,
    )
    .await
    .unwrap();

    // 2. Racing duplicate redemptions produce AT MOST ONE grant (same grant ID on idempotent replay).
    let (r1, r2) = tokio::join!(
        perform_client_redemption(&session, inv.invitation_id, 1, "race-key".to_owned()),
        perform_client_redemption(&session, inv.invitation_id, 1, "race-key".to_owned()),
    );
    let r1 = r1.unwrap();
    let r2 = r2.unwrap();
    assert!(r1.0 && r2.0);
    assert_eq!(r1.1, r2.1);
    let grant_id = r1.1.unwrap();

    // 3. Access to granted Service 1 succeeds; Service 2 is denied and receives strictly 0 hits!
    let body = perform_client_service_request(&session, grant_id, 1, "GET", "/status")
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("service-1-status-ok"), "got: {text}");
    assert_eq!(demo.service_one.hits(), 1);

    let err = perform_client_service_request(&session, grant_id, 2, "GET", "/private")
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("CONNECT_SCOPE_MISMATCH"),
        "got: {err}"
    );
    assert_eq!(
        demo.service_two.hits(),
        0,
        "Service 2 must receive ZERO hits!"
    );

    // 4. Transport key rotation rejects the old transport key on a fresh connection.
    let new_seed = generate_key_seed().unwrap();
    let new_iroh = iroh::SecretKey::from_bytes(&new_seed);
    let new_tk = *new_iroh.public().as_bytes();
    {
        let mut guard = shared.lock().await;
        let updated = guard
            .rotate_transport_key(guest_node.device_id, new_tk)
            .unwrap();
        assert_eq!(updated.principal_id, guest_node.principal_id);
        assert_eq!(updated.device_id, guest_node.device_id);
    }
    session.close().await;

    let old_conn_res = connect_and_handshake(
        &guest_node,
        Some(&server_cred),
        &provider.endpoint_id,
        Some(provider.listen_addr),
        &TransportConfig::default(),
        now_s,
    )
    .await;
    assert!(old_conn_res.is_err(), "old transport key must be rejected");

    let mut rotated_guest = guest_node.clone();
    rotated_guest.transport_secret_key_hex = hex::encode(new_seed);
    rotated_guest.transport_public_key_hex = hex::encode(new_tk);
    let new_session = connect_and_handshake(
        &rotated_guest,
        Some(&server_cred),
        &provider.endpoint_id,
        Some(provider.listen_addr),
        &TransportConfig::default(),
        now_s,
    )
    .await
    .unwrap();
    assert_eq!(new_session.server_principal_id, 1);

    new_session.close().await;
    provider.shutdown().await;
}
