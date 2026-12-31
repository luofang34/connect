use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use connect_protocol::ProtocolError;
use connect_protocol::federation::*;
use connect_protocol::handshake::*;
use connect_protocol::identity::*;
use connect_protocol::passkey::*;
use connect_protocol::vectors::*;
use connect_protocol::wire::*;
use ed25519_dalek::{Signer, SigningKey};
use p256::ecdsa::{Signature as P256Sig, SigningKey as P256SigningKey};
use sha2::{Digest, Sha256};

fn sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn cred(id: u128, sk: &SigningKey, from: u64, until: u64) -> AppCredentialKey {
    AppCredentialKey {
        credential_id: id,
        public_key_hex: hex::encode(sk.verifying_key().to_bytes()),
        valid_from_s: from,
        valid_until_s: until,
        revoked: false,
    }
}

#[test]
fn wire_envelope_rejects_unknown_critical_and_version_and_allows_optional() {
    let mut env = golden_open_envelope();
    env.optional_fields
        .insert("ui_note".to_owned(), serde_json::json!("harmless-note"));
    let encoded = canonical_json_bytes(&env).unwrap();
    let decoded: WireEnvelope<WireMessage> = decode_envelope(&encoded).unwrap();
    assert_eq!(decoded.message_id, "vec-open-001");

    // Unknown critical field fails closed.
    let mut bad_crit = env.clone();
    bad_crit
        .critical_fields
        .push("future_mandatory_gate".to_owned());
    let err =
        decode_envelope::<WireMessage>(&canonical_json_bytes(&bad_crit).unwrap()).unwrap_err();
    assert_eq!(err.code(), "CONNECT_UNKNOWN_CRITICAL_FIELD");

    // Unsupported version fails closed.
    let mut bad_ver = env.clone();
    bad_ver.protocol_version = 99;
    let err = decode_envelope::<WireMessage>(&canonical_json_bytes(&bad_ver).unwrap()).unwrap_err();
    assert_eq!(err.code(), "CONNECT_UNSUPPORTED_VERSION");

    // Unknown top-level field fails closed.
    let bad_top = br#"{"protocol_version":1,"message_id":"x","payload":{"kind":"error_frame","code":"E","message":"m"},"sneaky":true}"#;
    let err = decode_envelope::<WireMessage>(bad_top).unwrap_err();
    assert_eq!(err.code(), "CONNECT_UNKNOWN_ENVELOPE_FIELD");

    // Print canonical digest check.
    let digest = compute_golden_open_envelope_sha256().unwrap();
    assert_eq!(
        digest, GOLDEN_OPEN_ENVELOPE_SHA256,
        "actual digest: {digest}"
    );
}

#[test]
fn channel_bound_handshake_binds_transport_keys_and_rotation_preserves_identity() {
    let server_sk = sk(1);
    let client_sk = sk(2);
    let server_tk = [0x11u8; 32];
    let client_tk = [0x22u8; 32];
    let rotated_client_tk = [0x33u8; 32];
    let client_nonce = [0xAAu8; 32];
    let server_nonce = [0xBBu8; 32];
    let server_cred = cred(100, &server_sk, 0, 1000);
    let client_cred = cred(200, &client_sk, 0, 1000);

    let init = HandshakeInit {
        protocol_version: PROTOCOL_VERSION,
        client_nonce_hex: hex::encode(client_nonce),
        client_transport_key_hex: hex::encode(client_tk),
        client_principal_id: 10,
        client_device_id: 20,
        client_credential_id: 200,
    };

    let resp = sign_handshake_response(
        &init,
        &client_tk,
        &server_tk,
        &server_nonce,
        1,
        2,
        100,
        &server_sk,
    )
    .unwrap();
    verify_handshake_response(&init, &resp, &client_tk, &server_tk, &server_cred, 50).unwrap();

    let confirm = sign_handshake_confirm(&init, &resp, &client_tk, &server_tk, &client_sk).unwrap();
    let binding = verify_handshake_confirm(
        &init,
        &resp,
        &confirm,
        &client_tk,
        &server_tk,
        &client_cred,
        50,
    )
    .unwrap();
    assert_eq!(binding.client_principal_id, 10);
    assert_eq!(binding.client_device_id, 20);

    // Replay onto a different transport key MUST fail closed.
    let err = verify_handshake_confirm(
        &init,
        &resp,
        &confirm,
        &rotated_client_tk,
        &server_tk,
        &client_cred,
        50,
    )
    .unwrap_err();
    assert_eq!(err.code(), "CONNECT_TRANSPORT_KEY_MISMATCH");

    // Device transport key rotation preserves PrincipalId and DeviceId while rejecting old key.
    let mut rec = DeviceIdentityRecord {
        principal_id: 10,
        device_id: 20,
        display_name: "laptop".to_owned(),
        active_credential: client_cred,
        previous_credentials: Vec::new(),
        active_transport_key: TransportEndpointKey {
            endpoint_key_hex: hex::encode(client_tk),
            bound_at_s: 10,
            revoked: false,
        },
        previous_transport_keys: Vec::new(),
        removed: false,
        revision: 1,
    };
    assert!(rec.accepts_transport_key(&client_tk));
    rec.rotate_transport_key(rotated_client_tk, 50).unwrap();
    assert_eq!(rec.principal_id, 10);
    assert_eq!(rec.device_id, 20);
    assert!(!rec.accepts_transport_key(&client_tk));
    assert!(rec.accepts_transport_key(&rotated_client_tk));
}

fn build_auth_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

fn make_client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "type": kind,
        "challenge": challenge,
        "origin": origin,
    }))
    .unwrap()
}

#[test]
fn passkey_es256_and_ed25519_positive_and_negative_vectors() {
    let rp_id = "127.0.0.1";
    let origin = "http://127.0.0.1:41234";
    let challenge_b64 = URL_SAFE_NO_PAD.encode([0x5Au8; 32]);
    let challenge = PasskeyChallenge {
        challenge_b64url: challenge_b64.clone(),
        rp_id: rp_id.to_owned(),
        expected_origin: origin.to_owned(),
        purpose: PasskeyPurpose::OperatorStepUp,
        expires_at_s: 200,
    };

    // P-256 (ES256) synthetic authenticator.
    let p256_sk = P256SigningKey::from_slice(&[0x42u8; 32]).unwrap();
    let p256_vk_bytes = p256_sk.verifying_key().to_encoded_point(true);
    let mut reg = RegisteredPasskey {
        passkey_id: 1,
        owner_principal_id: 77,
        rp_id: rp_id.to_owned(),
        allowed_origins: vec![origin.to_owned()],
        credential_id_b64url: URL_SAFE_NO_PAD.encode(b"cred-p256-001"),
        public_key: PasskeyPublicKey::Es256(hex::encode(p256_vk_bytes.as_bytes())),
        sign_count: 5,
        require_uv: true,
        enabled: true,
    };

    let sign_p256 = |flags: u8, count: u32, cd_origin: &str, cd_rp: &str| {
        let auth_data = build_auth_data(cd_rp, flags, count);
        let client_data = make_client_data("webauthn.get", &challenge_b64, cd_origin);
        let mut payload = auth_data.clone();
        payload.extend_from_slice(&Sha256::digest(&client_data));
        let sig: P256Sig = p256_sk.sign(&payload);
        WebAuthnAssertion {
            credential_id_b64url: reg.credential_id_b64url.clone(),
            client_data_json_b64url: URL_SAFE_NO_PAD.encode(&client_data),
            authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth_data),
            signature_b64url: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
        }
    };

    // Valid UP + UV + monotonic signCount.
    let res = verify_passkey_assertion(&reg, &challenge, &sign_p256(0x05, 6, origin, rp_id), 100)
        .unwrap();
    assert_eq!(res.new_sign_count, 6);
    assert!(!res.grants_resource_access);
    assert!(!res.confers_root_ownership);
    reg.sign_count = res.new_sign_count;

    // Missing UV rejected.
    let err = verify_passkey_assertion(&reg, &challenge, &sign_p256(0x01, 7, origin, rp_id), 100)
        .unwrap_err();
    assert_eq!(err, ProtocolError::PasskeyUvRequired);

    // Missing UP rejected.
    let err = verify_passkey_assertion(&reg, &challenge, &sign_p256(0x04, 7, origin, rp_id), 100)
        .unwrap_err();
    assert_eq!(err, ProtocolError::PasskeyUpRequired);

    // Wrong RP ID hash rejected.
    let err = verify_passkey_assertion(
        &reg,
        &challenge,
        &sign_p256(0x05, 7, origin, "evil.example.test"),
        100,
    )
    .unwrap_err();
    assert_eq!(err, ProtocolError::PasskeyRpMismatch);

    // Wrong origin rejected.
    let err = verify_passkey_assertion(
        &reg,
        &challenge,
        &sign_p256(0x05, 7, "http://evil.example.test", rp_id),
        100,
    )
    .unwrap_err();
    assert_eq!(err.code(), "CONNECT_PASSKEY_ORIGIN_MISMATCH");

    // SignCount replay/rollback rejected.
    let err = verify_passkey_assertion(&reg, &challenge, &sign_p256(0x05, 6, origin, rp_id), 100)
        .unwrap_err();
    assert_eq!(err.code(), "CONNECT_PASSKEY_SIGN_COUNT_REPLAY");

    // Ed25519 synthetic authenticator.
    let ed_sk = sk(9);
    let ed_reg = RegisteredPasskey {
        passkey_id: 2,
        owner_principal_id: 77,
        rp_id: rp_id.to_owned(),
        allowed_origins: vec![origin.to_owned()],
        credential_id_b64url: URL_SAFE_NO_PAD.encode(b"cred-ed-002"),
        public_key: PasskeyPublicKey::Ed25519(hex::encode(ed_sk.verifying_key().to_bytes())),
        sign_count: 0,
        require_uv: true,
        enabled: true,
    };
    let auth_data = build_auth_data(rp_id, 0x05, 1);
    let client_data = make_client_data("webauthn.get", &challenge_b64, origin);
    let mut payload = auth_data.clone();
    payload.extend_from_slice(&Sha256::digest(&client_data));
    let ed_sig = ed_sk.sign(&payload);
    let ed_assertion = WebAuthnAssertion {
        credential_id_b64url: ed_reg.credential_id_b64url.clone(),
        client_data_json_b64url: URL_SAFE_NO_PAD.encode(&client_data),
        authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth_data),
        signature_b64url: URL_SAFE_NO_PAD.encode(ed_sig.to_bytes()),
    };
    let ed_res = verify_passkey_assertion(&ed_reg, &challenge, &ed_assertion, 100).unwrap();
    assert_eq!(ed_res.new_sign_count, 1);
    assert!(!ed_res.confers_root_ownership);
}

#[test]
fn openid_federation_1_1_chain_verification_and_no_business_grant_denial() {
    let anchor_sk = sk(11);
    let inter_sk = sk(12);
    let leaf_sk = sk(13);
    let rogue_sk = sk(14);

    let anchor_id = EntityId("https://anchor.example.test".to_owned());
    let inter_id = EntityId("https://inter.example.test".to_owned());
    let leaf_id = EntityId("https://leaf.example.test".to_owned());
    let profile_uri = "https://profiles.example.test/service-share/v1".to_owned();

    let mut anchor_stmt = EntityStatement {
        issuer: anchor_id.clone(),
        subject: anchor_id.clone(),
        key_id: "anchor-k1".to_owned(),
        subject_public_key_hex: hex::encode(anchor_sk.verifying_key().to_bytes()),
        issued_at_s: 100,
        expires_at_s: 500,
        authority_hints: vec![],
        metadata_policy: Some(MetadataPolicy {
            profile_uri: Some(profile_uri.clone()),
            allowed_scopes: vec!["service.open".to_owned(), "service.renew".to_owned()],
            required_trust_marks: vec!["https://marks.example.test/verified-org".to_owned()],
            forbid_implicit_forwarding: true,
            max_grant_ttl_s: Some(3600),
        }),
        trust_marks: vec![],
        critical_extensions: vec!["metadata_policy_v1".to_owned()],
        signature_hex: String::new(),
    };
    anchor_stmt.sign(&anchor_sk).unwrap();

    let mut inter_stmt = EntityStatement {
        issuer: anchor_id.clone(),
        subject: inter_id.clone(),
        key_id: "anchor-k1".to_owned(),
        subject_public_key_hex: hex::encode(inter_sk.verifying_key().to_bytes()),
        issued_at_s: 100,
        expires_at_s: 450,
        authority_hints: vec![AuthorityHint(anchor_id.clone())],
        metadata_policy: Some(MetadataPolicy {
            profile_uri: Some(profile_uri.clone()),
            allowed_scopes: vec!["service.open".to_owned()],
            required_trust_marks: vec![],
            forbid_implicit_forwarding: true,
            max_grant_ttl_s: Some(900),
        }),
        trust_marks: vec![],
        critical_extensions: vec![],
        signature_hex: String::new(),
    };
    inter_stmt.sign(&anchor_sk).unwrap();

    let mut tm = TrustMark {
        id: "https://marks.example.test/verified-org".to_owned(),
        issuer: anchor_id.clone(),
        subject: leaf_id.clone(),
        key_id: "anchor-k1".to_owned(),
        issued_at_s: 100,
        expires_at_s: 400,
        signature_hex: String::new(),
    };
    tm.sign(&anchor_sk).unwrap();

    let mut leaf_stmt = EntityStatement {
        issuer: inter_id.clone(),
        subject: leaf_id.clone(),
        key_id: "inter-k1".to_owned(),
        subject_public_key_hex: hex::encode(leaf_sk.verifying_key().to_bytes()),
        issued_at_s: 100,
        expires_at_s: 420,
        authority_hints: vec![AuthorityHint(inter_id.clone())],
        metadata_policy: None,
        trust_marks: vec![tm],
        critical_extensions: vec!["trust_mark_v1".to_owned()],
        signature_hex: String::new(),
    };
    leaf_stmt.sign(&inter_sk).unwrap();

    let policy = FederationPolicy {
        pinned_anchors: vec![TrustAnchor {
            entity_id: anchor_id.clone(),
            key_id: "anchor-k1".to_owned(),
            public_key_hex: hex::encode(anchor_sk.verifying_key().to_bytes()),
        }],
        max_chain_depth: 4,
        max_clock_skew_s: 5,
        required_profile_uri: Some(profile_uri),
        required_trust_marks: vec!["https://marks.example.test/verified-org".to_owned()],
    };

    let chain = TrustChain {
        anchor_statement: anchor_stmt.clone(),
        intermediates: vec![inter_stmt.clone()],
        leaf: leaf_stmt.clone(),
    };

    let verified = verify_trust_chain(&chain, &policy, 200).unwrap();
    assert_eq!(verified.trust_layer, TrustLayer::OpenIdFederationMetadata);
    assert_eq!(verified.effective_policy.max_grant_ttl_s, Some(900));
    assert_eq!(
        verified.effective_policy.allowed_scopes,
        vec!["service.open"]
    );

    // Valid org chain WITHOUT a business grant MUST still deny resource access.
    let err = evaluate_federation_resource_access(&verified, false).unwrap_err();
    assert_eq!(err.code(), "CONNECT_FED_NO_BUSINESS_GRANT");
    evaluate_federation_resource_access(&verified, true).unwrap();

    // Expired chain rejected.
    let err = verify_trust_chain(&chain, &policy, 450).unwrap_err();
    assert_eq!(err.code(), "CONNECT_FED_STATEMENT_EXPIRED");

    // Unknown anchor rejected.
    let mut bad_policy = policy.clone();
    bad_policy.pinned_anchors[0].public_key_hex = hex::encode(rogue_sk.verifying_key().to_bytes());
    let err = verify_trust_chain(&chain, &bad_policy, 200).unwrap_err();
    assert_eq!(err.code(), "CONNECT_FED_UNTRUSTED_ANCHOR");

    // Conflicting path mixing rejected.
    let mut bad_chain = chain.clone();
    bad_chain.leaf.issuer = anchor_id;
    bad_chain.leaf.sign(&anchor_sk).unwrap();
    let err = verify_trust_chain(&bad_chain, &policy, 200).unwrap_err();
    assert_eq!(err.code(), "CONNECT_FED_CONFLICTING_PATHS");

    // Depth exceeded rejected.
    let mut shallow = policy.clone();
    shallow.max_chain_depth = 2;
    let err = verify_trust_chain(&chain, &shallow, 200).unwrap_err();
    assert_eq!(err.code(), "CONNECT_FED_DEPTH_EXCEEDED");
}
