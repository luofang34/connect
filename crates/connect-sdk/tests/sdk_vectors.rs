use connect_domain::ids::GrantId;
use connect_protocol::{
    PasskeyChallenge, PasskeyPublicKey, PasskeyPurpose, WebAuthnAssertion, decode_envelope,
    vectors::*,
};
use connect_sdk::*;

#[test]
fn sdk_conformance_catalog_and_golden_digest() {
    let vectors = conformance::conformance_vectors();
    assert!(vectors.len() >= 10);
    assert!(vectors.iter().any(|v| v.expect_allow));
    assert!(vectors.iter().any(|v| !v.expect_allow));
    assert!(
        vectors
            .iter()
            .any(|v| v.expected_error_code == Some("CONNECT_FED_NO_BUSINESS_GRANT"))
    );
    assert!(
        vectors
            .iter()
            .any(|v| v.expected_error_code == Some("CONNECT_PASSKEY_UV_REQUIRED"))
    );
    let _ = (
        SDK_VERSION,
        PROTOCOL_VERSION,
        PasskeyPurpose::OperatorStepUp,
        PasskeyPublicKey::Ed25519(String::new()),
        std::any::type_name::<PasskeyChallenge>(),
        std::any::type_name::<WebAuthnAssertion>(),
        std::any::type_name::<GrantId>(),
    );
    let env = golden_open_envelope();
    let bytes = connect_protocol::canonical_json_bytes(&env).unwrap();
    let decoded: WireEnvelope<WireMessage> = decode_envelope(&bytes).unwrap();
    assert_eq!(decoded.message_id, "vec-open-001");
}
