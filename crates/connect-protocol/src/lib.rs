//! Portable wire protocol, identity/credential separation, channel-bound handshake,
//! Passkey (WebAuthn) assertion verifier, and OpenID Federation 1.1 trust-chain verifier.
//!
//! No transport sockets, databases, or vendor discovery live here. This crate builds
//! identically on native targets and `wasm32-unknown-unknown`.

pub mod error;
pub mod federation;
pub mod handshake;
pub mod identity;
pub mod passkey;
pub mod vectors;
pub mod wire;

pub use error::ProtocolError;
pub use federation::{
    AuthorityHint, EntityId, EntityStatement, FederationPolicy, MetadataPolicy, TrustAnchor,
    TrustChain, TrustLayer, TrustMark, VerifiedFederationContext,
    evaluate_federation_resource_access, verify_trust_chain,
};
pub use handshake::{
    HANDSHAKE_DOMAIN_SEPARATOR, HandshakeConfirm, HandshakeInit, HandshakeResponse, HandshakeRole,
    SessionBinding, compute_handshake_transcript, sign_handshake_confirm, sign_handshake_response,
    verify_handshake_confirm, verify_handshake_response,
};
pub use identity::{AppCredentialKey, DeviceIdentityRecord, TransportEndpointKey};
pub use passkey::{
    PasskeyAlgorithm, PasskeyChallenge, PasskeyPublicKey, PasskeyPurpose,
    PasskeyVerificationResult, RegisteredPasskey, WebAuthnAssertion, verify_passkey_assertion,
};
pub use wire::{
    ALPN, KNOWN_CRITICAL_FIELDS, PROTOCOL_VERSION, WireEnvelope, WireMessage, canonical_json_bytes,
    canonical_sha256_hex, decode_envelope,
};
