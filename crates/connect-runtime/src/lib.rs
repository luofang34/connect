//! Local runtime for Sokoly Connect: durable atomic store, transactional policy engine,
//! strict loopback service allowlist, two metered demo services, and live Iroh QUIC transport.

pub mod demo_services;
pub mod engine;
pub mod service_policy;
pub mod store;
pub mod transport;

pub use demo_services::{DemoService, DemoServicePair};
pub use engine::{ConnectRuntime, RedeemOutcome, SystemClock};
pub use service_policy::{ValidatedLocalTarget, validate_http_request, validate_local_target};
pub use store::{
    AuditEntry, FileDurableStore, InMemoryStore, LocalNodeIdentity, RuntimeState, RuntimeStore,
};
pub use transport::{
    ClientHandshakeOutcome, ClientSession, ProviderHandle, TransportConfig, connect_and_handshake,
    generate_key_seed, perform_client_redemption, perform_client_service_request, start_provider,
};
