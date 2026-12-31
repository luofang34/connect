//! Opaque ID categories. The caller supplies existing identifiers. This is not an ID generator.
use core::num::NonZeroU128;

macro_rules! identifiers {
    ($($name:ident),+ $(,)?) => {
        $(
            #[derive(Clone, Copy, PartialEq, Eq, Hash)]
            pub struct $name(pub NonZeroU128);
        )+
    };
}

identifiers!(
    PrincipalId,
    DeviceId,
    OrganizationId,
    ServiceId,
    CredentialId,
    GrantId,
    SessionId,
    NetworkId,
    NetworkMembershipId,
    NetworkPolicyId,
    RouteId,
    GatewayId,
);
