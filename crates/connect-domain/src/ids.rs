//! Opaque ID categories. The caller supplies existing identifiers. This is not an ID generator.
use core::num::NonZeroU128;

macro_rules! identifiers {
    ($($name:ident),+ $(,)?) => {
        $(
            #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
    InvitationId,
    PasskeyId,
    EnforcementReceiptId,
    NetworkId,
    NetworkMembershipId,
    NetworkPolicyId,
    RouteId,
    GatewayId,
);
