//! One necessary check inside a provider. Never accept these facts from a request.
//! Scope matches are not authorizations. Authentication, ownership, binding, current
//! policy, revocation and downstream enforcement are separate mandatory checks.
use crate::ids::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    OpenService(ServiceId),
    ManageDevice(DeviceId),
    Join(NetworkId),
    ManageNetwork(NetworkId),
    Advertise(NetworkId, RouteId, GatewayId),
    UseSubnet(NetworkId, RouteId, GatewayId),
    UseExit(NetworkId, GatewayId),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    Personal(PrincipalId),
    Network(NetworkId, NetworkMembershipId, NetworkPolicyId),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub context: Context,
    pub subject: PrincipalId,
    pub device: DeviceId,
    pub operation: Operation,
}

impl Scope {
    #[must_use]
    pub fn consistent(self) -> bool {
        use Operation::*;
        match self.operation {
            OpenService(_) | ManageDevice(_) => true,
            Join(_) => matches!(self.context,Context::Personal(owner) if owner==self.subject),
            ManageNetwork(n) | Advertise(n, ..) | UseSubnet(n, ..) | UseExit(n, _) => {
                matches!(self.context,Context::Network(id, ..) if id==n)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    pub scope: Scope,
    pub revision: u64,
    pub starts_at_s: u64,
    pub grant_until_s: u64,
    pub credential_until_s: u64,
    pub session_until_s: u64,
    pub lease_until_s: u64,
}

impl Bounds {
    /// Returns the earliest exclusive UTC second deadline across grant, credential, session, and lease.
    #[must_use]
    pub fn effective_deadline_s(&self) -> u64 {
        self.grant_until_s
            .min(self.credential_until_s)
            .min(self.session_until_s)
            .min(self.lease_until_s)
    }

    /// A restrictive prefilter only. UTC seconds, half-open. Call with trusted
    /// time and revision, only after establishing freshness. No invitation clock.
    #[must_use]
    pub fn fits(&self, requested: Scope, current_revision: u64, now_s: u64) -> bool {
        self.scope.consistent()
            && self.scope == requested
            && self.revision != 0
            && self.revision == current_revision
            && self.starts_at_s <= now_s
            && now_s < self.effective_deadline_s()
    }
}
