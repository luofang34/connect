//! Synthetic check that the portable prefilter actually runs in a browser.
#![forbid(unsafe_code)]
use connect_domain::{ids::*, scope::*};
use core::num::NonZeroU128;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn sample(now_s: u32, revision: u32, ask_for_exit: bool) -> bool {
    let one = NonZeroU128::MIN;
    let n = NetworkId(one);
    let mut s = Scope {
        context: Context::Network(n, NetworkMembershipId(one), NetworkPolicyId(one)),
        subject: PrincipalId(one),
        device: DeviceId(one),
        operation: Operation::OpenService(ServiceId(one)),
    };
    let b = Bounds {
        scope: s,
        revision: 3,
        starts_at_s: 5,
        grant_until_s: 30,
        credential_until_s: 25,
        session_until_s: 20,
        lease_until_s: 15,
    };
    if ask_for_exit {
        s.operation = Operation::UseExit(n, GatewayId(one));
    }
    b.fits(s, revision.into(), now_s.into())
}
