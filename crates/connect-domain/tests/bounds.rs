use connect_domain::{
    ids::*,
    scope::{Operation::*, *},
};
use core::num::NonZeroU128;

fn sample() -> Bounds {
    let one = NonZeroU128::MIN;
    Bounds {
        scope: Scope {
            context: Context::Network(
                NetworkId(one),
                NetworkMembershipId(one),
                NetworkPolicyId(one),
            ),
            subject: PrincipalId(one),
            device: DeviceId(one),
            operation: OpenService(ServiceId(one)),
        },
        revision: 3,
        starts_at_s: 5,
        grant_until_s: 30,
        credential_until_s: 25,
        session_until_s: 20,
        lease_until_s: 15,
    }
}

#[test]
fn exact_operation_only() {
    let mut b = sample();
    let i = NonZeroU128::MIN;
    let (n, r, g) = (NetworkId(i), RouteId(i), GatewayId(i));
    let actions = [
        OpenService(ServiceId(i)),
        ManageDevice(DeviceId(i)),
        ManageNetwork(n),
        Advertise(n, r, g),
        UseSubnet(n, r, g),
        UseExit(n, g),
        Join(n),
    ];
    for issued in actions {
        b.scope.operation = issued;
        for op in actions {
            let request = Scope {
                operation: op,
                ..b.scope
            };
            assert_eq!(b.fits(request, 3, 5), issued == op && op != Join(n));
        }
    }
    b.scope.context = Context::Personal(b.scope.subject);
    assert!(b.fits(b.scope, 3, 5));
    b.scope.operation = UseExit(n, g);
    assert!(!b.fits(b.scope, 3, 5));
}

#[test]
fn isolation_and_revision_fences() {
    let mut b = sample();
    let other = NonZeroU128::MAX;
    let one = NonZeroU128::MIN;
    for req in [
        Scope {
            subject: PrincipalId(other),
            ..b.scope
        },
        Scope {
            device: DeviceId(other),
            ..b.scope
        },
        Scope {
            operation: OpenService(ServiceId(other)),
            ..b.scope
        },
        Scope {
            context: Context::Network(
                NetworkId(other),
                NetworkMembershipId(one),
                NetworkPolicyId(one),
            ),
            ..b.scope
        },
        Scope {
            context: Context::Network(
                NetworkId(one),
                NetworkMembershipId(other),
                NetworkPolicyId(one),
            ),
            ..b.scope
        },
        Scope {
            context: Context::Network(
                NetworkId(one),
                NetworkMembershipId(one),
                NetworkPolicyId(other),
            ),
            ..b.scope
        },
    ] {
        assert!(!b.fits(req, 3, 5));
    }
    assert!(!b.fits(b.scope, 4, 5));
    assert!(!b.fits(b.scope, 2, 5));
    b.scope.operation = UseExit(NetworkId(other), GatewayId(one));
    assert!(!b.fits(b.scope, 3, 5));
}

#[test]
fn any_deadline_can_stop_the_session() {
    let b = Bounds {
        lease_until_s: 40,
        ..sample()
    };
    for cut in [
        Bounds {
            grant_until_s: 15,
            ..b
        },
        Bounds {
            credential_until_s: 15,
            ..b
        },
        Bounds {
            session_until_s: 15,
            ..b
        },
        sample(),
    ] {
        for now in [0, 4, 5, 14, 15, 16, u64::MAX] {
            assert_eq!(cut.fits(cut.scope, 3, now), (5..15).contains(&now));
        }
    }
}
