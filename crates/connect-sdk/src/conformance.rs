//! Positive and negative SDK conformance vector specifications (portable across native & WASM).
use connect_protocol::vectors::GOLDEN_OPEN_ENVELOPE_SHA256;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkConformanceVector {
    pub id: &'static str,
    pub description: &'static str,
    pub expect_allow: bool,
    pub expected_error_code: Option<&'static str>,
}

/// Built-in SDK conformance vector catalog covering positive and negative security invariants.
#[must_use]
pub fn conformance_vectors() -> Vec<SdkConformanceVector> {
    vec![
        SdkConformanceVector {
            id: "SDK-01",
            description: "Allowlisted loopback service registration and scoped grant open within half-open UTC bounds",
            expect_allow: true,
            expected_error_code: None,
        },
        SdkConformanceVector {
            id: "SDK-02",
            description: "Non-loopback or wildcard service target rejected",
            expect_allow: false,
            expected_error_code: Some("CONNECT_INVALID_SERVICE_TARGET"),
        },
        SdkConformanceVector {
            id: "SDK-03",
            description: "Unknown critical wire field rejected fail-closed",
            expect_allow: false,
            expected_error_code: Some("CONNECT_UNKNOWN_CRITICAL_FIELD"),
        },
        SdkConformanceVector {
            id: "SDK-04",
            description: "Grant with mandatory restriction fails closed when hook is missing",
            expect_allow: false,
            expected_error_code: Some("CONNECT_MANDATORY_RESTRICTION_REJECTED"),
        },
        SdkConformanceVector {
            id: "SDK-05",
            description: "Open at exact exclusive effective deadline (now_s == deadline) rejected",
            expect_allow: false,
            expected_error_code: Some("CONNECT_GRANT_EXPIRED"),
        },
        SdkConformanceVector {
            id: "SDK-06",
            description: "Valid OpenID Federation 1.1 chain without business grant denied",
            expect_allow: false,
            expected_error_code: Some("CONNECT_FED_NO_BUSINESS_GRANT"),
        },
        SdkConformanceVector {
            id: "SDK-07",
            description: "Passkey assertion without UV flag for operator step-up rejected",
            expect_allow: false,
            expected_error_code: Some("CONNECT_PASSKEY_UV_REQUIRED"),
        },
        SdkConformanceVector {
            id: "SDK-08",
            description: "Passkey signCount replay/rollback rejected",
            expect_allow: false,
            expected_error_code: Some("CONNECT_PASSKEY_SIGN_COUNT_REPLAY"),
        },
        SdkConformanceVector {
            id: "SDK-09",
            description: "Altered or competing invitation redemption rejected",
            expect_allow: false,
            expected_error_code: Some("CONNECT_IDEMPOTENCY_CONFLICT"),
        },
        SdkConformanceVector {
            id: "SDK-10",
            description: "Revoked grant rejected after durable commit and restart",
            expect_allow: false,
            expected_error_code: Some("CONNECT_GRANT_REVOKED"),
        },
    ]
}

/// Returns the canonical wire envelope golden SHA-256 checked on both native and WASM targets.
#[must_use]
pub fn expected_golden_envelope_sha256() -> &'static str {
    GOLDEN_OPEN_ENVELOPE_SHA256
}
