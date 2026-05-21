//! RFC 7807 problem+json error type for the HTTP API.

use axum::{
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use dns_driver::DnsError;
use nsp_core::CoreError;
use nsp_db::DbError;
use nsp_netctl::NetctlError;
use nsp_proxy_driver::ProxyError;
use nsp_ss_driver::SsError;
use nsp_wg_driver::WgError;
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("unauthorized")]
    Unauthorized,

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("not found: {0}")]
    NotFoundDetail(String),

    #[error("not found")]
    NotFound,

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("{code}")]
    Code {
        code: &'static str,
        status: StatusCode,
    },

    #[error("{code}: {message}")]
    CodeMessage {
        code: &'static str,
        message: &'static str,
        status: StatusCode,
    },

    #[error("wg max peers exceeded: cap {cap}")]
    WgMaxPeersExceeded { cap: u32 },

    #[error("forbidden: {0}")]
    Forbidden(String),

    /// SSH-guard tripped on a user-submitted iptables rule. Returned as HTTP
    /// 409 with a JSON body `{ "code": "ssh-guard", "warn": "..." }` so the
    /// UI can render a dedicated confirmation dialog.
    #[error("ssh guard: {0}")]
    SshGuard(String),

    /// WG subnet change is blocked because peers already hold allowed_ips
    /// outside the proposed subnet. Returned as HTTP 409 with a JSON body
    /// `{ "code": "wg-subnet-conflict", "conflicts": ["peer-id", ...] }`.
    #[error("wg subnet conflict: {} peer(s)", .0.len())]
    SubnetConflict(Vec<String>),

    #[error("service unavailable: {0}")]
    Unavailable(String),

    #[error("rate limited")]
    RateLimited,

    #[error("internal error")]
    Internal,

    #[error(transparent)]
    Core(#[from] CoreError),

    #[error(transparent)]
    Db(DbError),

    #[error(transparent)]
    Ss(#[from] SsError),

    #[error(transparent)]
    Proxy(#[from] ProxyError),

    #[error(transparent)]
    Dns(DnsError),
}

impl From<DnsError> for ApiError {
    fn from(err: DnsError) -> Self {
        match err {
            // `InvalidUrl` is the driver's catch-all for configuration
            // problems an operator can fix (empty upstreams, wildcard
            // binds, unparseable upstream URLs, IPAM reservation
            // failures). Surface as 400 so the API echoes the message
            // back to the UI instead of swallowing it in a 500.
            DnsError::InvalidUrl(msg) | DnsError::UnsupportedScheme(msg) => Self::BadRequest(msg),
            DnsError::Unsupported(msg) => Self::BadRequest(msg.to_owned()),
            other => {
                tracing::error!(error = %other, "dns driver error");
                Self::Dns(other)
            }
        }
    }
}

impl From<DbError> for ApiError {
    fn from(err: DbError) -> Self {
        match err {
            DbError::NotFound => Self::NotFound,
            DbError::Invalid(msg) => Self::BadRequest(msg),
            other => Self::Db(other),
        }
    }
}

impl From<WgError> for ApiError {
    fn from(err: WgError) -> Self {
        match err {
            WgError::NotFound(id) => Self::NotFoundDetail(id),
            WgError::MaxPeersExceeded { cap } => Self::WgMaxPeersExceeded { cap },
            WgError::Conflict(msg) => Self::Conflict(msg),
            WgError::Invalid(msg) if msg == "user has multiple peers; specify peer_id" => {
                Self::Code {
                    code: "wg-multi-peer-needs-peer-id",
                    status: StatusCode::CONFLICT,
                }
            }
            WgError::Invalid(msg) if msg.contains("invalid-label") => Self::Code {
                code: "wg-invalid-label",
                status: StatusCode::BAD_REQUEST,
            },
            WgError::Invalid(msg) => Self::BadRequest(msg),
            WgError::NotStarted => Self::Unavailable("wireguard driver not started".into()),
            WgError::Ipam(e) => Self::Conflict(e.to_string()),
            WgError::Db(e) => Self::Db(e),
            WgError::Core(e) => Self::Core(e),
            other => {
                tracing::error!(error = %other, "wg driver error");
                Self::Internal
            }
        }
    }
}

impl From<NetctlError> for ApiError {
    fn from(err: NetctlError) -> Self {
        match err {
            NetctlError::Invalid(msg) => Self::BadRequest(msg),
            NetctlError::Rejected(msg) => Self::BadRequest(msg),
            NetctlError::NotFound(id) => Self::NotFoundDetail(id),
            NetctlError::Forbidden(msg) => Self::Forbidden(msg),
            NetctlError::SshGuard(msg) => Self::SshGuard(msg),
            NetctlError::Unavailable(msg) => Self::Unavailable(msg),
            NetctlError::Backend(msg) => Self::Unavailable(msg),
            NetctlError::Db(e) => Self::Db(e),
            NetctlError::Io(e) => {
                tracing::error!(error = %e, "netctl io error");
                Self::Internal
            }
        }
    }
}

#[derive(Debug, Serialize)]
struct Problem<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    title: &'a str,
    status: u16,
    detail: String,
}

impl ApiError {
    fn status(&self) -> StatusCode {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::NotFound | Self::NotFoundDetail(_) => StatusCode::NOT_FOUND,
            Self::Code { status, .. } => *status,
            Self::CodeMessage { status, .. } => *status,
            Self::WgMaxPeersExceeded { .. } => StatusCode::CONFLICT,
            // SSH guard overloads 409 because the UI needs a retry-with-force
            // affordance; plain Conflict renders the default error dialog.
            Self::Conflict(_) | Self::SshGuard(_) | Self::SubnetConflict(_) => StatusCode::CONFLICT,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::Ss(err) => ss_status(err),
            Self::Proxy(err) => proxy_status(err),
            Self::Dns(_) | Self::Internal | Self::Core(_) | Self::Db(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    fn problem_type(&self) -> &'static str {
        match self {
            Self::Unauthorized => "about:blank#unauthorized",
            Self::BadRequest(_) => "about:blank#bad-request",
            Self::NotFound | Self::NotFoundDetail(_) => "about:blank#not-found",
            Self::Code { code, .. } => code,
            Self::CodeMessage { code, .. } => code,
            Self::WgMaxPeersExceeded { .. } => "wg-max-peers-exceeded",
            Self::Conflict(_) => "about:blank#conflict",
            Self::SubnetConflict(_) => "about:blank#wg-subnet-conflict",
            Self::Forbidden(_) => "about:blank#forbidden",
            Self::SshGuard(_) => "about:blank#ssh-guard",
            Self::Unavailable(_) => "about:blank#unavailable",
            Self::RateLimited => "about:blank#rate-limited",
            Self::Ss(err) => ss_problem_type(err),
            Self::Proxy(err) => proxy_problem_type(err),
            _ => "about:blank#internal",
        }
    }

    fn title(&self) -> &'static str {
        match self {
            Self::Unauthorized => "Unauthorized",
            Self::BadRequest(_) => "Bad Request",
            Self::NotFound | Self::NotFoundDetail(_) => "Not Found",
            Self::Code { .. } => "WireGuard Error",
            Self::CodeMessage { .. } => "WireGuard Error",
            Self::WgMaxPeersExceeded { .. } => "WireGuard Error",
            Self::Conflict(_) => "Conflict",
            Self::SubnetConflict(_) => "WG Subnet Conflict",
            Self::Forbidden(_) => "Forbidden",
            Self::SshGuard(_) => "SSH Guard",
            Self::Unavailable(_) => "Service Unavailable",
            Self::RateLimited => "Too Many Requests",
            Self::Ss(err) => ss_title(err),
            Self::Proxy(err) => proxy_title(err),
            _ => "Internal Server Error",
        }
    }

    /// Seconds the caller should wait before retrying. Driven by error
    /// variants that signal a transient apply-pipeline preemption rather
    /// than a hard failure, so the HTTP client has a concrete backoff
    /// hint instead of a bare 503. 5 s matches the typical apply debounce.
    fn retry_after_secs(&self) -> Option<u64> {
        match self {
            Self::Ss(SsError::ApplyAborted) | Self::Proxy(ProxyError::ApplyAborted) => Some(5),
            _ => None,
        }
    }
}

fn ss_status(err: &SsError) -> StatusCode {
    match err {
        SsError::NotFound => StatusCode::NOT_FOUND,
        SsError::Invalid(_) => StatusCode::BAD_REQUEST,
        // `Apply` means the DB write committed but the runtime
        // server still embodies the prior state — semantically
        // closer to "service unavailable, retry" than 500. The next
        // reconciler tick (30 s) will retry the swap; an HTTP client
        // can also poll on a shorter cadence. `ApplyAborted` is the
        // race-loss variant of the same condition: a newer apply
        // preempted ours before it observed our intent, so the safe
        // client response is the same "retry shortly". The 503 there
        // is paired with a `Retry-After` header in `IntoResponse`.
        SsError::NotRunning | SsError::Apply(_) | SsError::ApplyAborted => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn ss_problem_type(err: &SsError) -> &'static str {
    match err {
        SsError::NotFound => "about:blank#not-found",
        SsError::Invalid(_) => "about:blank#bad-request",
        SsError::ApplyAborted => "about:blank#apply-aborted",
        SsError::NotRunning | SsError::Apply(_) => "about:blank#unavailable",
        _ => "about:blank#internal",
    }
}

fn ss_title(err: &SsError) -> &'static str {
    match err {
        SsError::NotFound => "Not Found",
        SsError::Invalid(_) => "Bad Request",
        SsError::ApplyAborted => "Apply Aborted, Retry",
        SsError::NotRunning | SsError::Apply(_) => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

fn proxy_status(err: &ProxyError) -> StatusCode {
    match err {
        ProxyError::NotFound => StatusCode::NOT_FOUND,
        ProxyError::Invalid(_) => StatusCode::BAD_REQUEST,
        // See note above on `SsError::Apply` / `SsError::ApplyAborted`.
        ProxyError::NotRunning | ProxyError::Apply(_) | ProxyError::ApplyAborted => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn proxy_problem_type(err: &ProxyError) -> &'static str {
    match err {
        ProxyError::NotFound => "about:blank#not-found",
        ProxyError::Invalid(_) => "about:blank#bad-request",
        ProxyError::ApplyAborted => "about:blank#apply-aborted",
        ProxyError::NotRunning | ProxyError::Apply(_) => "about:blank#unavailable",
        _ => "about:blank#internal",
    }
}

fn proxy_title(err: &ProxyError) -> &'static str {
    match err {
        ProxyError::NotFound => "Not Found",
        ProxyError::Invalid(_) => "Bad Request",
        ProxyError::ApplyAborted => "Apply Aborted, Retry",
        ProxyError::NotRunning | ProxyError::Apply(_) => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

#[derive(Debug, Serialize)]
struct SshGuardBody<'a> {
    code: &'a str,
    warn: &'a str,
}

#[derive(Debug, Serialize)]
struct SubnetConflictBody<'a> {
    code: &'a str,
    conflicts: &'a [String],
}

#[derive(Debug, Serialize)]
struct CodeBody<'a> {
    code: &'a str,
}

#[derive(Debug, Serialize)]
struct CodeMessageBody<'a> {
    code: &'a str,
    message: &'a str,
}

#[derive(Debug, Serialize)]
struct WgMaxPeersExceededBody<'a> {
    code: &'a str,
    cap: u32,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status();
        if let Self::Code { code, .. } = &self {
            return (
                status,
                [(header::CONTENT_TYPE, "application/json")],
                Json(CodeBody { code }),
            )
                .into_response();
        }
        if let Self::CodeMessage { code, message, .. } = &self {
            return (
                status,
                [(header::CONTENT_TYPE, "application/json")],
                Json(CodeMessageBody { code, message }),
            )
                .into_response();
        }
        if let Self::WgMaxPeersExceeded { cap } = &self {
            return (
                status,
                [(header::CONTENT_TYPE, "application/json")],
                Json(WgMaxPeersExceededBody {
                    code: "wg-max-peers-exceeded",
                    cap: *cap,
                }),
            )
                .into_response();
        }
        if let Self::SshGuard(reason) = &self {
            // Dedicated shape so the UI can match on `{code: "ssh-guard"}`
            // and surface a force-retry affordance rather than the generic
            // error toast.
            let body = SshGuardBody {
                code: "ssh-guard",
                warn: reason.as_str(),
            };
            return (
                status,
                [(header::CONTENT_TYPE, "application/json")],
                Json(body),
            )
                .into_response();
        }
        if let Self::SubnetConflict(conflicts) = &self {
            let body = SubnetConflictBody {
                code: "wg-subnet-conflict",
                conflicts: conflicts.as_slice(),
            };
            return (
                status,
                [(header::CONTENT_TYPE, "application/json")],
                Json(body),
            )
                .into_response();
        }

        let problem = Problem {
            kind: self.problem_type(),
            title: self.title(),
            status: status.as_u16(),
            detail: self.to_string(),
        };
        if matches!(
            self,
            Self::Internal | Self::Core(_) | Self::Db(_) | Self::Dns(_)
        ) || matches!(
            self,
            Self::Ss(
                SsError::Config(_)
                    | SsError::Task(_)
                    | SsError::Core(_)
                    | SsError::Db(_)
                    | SsError::Io(_)
            )
        ) || matches!(
            self,
            Self::Proxy(
                ProxyError::Config(_)
                    | ProxyError::Task(_)
                    | ProxyError::Core(_)
                    | ProxyError::Db(_)
                    | ProxyError::Io(_)
            )
        ) {
            tracing::error!(error = %self, "internal api error");
        }
        let retry_after = self.retry_after_secs();
        let mut response = (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            Json(problem),
        )
            .into_response();
        if let Some(secs) = retry_after {
            response.headers_mut().insert(
                header::RETRY_AFTER,
                secs.to_string()
                    .parse()
                    .expect("integer seconds always serialize as a valid HeaderValue"),
            );
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ss_apply_aborted_maps_to_503_with_retry_after() {
        let err: ApiError = SsError::ApplyAborted.into();
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.retry_after_secs(), Some(5));

        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let retry = response
            .headers()
            .get(header::RETRY_AFTER)
            .expect("Retry-After header present on ApplyAborted response");
        assert_eq!(retry.to_str().unwrap(), "5");
    }

    #[test]
    fn proxy_apply_aborted_maps_to_503_with_retry_after() {
        let err: ApiError = ProxyError::ApplyAborted.into();
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.retry_after_secs(), Some(5));

        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let retry = response
            .headers()
            .get(header::RETRY_AFTER)
            .expect("Retry-After header present on ApplyAborted response");
        assert_eq!(retry.to_str().unwrap(), "5");
    }

    #[test]
    fn ss_apply_aborted_uses_dedicated_problem_type_and_title() {
        let err: ApiError = SsError::ApplyAborted.into();
        assert_eq!(err.problem_type(), "about:blank#apply-aborted");
        assert_eq!(err.title(), "Apply Aborted, Retry");
    }

    #[test]
    fn proxy_apply_aborted_uses_dedicated_problem_type_and_title() {
        let err: ApiError = ProxyError::ApplyAborted.into();
        assert_eq!(err.problem_type(), "about:blank#apply-aborted");
        assert_eq!(err.title(), "Apply Aborted, Retry");
    }

    #[test]
    fn ss_apply_failure_remains_503_without_retry_after() {
        let err: ApiError = SsError::Apply("test".into()).into();
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.retry_after_secs(), None);
        let response = err.into_response();
        assert!(
            response.headers().get(header::RETRY_AFTER).is_none(),
            "Retry-After is only emitted for ApplyAborted, not generic Apply failures"
        );
    }
}
