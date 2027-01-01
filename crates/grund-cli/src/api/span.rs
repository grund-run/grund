use tracing::{Span, field::Empty};

pub(super) fn rpc(rpc: &str) -> Span {
    let (service, method) = rpc.split_once('/').unwrap_or((rpc, ""));
    tracing::info_span!(
        "rpc",
        otel.name = %rpc,
        otel.kind = "client",
        rpc.system = "connect_rpc",
        rpc.service = %service,
        rpc.method = %method,
        http.response.status_code = Empty,
        error.type = Empty,
        otel.status_code = Empty,
    )
}

pub(super) fn readiness() -> Span {
    tracing::info_span!(
        "readiness",
        otel.name = "GET /health/ready",
        otel.kind = "client",
        http.request.method = "GET",
        error.type = Empty,
        otel.status_code = Empty,
    )
}

pub(super) fn status(status: u16) {
    Span::current().record("http.response.status_code", status);
}
