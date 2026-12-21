pub mod hibp;
pub mod icons;
pub mod ssrf;

use axum::{
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::{
    app::AppState,
    error::ApiError,
    proxy::{hibp::HibpError, ssrf::SsrfError},
};

pub async fn get_icon(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Result<Response, ApiError> {
    if !state.icon_proxy.is_enabled() {
        return Err(ApiError::NotFound);
    }

    match state.icon_proxy.fetch_icon(&domain).await {
        Ok(icon) => {
            let mut resp = (StatusCode::OK, icon.bytes).into_response();
            let headers = resp.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(icon.content_type),
            );
            headers.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; sandbox"),
            );
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=86400"),
            );
            Ok(resp)
        }
        Err(
            SsrfError::InvalidDomain(_)
            | SsrfError::BlockedIp(_)
            | SsrfError::DisallowedScheme(_)
            | SsrfError::TooManyRedirects
            | SsrfError::InvalidRedirect,
        ) => Err(ApiError::BadRequest(
            "domain rejected by SSRF policy".to_owned(),
        )),
        Err(SsrfError::BodyTooLarge | SsrfError::UnsupportedImageFormat) => Err(
            ApiError::BadRequest("upstream icon failed size or format validation".to_owned()),
        ),
        Err(
            SsrfError::UnresolvedHost(_) | SsrfError::DnsFailure { .. } | SsrfError::Upstream(_),
        ) => Err(ApiError::NotFound),
    }
}

pub async fn get_breach_range(
    State(state): State<AppState>,
    Path(prefix5): Path<String>,
) -> Result<Response, ApiError> {
    if !state.hibp_proxy.is_enabled() {
        return Err(ApiError::NotFound);
    }

    match state.hibp_proxy.query_range(&prefix5).await {
        Ok(body) => {
            let mut resp = (StatusCode::OK, body).into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            Ok(resp)
        }
        Err(HibpError::InvalidPrefix) => Err(ApiError::BadRequest(
            "prefix5 must be exactly 5 uppercase hex characters".to_owned(),
        )),
        Err(HibpError::Upstream(_)) => Err(ApiError::ServiceUnavailable(
            "breach range upstream unavailable".to_owned(),
        )),
    }
}
