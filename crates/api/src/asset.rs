use std::{path::PathBuf, sync::Arc};

use axum::{
    body::Body,
    extract::Query,
    http::{header, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use tokio_util::io::ReaderStream;

use crate::{error::ApiError, routes::require_auth, state::AppState};

const ASSET_DIR_ENV: &str = "NSP_QUIC_TUN_ASSET_DIR";
const DEFAULT_ASSET_DIR: &str = "/var/lib/nsp/assets/";
const SUPPORTED_TARGETS: &[&str] = &["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"];

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/api/assets/nsp-quic-tun", get(download_nsp_quic_tun))
}

pub fn protected_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    router().route_layer(middleware::from_fn_with_state(state, require_auth))
}

#[derive(Debug, Deserialize)]
struct AssetQuery {
    target: String,
}

#[derive(Debug, Serialize)]
struct MissingAssetBody {
    code: &'static str,
    message: &'static str,
    target: String,
}

async fn download_nsp_quic_tun(Query(query): Query<AssetQuery>) -> Result<Response, ApiError> {
    let target = validate_target(&query.target)?;
    let path = asset_dir().join(format!("nsp-quic-tun-{target}"));
    let file = match tokio::fs::File::open(&path).await {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok((
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "application/json")],
                Json(MissingAssetBody {
                    code: "not-yet-released",
                    message: "The companion binary for this target is not bundled in this release.",
                    target: target.to_owned(),
                }),
            )
                .into_response());
        }
        Err(err) => {
            tracing::error!(error = %err, path = %path.display(), "open companion asset failed");
            return Err(ApiError::Internal);
        }
    };

    let body = Body::from_stream(ReaderStream::new(file));
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=nsp-quic-tun-{target}"),
            ),
        ],
        body,
    )
        .into_response())
}

fn validate_target(target: &str) -> Result<&str, ApiError> {
    SUPPORTED_TARGETS
        .contains(&target)
        .then_some(target)
        .ok_or_else(|| ApiError::BadRequest("unsupported nsp-quic-tun target".to_owned()))
}

fn asset_dir() -> PathBuf {
    std::env::var_os(ASSET_DIR_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_ASSET_DIR))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn companion_asset_endpoint_streams_present_file_and_reports_missing() {
        let previous = std::env::var_os(ASSET_DIR_ENV);
        let dir = std::env::temp_dir().join(format!(
            "nsp-quic-assets-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).expect("create asset dir");
        std::env::set_var(ASSET_DIR_ENV, &dir);

        let target = "x86_64-unknown-linux-musl";
        let path = dir.join(format!("nsp-quic-tun-{target}"));
        tokio::fs::write(&path, b"fixture-binary")
            .await
            .expect("write fixture");

        let response = download_nsp_quic_tun(Query(AssetQuery {
            target: target.to_owned(),
        }))
        .await
        .expect("download response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/octet-stream"
        );
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body bytes");
        assert_eq!(&body[..], b"fixture-binary");

        tokio::fs::remove_file(&path).await.expect("remove fixture");
        let missing = download_nsp_quic_tun(Query(AssetQuery {
            target: target.to_owned(),
        }))
        .await
        .expect("missing response");
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let body = to_bytes(missing.into_body(), usize::MAX)
            .await
            .expect("missing body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json body");
        assert_eq!(json["code"], "not-yet-released");

        let err = download_nsp_quic_tun(Query(AssetQuery {
            target: "x86_64-apple-darwin".to_owned(),
        }))
        .await
        .expect_err("unsupported target");
        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);

        if let Some(previous) = previous {
            std::env::set_var(ASSET_DIR_ENV, previous);
        } else {
            std::env::remove_var(ASSET_DIR_ENV);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
