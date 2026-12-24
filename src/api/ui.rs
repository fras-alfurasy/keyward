use axum::extract::Path;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "ui/"]
struct UiAssets;

pub async fn landing_page() -> Response {
    serve_embedded_file("index.html")
}

pub async fn docs_page() -> Response {
    serve_embedded_file("docs.html")
}

pub async fn login_page() -> Response {
    serve_embedded_file("login.html")
}

pub async fn admin_page() -> Response {
    serve_embedded_file("admin.html")
}

pub async fn device_page() -> Response {
    serve_embedded_file("device.html")
}

pub async fn static_asset(Path(path): Path<String>) -> Response {
    let clean = path.trim_start_matches('/');
    if clean.contains("..") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    serve_embedded_file(clean)
}

fn serve_embedded_file(path: &str) -> Response {
    match UiAssets::get(path) {
        Some(content) => {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            let mut resp = (StatusCode::OK, content.data.into_owned()).into_response();
            if let Ok(ct) = HeaderValue::from_str(mime.as_ref()) {
                resp.headers_mut().insert(header::CONTENT_TYPE, ct);
            }
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            resp
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
