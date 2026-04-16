use lambda_http::{http::Method, Body, Error, Request, Response};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::{io::Cursor, time::Instant};

use crate::{
    auth::AuthService,
    storage::{PersistRequest, PresignTempUploadRequest, StorageService, TempUploadRequest},
};
use crate::{
    build_analysis, build_verdict, normalize_image_mime_type, parse_uploaded_image,
    processing_summary, requested_max_dimension, resize_image_to_limit, sign_resized_image,
    validation_codes, AiStatus, AnalysisResponse, Decision, OriginStatus, PhotoResponse,
    ProcessingSummary, TrustTier, Verdict,
};
use c2pa::Reader;

fn decision_allows_persist(decision: &Decision) -> bool {
    matches!(decision, Decision::AcceptStrong | Decision::AcceptWeak)
}

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) auth: AuthService,
    pub(crate) storage: StorageService,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PresignRequest {
    filename: String,
    content_type: String,
    file_size: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PresignResponse {
    upload_url: String,
    tmp_key: String,
    expires_in_seconds: u64,
    required_headers: std::collections::BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProcessTmpRequest {
    tmp_key: String,
    original_filename: Option<String>,
}

enum UploadRoute {
    Presign,
    Process,
    LegacyMultipart,
}

struct ApiFailure {
    status: u16,
    title: &'static str,
    detail: String,
}

impl ApiFailure {
    fn new(status: u16, title: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            title,
            detail: detail.into(),
        }
    }
}

fn json_response(status: u16, body: String) -> Result<Response<Body>, Error> {
    Ok(Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("access-control-allow-origin", "*")
        .header("access-control-allow-methods", "POST, OPTIONS")
        .header(
            "access-control-allow-headers",
            "authorization, content-type",
        )
        .body(body.into())?)
}

fn error_response(status: u16, title: &str, detail: &str) -> Result<Response<Body>, Error> {
    json_response(
        status,
        serde_json::to_string_pretty(&json!({
            "title": title,
            "detail": detail,
        }))?,
    )
}

pub(crate) async fn handler(event: Request, app_state: AppState) -> Result<Response<Body>, Error> {
    if event.method() == Method::OPTIONS {
        return json_response(204, String::new());
    }

    if event.method() != Method::POST {
        return error_response(405, "Method not allowed", "Use POST for upload requests.");
    }

    let route = detect_route(&event);
    let auth_started_at = Instant::now();
    let user_id = match app_state.auth.verify_user_id(&event) {
        Ok(user_id) => user_id,
        Err(detail) => return error_response(401, "Unauthorized", &detail),
    };
    tracing::info!(
        step = "verify_user",
        elapsed_ms = auth_started_at.elapsed().as_millis(),
        user_id = %user_id,
        "Completed request step"
    );

    match route {
        UploadRoute::Presign => handle_presign_request(event, &user_id, &app_state).await,
        UploadRoute::Process => handle_process_request(event, &user_id, &app_state).await,
        UploadRoute::LegacyMultipart => handle_legacy_upload(event, &user_id, &app_state).await,
    }
}

async fn handle_presign_request(
    event: Request,
    user_id: &str,
    app_state: &AppState,
) -> Result<Response<Body>, Error> {
    let request_started_at = Instant::now();
    let request: PresignRequest = match parse_json_body(event) {
        Ok(request) => request,
        Err(detail) => return error_response(400, "Invalid upload request", &detail),
    };

    let filename = request.filename.trim();
    if filename.is_empty() {
        return error_response(400, "Invalid upload request", "Filename is required.");
    }

    if request.file_size == 0 {
        return error_response(
            400,
            "Invalid upload request",
            "File size must be greater than 0.",
        );
    }

    let content_type = match validate_image_content_type(filename, &request.content_type) {
        Ok(content_type) => content_type,
        Err(detail) => return error_response(400, "Invalid upload request", &detail),
    };

    let presigned_upload = match app_state
        .storage
        .create_temp_upload(PresignTempUploadRequest {
            user_id,
            filename,
            content_type: &content_type,
        })
        .await
    {
        Ok(upload) => upload,
        Err(detail) => return error_response(500, "Unable to create temp upload", &detail),
    };

    tracing::info!(
        step = "create_temp_upload",
        elapsed_ms = request_started_at.elapsed().as_millis(),
        tmp_key = %presigned_upload.tmp_key,
        file_size = request.file_size,
        "Completed request step"
    );

    json_response(
        200,
        serde_json::to_string_pretty(&PresignResponse {
            upload_url: presigned_upload.upload_url,
            tmp_key: presigned_upload.tmp_key,
            expires_in_seconds: presigned_upload.expires_in_seconds,
            required_headers: presigned_upload.required_headers,
        })?,
    )
}

async fn handle_process_request(
    event: Request,
    user_id: &str,
    app_state: &AppState,
) -> Result<Response<Body>, Error> {
    let max_dimension = match requested_max_dimension(&event) {
        Ok(value) => value,
        Err(detail) => return error_response(400, "Invalid query parameter", &detail),
    };
    let request_started_at = Instant::now();
    let request: ProcessTmpRequest = match parse_json_body(event) {
        Ok(request) => request,
        Err(detail) => return error_response(400, "Invalid upload request", &detail),
    };

    let tmp_key = request.tmp_key.trim();
    if tmp_key.is_empty() {
        return error_response(400, "Invalid upload request", "tmpKey is required.");
    }

    let temp_request = TempUploadRequest { user_id, tmp_key };
    let load_started_at = Instant::now();
    let temp_upload = match app_state.storage.load_temp_upload(temp_request).await {
        Ok(upload) => upload,
        Err(detail) => {
            app_state.storage.delete_temp_upload(temp_request).await;
            return error_response(400, "Invalid temp upload", &detail);
        }
    };
    tracing::info!(
        step = "load_temp_upload",
        elapsed_ms = load_started_at.elapsed().as_millis(),
        tmp_key = %tmp_key,
        input_bytes = temp_upload.bytes.len(),
        "Completed request step"
    );

    let response = match process_uploaded_image(
        user_id,
        request.original_filename,
        temp_upload.mime_type,
        temp_upload.bytes,
        max_dimension,
        app_state,
    )
    .await
    {
        Ok(response) => response,
        Err(err) => {
            app_state.storage.delete_temp_upload(temp_request).await;
            return error_response(err.status, err.title, &err.detail);
        }
    };

    app_state.storage.delete_temp_upload(temp_request).await;
    tracing::info!(
        step = "process_temp_upload",
        elapsed_ms = request_started_at.elapsed().as_millis(),
        tmp_key = %tmp_key,
        "Completed request step"
    );

    response_from_analysis(response)
}

async fn handle_legacy_upload(
    event: Request,
    user_id: &str,
    app_state: &AppState,
) -> Result<Response<Body>, Error> {
    let max_dimension = match requested_max_dimension(&event) {
        Ok(value) => value,
        Err(detail) => return error_response(400, "Invalid query parameter", &detail),
    };

    let parse_started_at = Instant::now();
    let (mime_type, original_filename, image_bytes) = match parse_uploaded_image(event).await {
        Ok(upload) => upload,
        Err(err) => return error_response(400, "Invalid upload", &err.to_string()),
    };
    tracing::info!(
        step = "parse_upload",
        elapsed_ms = parse_started_at.elapsed().as_millis(),
        mime_type = %mime_type,
        input_bytes = image_bytes.len(),
        "Completed request step"
    );

    match process_uploaded_image(
        user_id,
        original_filename,
        mime_type,
        image_bytes,
        max_dimension,
        app_state,
    )
    .await
    {
        Ok(response) => response_from_analysis(response),
        Err(err) => error_response(err.status, err.title, &err.detail),
    }
}

async fn process_uploaded_image(
    user_id: &str,
    original_filename: Option<String>,
    mime_type: String,
    image_bytes: Vec<u8>,
    max_dimension: Option<u32>,
    app_state: &AppState,
) -> Result<AnalysisResponse, ApiFailure> {
    let request_started_at = Instant::now();
    let normalized_mime_type = normalize_image_mime_type(&mime_type);

    let resize_started_at = Instant::now();
    let resize_result = match max_dimension {
        Some(max_dimension) => {
            resize_image_to_limit(&normalized_mime_type, &image_bytes, max_dimension)
                .map_err(|detail| ApiFailure::new(415, "Unsupported image", detail))?
        }
        None => resize_image_to_limit(&normalized_mime_type, &image_bytes, u32::MAX)
            .map_err(|detail| ApiFailure::new(415, "Unsupported image", detail))?,
    };
    tracing::info!(
        step = "resize_image",
        elapsed_ms = resize_started_at.elapsed().as_millis(),
        resized = resize_result.resized,
        original_width = resize_result.original_width,
        original_height = resize_result.original_height,
        output_width = resize_result.output_width,
        output_height = resize_result.output_height,
        max_longest_edge = max_dimension,
        output_bytes = resize_result.bytes.len(),
        "Completed request step"
    );

    let sign_started_at = Instant::now();
    let output_bytes = if resize_result.resized {
        let max_dimension =
            max_dimension.expect("resized output requires a requested max dimension");
        sign_resized_image(
            &resize_result.mime_type,
            &image_bytes,
            &resize_result,
            max_dimension,
        )
        .map_err(|detail| ApiFailure::new(500, "Unable to sign resized image", detail))?
    } else {
        resize_result.bytes.clone()
    };
    tracing::info!(
        step = "sign_resized_output",
        elapsed_ms = sign_started_at.elapsed().as_millis(),
        skipped = !resize_result.resized,
        output_bytes = output_bytes.len(),
        "Completed request step"
    );

    let processing_started_at = Instant::now();
    let processing: ProcessingSummary =
        processing_summary(&resize_result, resize_result.resized, max_dimension);
    tracing::info!(
        step = "build_processing_response",
        elapsed_ms = processing_started_at.elapsed().as_millis(),
        output_bytes = output_bytes.len(),
        "Completed request step"
    );

    let analyze_started_at = Instant::now();
    let (has_c2pa, verdict, analysis, manifest, reason) =
        match Reader::from_stream(&resize_result.mime_type, Cursor::new(&output_bytes)) {
            Ok(reader) => {
                let codes = validation_codes(&reader);
                let analysis = build_analysis(&reader);
                let verdict = build_verdict(true, &analysis, &codes);
                let manifest = serde_json::from_str::<Value>(&reader.json()).ok();

                (true, verdict, Some(analysis), manifest, None)
            }
            Err(err) => (
                false,
                Verdict {
                    origin_status: OriginStatus::Unknown,
                    ai_status: AiStatus::Unknown,
                    manifest_trust: TrustTier::None,
                    decision: Decision::RejectUnknown,
                    reasons: vec!["has_c2pa.false".to_string(), err.to_string()],
                },
                None,
                None,
                Some(err.to_string()),
            ),
        };
    tracing::info!(
        step = "analyze_output_manifest",
        elapsed_ms = analyze_started_at.elapsed().as_millis(),
        has_c2pa,
        "Completed request step"
    );

    let stored_photo = if decision_allows_persist(&verdict.decision) {
        let persist_started_at = Instant::now();
        let stored_photo = app_state
            .storage
            .persist(PersistRequest {
                user_id,
                original_filename: original_filename.as_deref(),
                mime_type: &resize_result.mime_type,
                output_bytes: &output_bytes,
                original_file_size: image_bytes.len(),
                original_width: resize_result.original_width,
                original_height: resize_result.original_height,
                output_width: resize_result.output_width,
                output_height: resize_result.output_height,
                manifest: manifest.as_ref(),
                c2pa_verified: true,
                has_ai: matches!(
                    verdict.ai_status,
                    AiStatus::AiEdited | AiStatus::AiGenerated
                ),
            })
            .await
            .map_err(|detail| ApiFailure::new(500, "Unable to persist processed image", detail))?;
        tracing::info!(
            step = "persist_outputs",
            elapsed_ms = persist_started_at.elapsed().as_millis(),
            photo_id = %stored_photo.id,
            total_elapsed_ms = request_started_at.elapsed().as_millis(),
            "Completed request step"
        );
        Some(stored_photo)
    } else {
        tracing::info!(
            step = "skip_persist_outputs",
            total_elapsed_ms = request_started_at.elapsed().as_millis(),
            "Skipped persistence because the manifest decision was not accepted"
        );
        None
    };

    Ok(AnalysisResponse {
        has_c2pa,
        verdict,
        analysis,
        manifest,
        reason,
        processing,
        photo: stored_photo.map(|stored_photo| PhotoResponse {
            id: stored_photo.id,
            storage_url: stored_photo.storage_url,
            width: stored_photo.width,
            height: stored_photo.height,
        }),
    })
}

fn response_from_analysis(response: AnalysisResponse) -> Result<Response<Body>, Error> {
    json_response(200, serde_json::to_string_pretty(&response)?)
}

fn parse_json_body<T: DeserializeOwned>(event: Request) -> Result<T, String> {
    let body_bytes = match event.into_body() {
        Body::Binary(bytes) => bytes,
        Body::Text(text) => text.into_bytes(),
        Body::Empty => return Err("Request body must not be empty.".to_string()),
    };

    serde_json::from_slice(&body_bytes)
        .map_err(|err| format!("Request body must be valid JSON: {err}"))
}

fn detect_route(request: &Request) -> UploadRoute {
    let path = request.uri().path();

    if path.ends_with("/upload/presign") || path.ends_with("/presign") {
        UploadRoute::Presign
    } else if path.ends_with("/upload/process") || path.ends_with("/process") {
        UploadRoute::Process
    } else {
        UploadRoute::LegacyMultipart
    }
}

fn validate_image_content_type(filename: &str, content_type: &str) -> Result<String, String> {
    let normalized = normalize_image_mime_type(content_type.trim());
    if normalized.starts_with("image/") {
        return Ok(normalized);
    }

    infer_image_content_type_from_filename(filename).ok_or_else(|| {
        format!(
            "Content type `{}` is not supported for temp upload presigning. Use an image/* content type.",
            content_type.trim()
        )
    })
}

fn infer_image_content_type_from_filename(filename: &str) -> Option<String> {
    let extension = filename.rsplit('.').next()?.to_ascii_lowercase();
    match extension.as_str() {
        "jpg" | "jpeg" => Some("image/jpeg".to_string()),
        "png" => Some("image/png".to_string()),
        "webp" => Some("image/webp".to_string()),
        "tif" | "tiff" => Some("image/tiff".to_string()),
        "gif" => Some("image/gif".to_string()),
        "bmp" => Some("image/bmp".to_string()),
        "heic" => Some("image/heic".to_string()),
        "heif" => Some("image/heif".to_string()),
        "avif" => Some("image/avif".to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_route_matches_presign_and_process_endpoints() {
        let presign_request = lambda_http::http::Request::builder()
            .uri("http://localhost/upload/presign")
            .body(lambda_http::Body::Empty)
            .expect("request should build");
        let process_request = lambda_http::http::Request::builder()
            .uri("http://localhost/upload/process")
            .body(lambda_http::Body::Empty)
            .expect("request should build");
        let legacy_request = lambda_http::http::Request::builder()
            .uri("http://localhost/upload")
            .body(lambda_http::Body::Empty)
            .expect("request should build");

        assert!(matches!(
            detect_route(&presign_request),
            UploadRoute::Presign
        ));
        assert!(matches!(
            detect_route(&process_request),
            UploadRoute::Process
        ));
        assert!(matches!(
            detect_route(&legacy_request),
            UploadRoute::LegacyMultipart
        ));
    }

    #[test]
    fn image_content_type_falls_back_to_filename_extension() {
        assert_eq!(
            validate_image_content_type("photo.JPG", "application/octet-stream").unwrap(),
            "image/jpeg"
        );
        assert!(validate_image_content_type("photo.txt", "text/plain").is_err());
    }
}
