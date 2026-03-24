use lambda_http::{http::Method, Body, Error, Request, Response};
use serde_json::{json, Value};
use std::{io::Cursor, time::Instant};

use crate::{
    build_analysis, build_verdict, parse_uploaded_image, processing_summary, requested_max_dimension,
    resize_image_to_limit, sign_resized_image, validation_codes, AiStatus, AnalysisResponse,
    Decision, OriginStatus, PhotoResponse, ProcessingSummary, TrustTier, Verdict,
};
use crate::{auth::AuthService, storage::{PersistRequest, StorageService}};
use c2pa::Reader;

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) auth: AuthService,
    pub(crate) storage: StorageService,
}

fn json_response(status: u16, body: String) -> Result<Response<Body>, Error> {
    Ok(Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("access-control-allow-origin", "*")
        .header("access-control-allow-methods", "POST, OPTIONS")
        .header("access-control-allow-headers", "authorization, content-type")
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

    let max_dimension = match requested_max_dimension(&event) {
        Ok(value) => value,
        Err(detail) => return error_response(400, "Invalid query parameter", &detail),
    };

    let request_started_at = Instant::now();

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

    let resize_started_at = Instant::now();
    let resize_result = match max_dimension {
        Some(max_dimension) => {
            match resize_image_to_limit(&mime_type, &image_bytes, max_dimension) {
                Ok(result) => result,
                Err(detail) => return error_response(415, "Unsupported image", &detail),
            }
        }
        None => match resize_image_to_limit(&mime_type, &image_bytes, u32::MAX) {
            Ok(result) => result,
            Err(detail) => return error_response(415, "Unsupported image", &detail),
        },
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
        let max_dimension = max_dimension.expect("resized output requires a requested max dimension");
        match sign_resized_image(
            &resize_result.mime_type,
            &image_bytes,
            &resize_result,
            max_dimension,
        ) {
            Ok(bytes) => bytes,
            Err(detail) => return error_response(500, "Unable to sign resized image", &detail),
        }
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

    let persist_started_at = Instant::now();
    let stored_photo = match app_state
        .storage
        .persist(PersistRequest {
            user_id: &user_id,
            original_filename: original_filename.as_deref(),
            mime_type: &resize_result.mime_type,
            output_bytes: &output_bytes,
            original_file_size: image_bytes.len(),
            original_width: resize_result.original_width,
            original_height: resize_result.original_height,
            output_width: resize_result.output_width,
            output_height: resize_result.output_height,
            manifest: manifest.as_ref(),
            c2pa_verified: matches!(verdict.decision, Decision::AcceptStrong | Decision::AcceptWeak),
            has_ai: matches!(verdict.ai_status, AiStatus::AiEdited | AiStatus::AiGenerated),
        })
        .await
    {
        Ok(photo) => photo,
        Err(detail) => return error_response(500, "Unable to persist processed image", &detail),
    };
    tracing::info!(
        step = "persist_outputs",
        elapsed_ms = persist_started_at.elapsed().as_millis(),
        photo_id = %stored_photo.id,
        "Completed request step"
    );

    let serialize_started_at = Instant::now();
    let body = serde_json::to_string_pretty(&AnalysisResponse {
        has_c2pa,
        verdict,
        analysis,
        manifest,
        reason,
        processing,
        photo: PhotoResponse {
            id: stored_photo.id,
            storage_url: stored_photo.storage_url,
            width: stored_photo.width,
            height: stored_photo.height,
        },
    })?;
    tracing::info!(
        step = "serialize_json_response",
        elapsed_ms = serialize_started_at.elapsed().as_millis(),
        response_bytes = body.len(),
        total_elapsed_ms = request_started_at.elapsed().as_millis(),
        "Completed request step"
    );

    json_response(200, body)
}
