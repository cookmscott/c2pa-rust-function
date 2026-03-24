use aws_config::BehaviorVersion;
use aws_sdk_s3::{config::Region, primitives::ByteStream, Client as S3Client};
use bytes::Bytes;
use chrono::Utc;
use c2pa::{
    assertions::{c2pa_action, Action, Actions, DigitalSourceType},
    create_signer,
    crypto::raw_signature::SigningAlg,
    Builder, Manifest, Reader,
};
use fast_image_resize::{self as fir, IntoImageView};
use image::{
    codecs::{jpeg::JpegEncoder, png::PngEncoder},
    DynamicImage, GenericImageView, ImageEncoder, ImageFormat,
};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use lambda_http::{http::Method, run, service_fn, Body, Error, Request, Response};
use reqwest::Client as HttpClient;
use serde::{Serialize, Serializer};
use serde_json::{json, Value};
use std::{collections::HashSet, env, fs, io::Cursor, time::Instant};
use uuid::Uuid;

type ManifestCheck = fn(&Reader, &ManifestLineage<'_>) -> AnalysisCheck;

const CHECKS: [ManifestCheck; 3] = [
    check_camera_capture,
    check_has_edits,
    check_has_ai_operations,
];

const MAX_IMAGE_DIMENSION: u32 = 1350;
const JPEG_QUALITY: u8 = 90;
const CLAIM_GENERATOR_NAME: &str = "c2pa-rust-function";
const ORIGINAL_INGREDIENT_LABEL: &str = "original-upload";

const SIGNING_CREDENTIAL_TRUSTED: &str = "signingCredential.trusted";
const SIGNING_CREDENTIAL_UNTRUSTED: &str = "signingCredential.untrusted";
const SIGNING_CREDENTIAL_INVALID: &str = "signingCredential.invalid";
const SIGNING_CREDENTIAL_REVOKED: &str = "signingCredential.ocsp.revoked";
const SIGNING_CREDENTIAL_EXPIRED: &str = "signingCredential.expired";
const CLAIM_SIGNATURE_INSIDE_VALIDITY: &str = "claimSignature.insideValidity";
const CLAIM_SIGNATURE_OUTSIDE_VALIDITY: &str = "claimSignature.outsideValidity";
const TIME_OF_SIGNING_INSIDE_VALIDITY: &str = "timeOfSigning.insideValidity";
const TIMESTAMP_VALIDATED: &str = "timeStamp.validated";
const TIMESTAMP_MISMATCH: &str = "timeStamp.mismatch";
const TIMESTAMP_MALFORMED: &str = "timeStamp.malformed";
const TIMESTAMP_OUTSIDE_VALIDITY: &str = "timeStamp.outsideValidity";

#[derive(Clone, Copy)]
enum TrustTier {
    Strong,
    Weak,
    Untrusted,
    None,
}

#[derive(Serialize)]
struct Verdict {
    origin_status: OriginStatus,
    ai_status: AiStatus,
    manifest_trust: TrustTier,
    decision: Decision,
    reasons: Vec<String>,
}

#[derive(Clone, Copy)]
enum OriginStatus {
    CameraCapture,
    NonCamera,
    Unknown,
}

#[derive(Clone, Copy)]
enum AiStatus {
    NoneDetected,
    AiEdited,
    AiGenerated,
    Unknown,
}

#[derive(Clone, Copy)]
enum Decision {
    AcceptStrong,
    AcceptWeak,
    RejectAi,
    RejectNonCamera,
    RejectUnknown,
}

#[derive(Serialize)]
struct CredentialAnalysis {
    issuer: Option<String>,
    common_name: Option<String>,
    cert_serial_number: Option<String>,
    signing_time: Option<String>,
    signature_valid: bool,
    inside_validity: bool,
    cert_expired: bool,
    cert_trusted: bool,
    timestamp_authority: Option<String>,
    timestamp_valid: bool,
}

#[derive(Serialize)]
struct AnalysisCheck {
    id: &'static str,
    label: &'static str,
    result: Option<bool>,
    summary: String,
    details: Value,
}

#[derive(Serialize)]
struct AnalysisSummary {
    active_manifest_label: Option<String>,
    origin_manifest_label: Option<String>,
    manifest_count: usize,
    manifest_lineage: Vec<String>,
}

#[derive(Serialize)]
struct ManifestAnalysis {
    summary: AnalysisSummary,
    credential: CredentialAnalysis,
    checks: Vec<AnalysisCheck>,
}

#[derive(Serialize)]
struct ProcessingDimensions {
    width: u32,
    height: u32,
}

#[derive(Serialize)]
struct ProcessingSummary {
    resized: bool,
    manifest_updated: bool,
    max_longest_edge: u32,
    original: ProcessingDimensions,
    output: ProcessingDimensions,
}

#[derive(Serialize)]
struct AnalysisResponse {
    has_c2pa: bool,
    verdict: Verdict,
    analysis: Option<ManifestAnalysis>,
    manifest: Option<Value>,
    reason: Option<String>,
    processing: ProcessingSummary,
    photo: PhotoResponse,
}

#[derive(Serialize)]
struct PhotoResponse {
    id: String,
    storage_url: String,
    width: u32,
    height: u32,
}

struct ManifestLineage<'a> {
    manifests: Vec<&'a Manifest>,
    labels: Vec<String>,
}

#[derive(Clone)]
struct ActionRecord {
    manifest_label: String,
    action_name: String,
    digital_source_type: Option<String>,
    when: Option<String>,
}

struct ResizeResult {
    mime_type: String,
    original_width: u32,
    original_height: u32,
    output_width: u32,
    output_height: u32,
    resized: bool,
    bytes: Vec<u8>,
}

struct SignerConfig {
    cert_chain: Vec<u8>,
    private_key: Vec<u8>,
    algorithm: SigningAlg,
    timestamp_url: Option<String>,
}

#[derive(Clone)]
struct AppState {
    s3_client: S3Client,
    http_client: HttpClient,
}

impl Serialize for TrustTier {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let value = match self {
            TrustTier::Strong => "strong",
            TrustTier::Weak => "weak",
            TrustTier::Untrusted => "untrusted",
            TrustTier::None => "none",
        };

        serializer.serialize_str(value)
    }
}

impl Serialize for OriginStatus {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let value = match self {
            OriginStatus::CameraCapture => "camera_capture",
            OriginStatus::NonCamera => "non_camera",
            OriginStatus::Unknown => "unknown",
        };

        serializer.serialize_str(value)
    }
}

impl Serialize for AiStatus {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let value = match self {
            AiStatus::NoneDetected => "none_detected",
            AiStatus::AiEdited => "ai_edited",
            AiStatus::AiGenerated => "ai_generated",
            AiStatus::Unknown => "unknown",
        };

        serializer.serialize_str(value)
    }
}

impl Serialize for Decision {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let value = match self {
            Decision::AcceptStrong => "accept_strong",
            Decision::AcceptWeak => "accept_weak",
            Decision::RejectAi => "reject_ai",
            Decision::RejectNonCamera => "reject_non_camera",
            Decision::RejectUnknown => "reject_unknown",
        };

        serializer.serialize_str(value)
    }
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

fn bearer_token_from_request(request: &Request) -> Result<&str, String> {
    let auth_header = request
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");

    auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| "Missing Bearer token".to_string())
}

fn verify_supabase_jwt(request: &Request) -> Result<String, String> {
    let token = bearer_token_from_request(request)?;
    let jwt_secret = env::var("SUPABASE_JWT_SECRET")
        .map_err(|_| "Missing environment variable `SUPABASE_JWT_SECRET`.".to_string())?;

    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_aud = false;

    let token_data = decode::<Value>(
        token,
        &DecodingKey::from_secret(jwt_secret.as_bytes()),
        &validation,
    )
    .map_err(|_| "Invalid token".to_string())?;

    token_data.claims["sub"]
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| "No `sub` claim found in token".to_string())
}

async fn s3_client_from_env() -> Result<S3Client, String> {
    let region = env::var("S3_REGION")
        .map_err(|_| "Missing environment variable `S3_REGION`.".to_string())?;
    let config = aws_config::defaults(BehaviorVersion::latest())
        .region(Region::new(region))
        .load()
        .await;

    Ok(S3Client::new(&config))
}

fn public_object_url(bucket: &str, region: &str, object_key: &str) -> String {
    if region == "us-east-1" {
        format!("https://{bucket}.s3.amazonaws.com/{object_key}")
    } else {
        format!("https://{bucket}.s3.{region}.amazonaws.com/{object_key}")
    }
}

async fn insert_supabase_row(
    http_client: &HttpClient,
    supabase_url: &str,
    service_role_key: &str,
    table: &str,
    payload: &Value,
    prefer: Option<&str>,
) -> Result<reqwest::Response, reqwest::Error> {
    let mut request = http_client
        .post(format!("{supabase_url}/rest/v1/{table}"))
        .header("apikey", service_role_key)
        .header("Authorization", format!("Bearer {service_role_key}"))
        .header("Content-Type", "application/json");

    if let Some(prefer_header) = prefer {
        request = request.header("Prefer", prefer_header);
    }

    request.json(payload).send().await
}

async fn delete_supabase_photo(
    http_client: &HttpClient,
    supabase_url: &str,
    service_role_key: &str,
    photo_id: &str,
) {
    let _ = http_client
        .delete(format!("{supabase_url}/rest/v1/photos?id=eq.{photo_id}"))
        .header("apikey", service_role_key)
        .header("Authorization", format!("Bearer {service_role_key}"))
        .send()
        .await;
}

async fn parse_uploaded_image(event: Request) -> Result<(String, Option<String>, Vec<u8>), Error> {
    let content_type = event
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let boundary =
        multer::parse_boundary(&content_type).map_err(|e| format!("Bad content-type: {e}"))?;

    let body_bytes = match event.into_body() {
        Body::Binary(b) => Bytes::from(b),
        Body::Text(t) => Bytes::from(t.into_bytes()),
        Body::Empty => return Err("Empty body".into()),
    };

    let stream = futures_util::stream::once(async move { Ok::<Bytes, std::io::Error>(body_bytes) });
    let mut multipart = multer::Multipart::new(stream, boundary);

    let mut image_bytes = Vec::new();
    let mut mime_type = "image/jpeg".to_string();
    let mut file_name = None;

    while let Some(field) = multipart.next_field().await? {
        if field.name() == Some("file") {
            mime_type = field
                .content_type()
                .map(|m| normalize_image_mime_type(m.as_ref()))
                .unwrap_or_else(|| "image/jpeg".to_string());
            file_name = field.file_name().map(ToOwned::to_owned);
            image_bytes = field.bytes().await?.to_vec();
        }
    }

    if image_bytes.is_empty() {
        return Err("No 'file' field found in multipart body".into());
    }

    Ok((mime_type, file_name, image_bytes))
}

fn normalize_image_mime_type(mime_type: &str) -> String {
    match mime_type {
        "image/jpg" => "image/jpeg".to_string(),
        other => other.to_string(),
    }
}

fn image_format_for_mime_type(mime_type: &str) -> Option<ImageFormat> {
    match mime_type {
        "image/jpeg" => Some(ImageFormat::Jpeg),
        "image/png" => Some(ImageFormat::Png),
        _ => None,
    }
}

fn calculate_output_dimensions(width: u32, height: u32, max_dimension: u32) -> (u32, u32) {
    let longest = width.max(height);
    if longest <= max_dimension {
        return (width, height);
    }

    if width >= height {
        let scaled_height = ((u64::from(height) * u64::from(max_dimension)) + u64::from(width) / 2)
            / u64::from(width);
        (max_dimension, scaled_height.max(1) as u32)
    } else {
        let scaled_width = ((u64::from(width) * u64::from(max_dimension)) + u64::from(height) / 2)
            / u64::from(height);
        (scaled_width.max(1) as u32, max_dimension)
    }
}

fn resize_image_to_limit(
    mime_type: &str,
    image_bytes: &[u8],
    max_dimension: u32,
) -> Result<ResizeResult, String> {
    let normalized_mime_type = normalize_image_mime_type(mime_type);
    let image_format = image_format_for_mime_type(&normalized_mime_type).ok_or_else(|| {
        format!(
            "Unsupported image type `{normalized_mime_type}`. This function currently supports JPEG and PNG uploads."
        )
    })?;

    let decoded = image::load_from_memory_with_format(image_bytes, image_format)
        .map_err(|err| format!("Failed to decode image: {err}"))?;
    let (original_width, original_height) = decoded.dimensions();
    let (output_width, output_height) =
        calculate_output_dimensions(original_width, original_height, max_dimension);

    if (original_width, original_height) == (output_width, output_height) {
        return Ok(ResizeResult {
            mime_type: normalized_mime_type,
            original_width,
            original_height,
            output_width,
            output_height,
            resized: false,
            bytes: image_bytes.to_vec(),
        });
    }

    let resized = fast_resize_image(&decoded, output_width, output_height)
        .map_err(|err| format!("Failed to resize image: {err}"))?;
    let bytes = encode_image(&resized, image_format)
        .map_err(|err| format!("Failed to encode resized image: {err}"))?;

    Ok(ResizeResult {
        mime_type: normalized_mime_type,
        original_width,
        original_height,
        output_width,
        output_height,
        resized: true,
        bytes,
    })
}

fn encode_image(image: &DynamicImage, format: ImageFormat) -> Result<Vec<u8>, image::ImageError> {
    let mut output = Vec::new();

    match format {
        ImageFormat::Jpeg => {
            let mut encoder = JpegEncoder::new_with_quality(&mut output, JPEG_QUALITY);
            encoder.encode_image(image)?;
        }
        ImageFormat::Png => {
            let rgba = image.to_rgba8();
            let encoder = PngEncoder::new(&mut output);
            encoder.write_image(
                rgba.as_raw(),
                rgba.width(),
                rgba.height(),
                image::ExtendedColorType::Rgba8,
            )?;
        }
        _ => unreachable!("image format already validated"),
    }

    Ok(output)
}

fn fast_resize_image(
    image: &DynamicImage,
    output_width: u32,
    output_height: u32,
) -> Result<DynamicImage, String> {
    use fir::{FilterType as FirFilterType, Resizer};

    let src_image = match image.pixel_type() {
        Some(_) => image.clone(),
        None => DynamicImage::ImageRgba8(image.to_rgba8()),
    };
    let mut dst_image = match &src_image {
        DynamicImage::ImageLuma8(_) => DynamicImage::new_luma8(output_width, output_height),
        DynamicImage::ImageLumaA8(_) => DynamicImage::new_luma_a8(output_width, output_height),
        DynamicImage::ImageRgb8(_) => DynamicImage::new_rgb8(output_width, output_height),
        DynamicImage::ImageRgba8(_) => DynamicImage::new_rgba8(output_width, output_height),
        DynamicImage::ImageLuma16(_) => DynamicImage::new_luma16(output_width, output_height),
        DynamicImage::ImageLumaA16(_) => DynamicImage::new_luma_a16(output_width, output_height),
        DynamicImage::ImageRgb16(_) => DynamicImage::new_rgb16(output_width, output_height),
        DynamicImage::ImageRgba16(_) => DynamicImage::new_rgba16(output_width, output_height),
        DynamicImage::ImageRgb32F(_) => DynamicImage::new_rgb32f(output_width, output_height),
        DynamicImage::ImageRgba32F(_) => DynamicImage::new_rgba32f(output_width, output_height),
        _ => DynamicImage::new_rgba8(output_width, output_height),
    };

    let mut resizer = Resizer::new();
    let options = fir::ResizeOptions::new()
        .resize_alg(fir::ResizeAlg::Convolution(FirFilterType::CatmullRom));

    resizer
        .resize(&src_image, &mut dst_image, &options)
        .map_err(|err| err.to_string())?;

    Ok(dst_image)
}

fn env_bytes(value_key: &str, path_key: &str) -> Result<Vec<u8>, String> {
    if let Ok(value) = env::var(value_key) {
        if value.trim().is_empty() {
            return Err(format!(
                "Environment variable `{value_key}` is set but empty."
            ));
        }

        return Ok(normalize_env_pem(&value).into_bytes());
    }

    if let Ok(path) = env::var(path_key) {
        if path.trim().is_empty() {
            return Err(format!(
                "Environment variable `{path_key}` is set but empty."
            ));
        }

        return fs::read(&path)
            .map_err(|err| format!("Failed reading `{path_key}` file `{path}`: {err}"));
    }

    Err(format!(
        "Missing signing credentials. Set `{value_key}` or `{path_key}`."
    ))
}

fn normalize_env_pem(value: &str) -> String {
    let trimmed = value.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .or_else(|| trimmed.strip_prefix('\'').and_then(|inner| inner.strip_suffix('\'')))
        .unwrap_or(trimmed);

    unquoted.replace("\\n", "\n").replace("\r\n", "\n")
}

fn parse_signing_alg(value: &str) -> Result<SigningAlg, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "es256" => Ok(SigningAlg::Es256),
        "es384" => Ok(SigningAlg::Es384),
        "es512" => Ok(SigningAlg::Es512),
        "ps256" => Ok(SigningAlg::Ps256),
        "ps384" => Ok(SigningAlg::Ps384),
        "ps512" => Ok(SigningAlg::Ps512),
        "ed25519" => Ok(SigningAlg::Ed25519),
        other => Err(format!(
            "Unsupported signing algorithm `{other}`. Use one of es256, es384, es512, ps256, ps384, ps512, or ed25519."
        )),
    }
}

fn signer_config_from_env() -> Result<SignerConfig, String> {
    let cert_chain = env_bytes("C2PA_SIGN_CERT_PEM", "C2PA_SIGN_CERT_PATH")?;
    let private_key = env_bytes("C2PA_SIGN_KEY_PEM", "C2PA_SIGN_KEY_PATH")?;
    let algorithm = match env::var("C2PA_SIGN_ALG") {
        Ok(value) => parse_signing_alg(&value)?,
        Err(_) => SigningAlg::Es256,
    };
    let timestamp_url = env::var("C2PA_TIMESTAMP_URL")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());

    Ok(SignerConfig {
        cert_chain,
        private_key,
        algorithm,
        timestamp_url,
    })
}

fn sign_resized_image(
    mime_type: &str,
    original_bytes: &[u8],
    resized: &ResizeResult,
    max_dimension: u32,
) -> Result<Vec<u8>, String> {
    let signer_config = signer_config_from_env()?;
    let signer = create_signer::from_keys(
        &signer_config.cert_chain,
        &signer_config.private_key,
        signer_config.algorithm,
        signer_config.timestamp_url,
    )
    .map_err(|err| format!("Failed to create C2PA signer: {err}"))?;

    let definition = json!({
        "title": "Resized image",
        "format": mime_type,
        "claim_generator_info": [
            {
                "name": CLAIM_GENERATOR_NAME,
                "version": env!("CARGO_PKG_VERSION"),
            }
        ]
    })
    .to_string();

    let mut builder = Builder::from_json(&definition)
        .map_err(|err| format!("Failed to create manifest builder: {err}"))?;

    builder
        .add_ingredient_from_stream(
            json!({
                "title": "Original upload",
                "relationship": "parentOf",
                "label": ORIGINAL_INGREDIENT_LABEL,
            })
            .to_string(),
            mime_type,
            &mut Cursor::new(original_bytes),
        )
        .map_err(|err| format!("Failed to add original upload as ingredient: {err}"))?;

    builder
        .add_action(json!({
            "action": c2pa_action::RESIZED,
            "parameters": {
                "ingredientIds": [ORIGINAL_INGREDIENT_LABEL],
                "from": {
                    "width": resized.original_width,
                    "height": resized.original_height,
                },
                "to": {
                    "width": resized.output_width,
                    "height": resized.output_height,
                },
                "longestEdgeLimit": max_dimension,
            },
            "softwareAgent": {
                "name": CLAIM_GENERATOR_NAME,
                "version": env!("CARGO_PKG_VERSION"),
            }
        }))
        .map_err(|err| format!("Failed to add resize action to manifest: {err}"))?;

    let mut source = Cursor::new(resized.bytes.as_slice());
    let mut dest = Cursor::new(Vec::new());

    builder
        .sign(signer.as_ref(), mime_type, &mut source, &mut dest)
        .map_err(|err| format!("Failed to sign resized image: {err}"))?;

    Ok(dest.into_inner())
}

fn processing_summary(
    resize_result: &ResizeResult,
    manifest_updated: bool,
    max_dimension: u32,
) -> ProcessingSummary {
    ProcessingSummary {
        resized: resize_result.resized,
        manifest_updated,
        max_longest_edge: max_dimension,
        original: ProcessingDimensions {
            width: resize_result.original_width,
            height: resize_result.original_height,
        },
        output: ProcessingDimensions {
            width: resize_result.output_width,
            height: resize_result.output_height,
        },
    }
}

fn requested_max_dimension(request: &Request) -> Result<u32, String> {
    let query = request.uri().query().unwrap_or("");
    for pair in query.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            if key == "long" {
                let parsed = value.parse::<u32>().map_err(|_| {
                    format!("Invalid `long` query parameter `{value}`. Use a positive integer.")
                })?;
                if parsed == 0 {
                    return Err(
                        "Invalid `long` query parameter `0`. Use a positive integer.".to_string(),
                    );
                }
                return Ok(parsed);
            }
        }
    }

    Ok(MAX_IMAGE_DIMENSION)
}

fn collect_manifest_lineage<'a>(reader: &'a Reader) -> ManifestLineage<'a> {
    let mut manifests = Vec::new();
    let mut labels = Vec::new();
    let mut seen = HashSet::new();

    let mut current = reader.active_manifest();
    while let Some(manifest) = current {
        let label = manifest.label().unwrap_or("<unlabeled>").to_string();
        if !seen.insert(label.clone()) {
            break;
        }

        labels.push(label.clone());
        manifests.push(manifest);

        current = manifest
            .parent()
            .and_then(|ingredient| ingredient.active_manifest())
            .and_then(|parent_label| reader.manifests().get(parent_label));
    }

    ManifestLineage { manifests, labels }
}

fn manifest_actions(manifest: &Manifest) -> Option<Actions> {
    manifest.find_assertion(Actions::LABEL).ok()
}

fn lineage_actions(lineage: &ManifestLineage<'_>) -> Vec<ActionRecord> {
    let mut records = Vec::new();

    for manifest in &lineage.manifests {
        let manifest_label = manifest.label().unwrap_or("<unlabeled>");
        if let Some(actions) = manifest_actions(manifest) {
            for action in actions.actions() {
                records.push(ActionRecord {
                    manifest_label: manifest_label.to_string(),
                    action_name: action.action().to_string(),
                    digital_source_type: action.source_type().map(describe_source_type),
                    when: action.when().map(ToOwned::to_owned),
                });
            }
        }
    }

    records
}

fn describe_source_type(source_type: &DigitalSourceType) -> String {
    source_type.to_string()
}

fn classify_capture_source(source_type: &DigitalSourceType) -> bool {
    matches!(
        source_type,
        DigitalSourceType::DigitalCapture
            | DigitalSourceType::ComputationalCapture
            | DigitalSourceType::CompositeCapture
    )
}

fn is_edit_action(action_name: &str) -> bool {
    matches!(
        action_name,
        "c2pa.color_adjustments"
            | "c2pa.converted"
            | "c2pa.cropped"
            | "c2pa.drawing"
            | "c2pa.edited"
            | "c2pa.filtered"
            | "c2pa.orientation"
            | "c2pa.placed"
            | "c2pa.removed"
            | "c2pa.redacted"
            | "c2pa.repackaged"
            | "c2pa.resized"
            | "c2pa.transcoded"
            | "c2pa.unknown"
    )
}

fn is_ai_source_type(source_type: &DigitalSourceType) -> bool {
    matches!(
        source_type,
        DigitalSourceType::TrainedAlgorithmicData
            | DigitalSourceType::CompositeWithTrainedAlgorithmicMedia
            | DigitalSourceType::TrainedAlgorithmicMedia
            | DigitalSourceType::AlgorithmicMedia
            | DigitalSourceType::VirtualRecording
            | DigitalSourceType::CompositeSynthetic
    )
}

fn is_ai_source_type_label(source_type: &str) -> bool {
    matches!(
        source_type,
        "http://c2pa.org/digitalsourcetype/trainedAlgorithmicData"
            | "http://cv.iptc.org/newscodes/digitalsourcetype/compositeWithTrainedAlgorithmicMedia"
            | "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"
            | "http://cv.iptc.org/newscodes/digitalsourcetype/algorithmicMedia"
            | "http://cv.iptc.org/newscodes/digitalsourcetype/virtualRecording"
            | "http://cv.iptc.org/newscodes/digitalsourcetype/compositeSynthetic"
    )
}

fn is_ai_related_action(action: &ActionRecord) -> bool {
    action
        .digital_source_type
        .as_deref()
        .is_some_and(is_ai_source_type_label)
}

fn validation_codes(reader: &Reader) -> Vec<String> {
    reader
        .validation_status()
        .unwrap_or(&[])
        .iter()
        .map(|status| status.code().to_string())
        .collect()
}

fn has_status(codes: &[String], target: &str) -> bool {
    codes.iter().any(|code| code == target)
}

fn check_result<'a>(analysis: &'a ManifestAnalysis, id: &str) -> Option<&'a AnalysisCheck> {
    analysis.checks.iter().find(|check| check.id == id)
}

fn credential_analysis(reader: &Reader, codes: &[String]) -> CredentialAnalysis {
    let manifest = reader.active_manifest();
    let signature_valid = !has_status(codes, SIGNING_CREDENTIAL_INVALID)
        && !has_status(codes, SIGNING_CREDENTIAL_REVOKED);
    let cert_expired = has_status(codes, SIGNING_CREDENTIAL_EXPIRED);
    let inside_validity = has_status(codes, CLAIM_SIGNATURE_INSIDE_VALIDITY)
        || has_status(codes, TIME_OF_SIGNING_INSIDE_VALIDITY);
    let inside_validity = inside_validity && !has_status(codes, CLAIM_SIGNATURE_OUTSIDE_VALIDITY);
    let cert_trusted = has_status(codes, SIGNING_CREDENTIAL_TRUSTED);
    let timestamp_valid = has_status(codes, TIMESTAMP_VALIDATED)
        && !has_status(codes, TIMESTAMP_MISMATCH)
        && !has_status(codes, TIMESTAMP_MALFORMED)
        && !has_status(codes, TIMESTAMP_OUTSIDE_VALIDITY);

    CredentialAnalysis {
        issuer: manifest.and_then(|m| m.issuer()),
        common_name: manifest.and_then(|m| m.common_name()),
        cert_serial_number: manifest
            .and_then(|m| m.signature_info())
            .and_then(|s| s.cert_serial_number.clone()),
        signing_time: manifest.and_then(|m| m.time()),
        signature_valid,
        inside_validity,
        cert_expired,
        cert_trusted,
        timestamp_authority: None,
        timestamp_valid,
    }
}

fn check_has_edits(_reader: &Reader, lineage: &ManifestLineage<'_>) -> AnalysisCheck {
    let actions = lineage_actions(lineage);
    if actions.is_empty() {
        return AnalysisCheck {
            id: "has_edits",
            label: "Human edits detected in provenance",
            result: None,
            summary: "No readable actions were found across the manifest lineage.".to_string(),
            details: json!({}),
        };
    }

    let edit_actions = actions
        .iter()
        .filter(|record| is_edit_action(&record.action_name))
        .map(|record| {
            json!({
                "manifest_label": record.manifest_label,
                "action": record.action_name,
                "digital_source_type": record.digital_source_type,
                "when": record.when,
            })
        })
        .collect::<Vec<_>>();

    if edit_actions.is_empty() {
        AnalysisCheck {
            id: "has_edits",
            label: "Human edits detected in provenance",
            result: Some(false),
            summary: "No edit actions were detected in the manifest lineage.".to_string(),
            details: json!({
                "manifest_lineage": lineage.labels,
            }),
        }
    } else {
        AnalysisCheck {
            id: "has_edits",
            label: "Human edits detected in provenance",
            result: Some(true),
            summary: format!(
                "Detected {} edit action(s) in the manifest lineage.",
                edit_actions.len()
            ),
            details: json!({
                "edit_actions": edit_actions,
            }),
        }
    }
}

fn check_has_ai_operations(_reader: &Reader, lineage: &ManifestLineage<'_>) -> AnalysisCheck {
    let actions = lineage_actions(lineage);
    if actions.is_empty() {
        return AnalysisCheck {
            id: "has_ai_operations",
            label: "AI operations detected in provenance",
            result: None,
            summary: "No readable actions were found across the manifest lineage.".to_string(),
            details: json!({}),
        };
    }

    let ai_actions = actions
        .iter()
        .filter(|record| is_ai_related_action(record))
        .map(|record| {
            json!({
                "manifest_label": record.manifest_label,
                "action": record.action_name,
                "digital_source_type": record.digital_source_type,
                "when": record.when,
            })
        })
        .collect::<Vec<_>>();

    if ai_actions.is_empty() {
        AnalysisCheck {
            id: "has_ai_operations",
            label: "AI operations detected in provenance",
            result: Some(false),
            summary: "No AI-related operations were detected in the manifest lineage.".to_string(),
            details: json!({
                "manifest_lineage": lineage.labels,
            }),
        }
    } else {
        AnalysisCheck {
            id: "has_ai_operations",
            label: "AI operations detected in provenance",
            result: Some(true),
            summary: format!(
                "Detected {} AI-related action(s) in the manifest lineage.",
                ai_actions.len()
            ),
            details: json!({
                "ai_actions": ai_actions,
            }),
        }
    }
}

fn camera_capture_check_from_actions(
    origin_label: &str,
    actions: Option<&Actions>,
) -> AnalysisCheck {
    let Some(actions) = actions else {
        return AnalysisCheck {
            id: "captured_by_c2pa_device",
            label: "Captured by a C2PA camera/device",
            result: None,
            summary: format!(
                "Origin manifest `{origin_label}` does not include a readable actions assertion."
            ),
            details: json!({
                "origin_manifest_label": origin_label,
            }),
        };
    };

    let created_action = actions
        .actions()
        .iter()
        .find(|action| action.action() == c2pa_action::CREATED);

    let Some(created_action) = created_action else {
        return AnalysisCheck {
            id: "captured_by_c2pa_device",
            label: "Captured by a C2PA camera/device",
            result: None,
            summary: format!(
                "Origin manifest `{origin_label}` has no `c2pa.created` action, so original capture cannot be confirmed yet."
            ),
            details: json!({
                "origin_manifest_label": origin_label,
                "available_actions": actions.actions().iter().map(Action::action).collect::<Vec<_>>(),
            }),
        };
    };

    match created_action.source_type() {
        Some(source_type) => {
            let result = classify_capture_source(source_type);
            let source_type_label = describe_source_type(source_type);
            let summary = match result {
                true => format!(
                    "Origin manifest `{origin_label}` marks the `c2pa.created` action as `{source_type_label}`, which indicates camera capture."
                ),
                false => format!(
                    "Origin manifest `{origin_label}` marks the `c2pa.created` action as `{source_type_label}`, which is not a camera-capture source type."
                ),
            };

            AnalysisCheck {
                id: "captured_by_c2pa_device",
                label: "Captured by a C2PA camera/device",
                result: Some(result),
                summary,
                details: json!({
                    "origin_manifest_label": origin_label,
                    "created_action": {
                        "action": created_action.action(),
                        "digital_source_type": source_type_label,
                        "when": created_action.when(),
                    },
                }),
            }
        }
        None => AnalysisCheck {
            id: "captured_by_c2pa_device",
            label: "Captured by a C2PA camera/device",
            result: None,
            summary: format!(
                "Origin manifest `{origin_label}` includes `c2pa.created`, but it does not declare a digital source type."
            ),
            details: json!({
                "origin_manifest_label": origin_label,
                "created_action": {
                    "action": created_action.action(),
                    "when": created_action.when(),
                },
            }),
        },
    }
}

fn check_camera_capture(_reader: &Reader, lineage: &ManifestLineage<'_>) -> AnalysisCheck {
    let Some(origin_manifest) = lineage.manifests.last() else {
        return AnalysisCheck {
            id: "captured_by_c2pa_device",
            label: "Captured by a C2PA camera/device",
            result: None,
            summary: "No manifest lineage could be resolved from the uploaded asset.".to_string(),
            details: json!({}),
        };
    };

    let origin_label = origin_manifest.label().unwrap_or("<unlabeled>");
    let actions = manifest_actions(origin_manifest);
    camera_capture_check_from_actions(origin_label, actions.as_ref())
}

fn build_analysis(reader: &Reader) -> ManifestAnalysis {
    let lineage = collect_manifest_lineage(reader);
    let codes = validation_codes(reader);

    let summary = AnalysisSummary {
        active_manifest_label: reader
            .active_manifest()
            .and_then(|manifest| manifest.label().map(ToOwned::to_owned)),
        origin_manifest_label: lineage
            .manifests
            .last()
            .and_then(|manifest| manifest.label().map(ToOwned::to_owned)),
        manifest_count: reader.manifests().len(),
        manifest_lineage: lineage.labels.clone(),
    };

    let credential = credential_analysis(reader, &codes);
    let checks = CHECKS
        .iter()
        .map(|check| check(reader, &lineage))
        .collect::<Vec<_>>();

    ManifestAnalysis {
        summary,
        credential,
        checks,
    }
}

fn build_verdict(has_c2pa: bool, analysis: &ManifestAnalysis, codes: &[String]) -> Verdict {
    if !has_c2pa {
        return Verdict {
            origin_status: OriginStatus::Unknown,
            ai_status: AiStatus::Unknown,
            manifest_trust: TrustTier::None,
            decision: Decision::RejectUnknown,
            reasons: vec!["has_c2pa.false".to_string()],
        };
    }

    let capture_check = check_result(analysis, "captured_by_c2pa_device");
    let ai_check = check_result(analysis, "has_ai_operations");

    let origin_status = match capture_check.and_then(|check| check.result) {
        Some(true) => OriginStatus::CameraCapture,
        Some(false) => OriginStatus::NonCamera,
        None => OriginStatus::Unknown,
    };

    let ai_status = match ai_check.and_then(|check| check.result) {
        Some(false) => AiStatus::NoneDetected,
        Some(true) => match origin_status {
            OriginStatus::NonCamera => AiStatus::AiGenerated,
            _ => AiStatus::AiEdited,
        },
        None => AiStatus::Unknown,
    };

    let manifest_trust = match (
        analysis.credential.signature_valid,
        analysis.credential.cert_trusted,
    ) {
        (true, true) => TrustTier::Strong,
        (true, false) => TrustTier::Weak,
        (false, _) => TrustTier::Untrusted,
    };

    let decision = match (origin_status, ai_status) {
        (OriginStatus::CameraCapture, AiStatus::NoneDetected) => match manifest_trust {
            TrustTier::Strong => Decision::AcceptStrong,
            TrustTier::Weak => Decision::AcceptWeak,
            TrustTier::Untrusted | TrustTier::None => Decision::RejectUnknown,
        },
        (_, AiStatus::AiEdited | AiStatus::AiGenerated) => Decision::RejectAi,
        (OriginStatus::NonCamera, _) => Decision::RejectNonCamera,
        _ => Decision::RejectUnknown,
    };

    let mut reasons = codes.to_vec();
    match origin_status {
        OriginStatus::CameraCapture => reasons.push("origin.camera_capture".to_string()),
        OriginStatus::NonCamera => reasons.push("origin.non_camera".to_string()),
        OriginStatus::Unknown => reasons.push("origin.unknown".to_string()),
    }

    match ai_status {
        AiStatus::NoneDetected => reasons.push("ai.none_detected".to_string()),
        AiStatus::AiEdited => reasons.push("ai.edited".to_string()),
        AiStatus::AiGenerated => reasons.push("ai.generated".to_string()),
        AiStatus::Unknown => reasons.push("ai.unknown".to_string()),
    }

    Verdict {
        origin_status,
        ai_status,
        manifest_trust,
        decision,
        reasons,
    }
}

async fn handler(event: Request, app_state: AppState) -> Result<Response<Body>, Error> {
    if event.method() == Method::OPTIONS {
        return json_response(204, String::new());
    }

    let auth_started_at = Instant::now();
    let user_id = match verify_supabase_jwt(&event) {
        Ok(user_id) => user_id,
        Err(detail) => return error_response(401, "Unauthorized", &detail),
    };
    tracing::info!(
        step = "verify_supabase_jwt",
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
    let resize_result = match resize_image_to_limit(&mime_type, &image_bytes, max_dimension) {
        Ok(result) => result,
        Err(detail) => return error_response(415, "Unsupported image", &detail),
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
    let processing = processing_summary(&resize_result, resize_result.resized, max_dimension);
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

    let upload_started_at = Instant::now();
    let bucket = match env::var("S3_BUCKET") {
        Ok(value) => value,
        Err(_) => return error_response(500, "Server misconfigured", "Missing environment variable `S3_BUCKET`."),
    };
    let region = match env::var("S3_REGION") {
        Ok(value) => value,
        Err(_) => return error_response(500, "Server misconfigured", "Missing environment variable `S3_REGION`."),
    };
    let photo_id = Uuid::new_v4().to_string();
    let file_ext = if resize_result.mime_type == "image/png" {
        "png"
    } else {
        "jpg"
    };
    let object_key = format!("{user_id}/{photo_id}.{file_ext}");
    if let Err(err) = app_state
        .s3_client
        .put_object()
        .bucket(&bucket)
        .key(&object_key)
        .body(ByteStream::from(output_bytes.clone()))
        .content_type(&resize_result.mime_type)
        .send()
        .await
    {
        return error_response(
            500,
            "Unable to upload processed image",
            &err.to_string(),
        );
    }
    let public_url = public_object_url(&bucket, &region, &object_key);
    tracing::info!(
        step = "upload_processed_image",
        elapsed_ms = upload_started_at.elapsed().as_millis(),
        bucket = %bucket,
        object_key = %object_key,
        "Completed request step"
    );

    let db_started_at = Instant::now();
    let supabase_url = match env::var("SUPABASE_URL") {
        Ok(value) => value,
        Err(_) => return error_response(500, "Server misconfigured", "Missing environment variable `SUPABASE_URL`."),
    };
    let service_role_key = match env::var("SUPABASE_SERVICE_ROLE_KEY") {
        Ok(value) => value,
        Err(_) => return error_response(500, "Server misconfigured", "Missing environment variable `SUPABASE_SERVICE_ROLE_KEY`."),
    };
    let photo_row = json!({
        "id": photo_id,
        "user_id": user_id,
        "storage_url": public_url,
        "storage_key": object_key,
        "storage_provider": "s3",
        "object_key": object_key,
        "public_url": public_url,
        "signed_url": Value::Null,
        "file_ext": file_ext,
        "width": resize_result.original_width,
        "height": resize_result.original_height,
        "title": original_filename.clone().unwrap_or_else(|| "uploaded photo".to_string()),
        "is_public": true,
        "status": "ready",
    });

    let photo_resp = match insert_supabase_row(
        &app_state.http_client,
        &supabase_url,
        &service_role_key,
        "photos",
        &photo_row,
        Some("return=representation"),
    )
    .await
    {
        Ok(response) => response,
        Err(err) => {
            let _ = app_state
                .s3_client
                .delete_object()
                .bucket(&bucket)
                .key(&object_key)
                .send()
                .await;
            return error_response(500, "DB insert failed", &format!("photos insert request failed: {err}"));
        }
    };

    if !photo_resp.status().is_success() {
        let detail = photo_resp
            .text()
            .await
            .unwrap_or_else(|_| "photos insert failed".to_string());
        let _ = app_state
            .s3_client
            .delete_object()
            .bucket(&bucket)
            .key(&object_key)
            .send()
            .await;
        return error_response(500, "DB insert failed", &detail);
    }

    let c2pa_verified = matches!(verdict.decision, Decision::AcceptStrong | Decision::AcceptWeak);
    let has_ai = matches!(verdict.ai_status, AiStatus::AiEdited | AiStatus::AiGenerated);
    let manifest_for_db = manifest.clone();
    let metadata_row = json!({
        "photo_id": photo_id,
        "file_size": image_bytes.len(),
        "mime_type": resize_result.mime_type,
        "c2pa_manifest": manifest_for_db,
        "c2pa_verified": c2pa_verified,
        "c2pa_verified_at": c2pa_verified.then(|| Utc::now().to_rfc3339()),
        "has_ai": has_ai,
        "original_filename": original_filename,
        "file_ext": file_ext,
        "metadata_extracted_at": Utc::now().to_rfc3339(),
    });

    let metadata_resp = match insert_supabase_row(
        &app_state.http_client,
        &supabase_url,
        &service_role_key,
        "photos_metadata",
        &metadata_row,
        None,
    )
    .await
    {
        Ok(response) => response,
        Err(err) => {
            delete_supabase_photo(
                &app_state.http_client,
                &supabase_url,
                &service_role_key,
                &photo_id,
            )
            .await;
            let _ = app_state
                .s3_client
                .delete_object()
                .bucket(&bucket)
                .key(&object_key)
                .send()
                .await;
            return error_response(500, "DB insert failed", &format!("metadata insert request failed: {err}"));
        }
    };

    if !metadata_resp.status().is_success() {
        let detail = metadata_resp
            .text()
            .await
            .unwrap_or_else(|_| "metadata insert failed".to_string());
        delete_supabase_photo(
            &app_state.http_client,
            &supabase_url,
            &service_role_key,
            &photo_id,
        )
        .await;
        let _ = app_state
            .s3_client
            .delete_object()
            .bucket(&bucket)
            .key(&object_key)
            .send()
            .await;
        return error_response(500, "DB insert failed", &detail);
    }
    tracing::info!(
        step = "persist_photo_records",
        elapsed_ms = db_started_at.elapsed().as_millis(),
        photo_id = %photo_id,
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
            id: photo_id,
            storage_url: public_url,
            width: resize_result.output_width,
            height: resize_result.output_height,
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

#[tokio::main]
async fn main() -> Result<(), Error> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt().with_env_filter("info").init();

    let s3_client = s3_client_from_env()
        .await
        .map_err(|detail| -> Error { detail.into() })?;
    let app_state = AppState {
        s3_client,
        http_client: HttpClient::new(),
    };

    run(service_fn(move |event| {
        let app_state = app_state.clone();
        async move { handler(event, app_state).await }
    }))
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Rgb};

    #[test]
    fn camera_capture_check_passes_for_digital_capture() {
        let actions = Actions::new().add_action(
            Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::DigitalCapture),
        );

        let check = camera_capture_check_from_actions("manifest.origin", Some(&actions));
        assert_eq!(check.result, Some(true));
    }

    #[test]
    fn camera_capture_check_fails_for_synthetic_origin() {
        let actions = Actions::new().add_action(
            Action::new(c2pa_action::CREATED)
                .set_source_type(DigitalSourceType::TrainedAlgorithmicMedia),
        );

        let check = camera_capture_check_from_actions("manifest.origin", Some(&actions));
        assert_eq!(check.result, Some(false));
    }

    #[test]
    fn camera_capture_check_is_unknown_without_source_type() {
        let actions = Actions::new().add_action(Action::new(c2pa_action::CREATED));

        let check = camera_capture_check_from_actions("manifest.origin", Some(&actions));
        assert_eq!(check.result, None);
    }

    #[test]
    fn edit_action_is_detected() {
        assert!(is_edit_action(c2pa_action::EDITED));
        assert!(!is_edit_action(c2pa_action::CREATED));
    }

    #[test]
    fn ai_source_type_is_detected() {
        assert!(is_ai_source_type(
            &DigitalSourceType::TrainedAlgorithmicMedia
        ));
        assert!(!is_ai_source_type(&DigitalSourceType::DigitalCapture));
    }

    #[test]
    fn resize_dimensions_are_limited_by_longest_edge() {
        assert_eq!(
            calculate_output_dimensions(4000, 3000, MAX_IMAGE_DIMENSION),
            (1350, 1013)
        );
        assert_eq!(
            calculate_output_dimensions(3000, 4000, MAX_IMAGE_DIMENSION),
            (1013, 1350)
        );
    }

    #[test]
    fn resize_is_skipped_when_image_is_already_small_enough() {
        let image = DynamicImage::ImageRgb8(ImageBuffer::from_pixel(1200, 800, Rgb([0, 0, 0])));
        let bytes = encode_image(&image, ImageFormat::Jpeg).expect("jpeg encoding should work");

        let result = resize_image_to_limit("image/jpeg", &bytes, MAX_IMAGE_DIMENSION)
            .expect("resize should succeed");

        assert!(!result.resized);
        assert_eq!(result.output_width, 1200);
        assert_eq!(result.output_height, 800);
    }

    #[test]
    fn parse_requested_max_dimension_uses_default_when_missing() {
        let request = lambda_http::http::Request::builder()
            .uri("http://localhost/test")
            .body(lambda_http::Body::Empty)
            .expect("request should build");

        assert_eq!(
            requested_max_dimension(&request).unwrap(),
            MAX_IMAGE_DIMENSION
        );
    }

    #[test]
    fn parse_requested_max_dimension_reads_long_query_param() {
        let request = lambda_http::http::Request::builder()
            .uri("http://localhost/test?long=1080")
            .body(lambda_http::Body::Empty)
            .expect("request should build");

        assert_eq!(requested_max_dimension(&request).unwrap(), 1080);
    }

    #[test]
    fn parse_signing_algorithm_accepts_case_insensitive_values() {
        assert!(matches!(parse_signing_alg("ES256"), Ok(SigningAlg::Es256)));
        assert!(matches!(parse_signing_alg("ps256"), Ok(SigningAlg::Ps256)));
    }

    fn test_analysis(
        capture_result: Option<bool>,
        ai_result: Option<bool>,
        signature_valid: bool,
        cert_trusted: bool,
    ) -> ManifestAnalysis {
        ManifestAnalysis {
            summary: AnalysisSummary {
                active_manifest_label: None,
                origin_manifest_label: None,
                manifest_count: 0,
                manifest_lineage: Vec::new(),
            },
            credential: CredentialAnalysis {
                issuer: None,
                common_name: None,
                cert_serial_number: None,
                signing_time: None,
                signature_valid,
                inside_validity: false,
                cert_expired: false,
                cert_trusted,
                timestamp_authority: None,
                timestamp_valid: false,
            },
            checks: vec![
                AnalysisCheck {
                    id: "captured_by_c2pa_device",
                    label: "",
                    result: capture_result,
                    summary: String::new(),
                    details: json!({}),
                },
                AnalysisCheck {
                    id: "has_ai_operations",
                    label: "",
                    result: ai_result,
                    summary: String::new(),
                    details: json!({}),
                },
            ],
        }
    }

    #[test]
    fn verdict_accepts_clean_camera_capture_with_weak_provenance() {
        let analysis = test_analysis(Some(true), Some(false), true, false);

        let verdict = build_verdict(true, &analysis, &[SIGNING_CREDENTIAL_UNTRUSTED.to_string()]);

        assert!(matches!(verdict.origin_status, OriginStatus::CameraCapture));
        assert!(matches!(verdict.ai_status, AiStatus::NoneDetected));
        assert!(matches!(verdict.manifest_trust, TrustTier::Weak));
        assert!(matches!(verdict.decision, Decision::AcceptWeak));
    }

    #[test]
    fn verdict_rejects_camera_capture_with_ai_edits() {
        let analysis = test_analysis(Some(true), Some(true), true, false);

        let verdict = build_verdict(true, &analysis, &[SIGNING_CREDENTIAL_UNTRUSTED.to_string()]);

        assert!(matches!(verdict.origin_status, OriginStatus::CameraCapture));
        assert!(matches!(verdict.ai_status, AiStatus::AiEdited));
        assert!(matches!(verdict.manifest_trust, TrustTier::Weak));
        assert!(matches!(verdict.decision, Decision::RejectAi));
    }

    #[test]
    fn verdict_rejects_non_camera_ai_origin() {
        let analysis = test_analysis(Some(false), Some(true), true, false);

        let verdict = build_verdict(true, &analysis, &[SIGNING_CREDENTIAL_UNTRUSTED.to_string()]);

        assert!(matches!(verdict.origin_status, OriginStatus::NonCamera));
        assert!(matches!(verdict.ai_status, AiStatus::AiGenerated));
        assert!(matches!(verdict.manifest_trust, TrustTier::Weak));
        assert!(matches!(verdict.decision, Decision::RejectAi));
    }

    #[test]
    fn manifest_trust_can_be_strong_for_non_camera_content() {
        let analysis = test_analysis(Some(false), Some(true), true, true);

        let verdict = build_verdict(true, &analysis, &[SIGNING_CREDENTIAL_TRUSTED.to_string()]);

        assert!(matches!(verdict.origin_status, OriginStatus::NonCamera));
        assert!(matches!(verdict.ai_status, AiStatus::AiGenerated));
        assert!(matches!(verdict.manifest_trust, TrustTier::Strong));
        assert!(matches!(verdict.decision, Decision::RejectAi));
    }
}
