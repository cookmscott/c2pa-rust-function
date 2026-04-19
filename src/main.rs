mod app;
mod auth;
mod local;
mod storage;

use app::{handler, AppState};
use auth::AuthService;
use bytes::Bytes;
use c2pa::{
    assertions::{c2pa_action, Action, Actions, DigitalSourceType},
    Manifest, Reader,
};
use image::{GenericImageView, ImageFormat};
use lambda_http::{run, service_fn, Body, Error, Request};
use serde::{Serialize, Serializer};
use serde_json::{json, Value};
use std::collections::HashSet;
use storage::StorageService;

type ManifestCheck = fn(&Reader, &ManifestLineage<'_>) -> AnalysisCheck;

const CHECKS: [ManifestCheck; 3] = [
    check_camera_capture,
    check_has_edits,
    check_has_ai_operations,
];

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
    max_longest_edge: Option<u32>,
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
    photo: Option<PhotoResponse>,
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

fn inspect_image_dimensions(mime_type: &str, image_bytes: &[u8]) -> Result<(u32, u32), String> {
    let normalized_mime_type = normalize_image_mime_type(mime_type);
    let image_format = image_format_for_mime_type(&normalized_mime_type).ok_or_else(|| {
        format!("Unsupported image type `{normalized_mime_type}`.")
    })?;
    let decoded = image::load_from_memory_with_format(image_bytes, image_format)
        .map_err(|err| format!("Failed to decode image: {err}"))?;

    Ok(decoded.dimensions())
}

fn processing_summary(dimensions: Option<(u32, u32)>) -> ProcessingSummary {
    let (width, height) = dimensions.unwrap_or((0, 0));
    ProcessingSummary {
        resized: false,
        manifest_updated: false,
        max_longest_edge: None,
        original: ProcessingDimensions {
            width,
            height,
        },
        output: ProcessingDimensions {
            width,
            height,
        },
    }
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

#[tokio::main]
async fn main() -> Result<(), Error> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt().with_env_filter("info").init();

    let app_state = AppState {
        auth: AuthService::from_env().map_err(|detail| -> Error { detail.into() })?,
        storage: StorageService::from_env()
            .await
            .map_err(|detail| -> Error { detail.into() })?,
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
