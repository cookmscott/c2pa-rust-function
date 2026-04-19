use crate::storage::{PersistRequest, StoredPhoto};
use serde_json::json;
use std::{
    env, fs,
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Clone)]
pub(crate) struct LocalStorage {
    output_dir: PathBuf,
    public_base_url: String,
    public_path_prefix: String,
}

impl LocalStorage {
    pub(crate) fn from_env() -> Self {
        let output_dir =
            env::var("LOCAL_OUTPUT_DIR").unwrap_or_else(|_| "local-output".to_string());
        let public_base_url =
            env::var("LOCAL_BASE_URL").unwrap_or_else(|_| "http://localhost:8000".to_string());
        let public_path_prefix =
            env::var("LOCAL_PUBLIC_PATH_PREFIX").unwrap_or_else(|_| "local-output".to_string());

        Self {
            output_dir: PathBuf::from(output_dir),
            public_base_url,
            public_path_prefix,
        }
    }

    pub(crate) async fn persist(&self, request: PersistRequest<'_>) -> Result<StoredPhoto, String> {
        let photo_id = Uuid::new_v4().to_string();
        let file_ext = file_extension_for_mime_type(request.mime_type);
        let safe_user_id = sanitize_path_component(request.user_id);
        let photo_relative_path = PathBuf::from("photos")
            .join(&safe_user_id)
            .join(format!("{photo_id}.{file_ext}"));
        let photo_path = self.output_dir.join(&photo_relative_path);

        write_bytes(&photo_path, request.output_bytes)?;

        let storage_url = join_url(
            &self.public_base_url,
            &format!(
                "{}/{}",
                self.public_path_prefix.trim_matches('/'),
                photo_relative_path.to_string_lossy().replace('\\', "/")
            ),
        );

        let photo_record_path = self
            .output_dir
            .join("records/photos")
            .join(format!("{photo_id}.json"));
        let metadata_record_path = self
            .output_dir
            .join("records/photos_metadata")
            .join(format!("{photo_id}.json"));

        let photo_record = json!({
            "id": photo_id,
            "user_id": request.user_id,
            "storage_url": storage_url,
            "storage_key": photo_relative_path.to_string_lossy().replace('\\', "/"),
            "storage_provider": "local",
            "object_key": photo_relative_path.to_string_lossy().replace('\\', "/"),
            "public_url": storage_url,
            "signed_url": serde_json::Value::Null,
            "file_ext": file_ext,
            "width": request.original_width,
            "height": request.original_height,
            "title": request
                .original_filename
                .unwrap_or("uploaded photo"),
            "is_public": true,
            "status": "ready",
        });

        write_json(&photo_record_path, &photo_record)?;

        let metadata_record = json!({
            "photo_id": photo_id,
            "file_size": request.original_file_size,
            "mime_type": request.mime_type,
            "c2pa_manifest": request.manifest.cloned(),
            "c2pa_verified": request.c2pa_verified,
            "c2pa_verified_at": request
                .c2pa_verified
                .then(chrono::Utc::now)
                .map(|timestamp| timestamp.to_rfc3339()),
            "has_ai": request.has_ai,
            "original_filename": request.original_filename,
            "file_ext": file_ext,
            "metadata_extracted_at": chrono::Utc::now().to_rfc3339(),
        });

        if let Err(err) = write_json(&metadata_record_path, &metadata_record) {
            let _ = fs::remove_file(&photo_path);
            let _ = fs::remove_file(&photo_record_path);
            return Err(err);
        }

        Ok(StoredPhoto {
            id: photo_id,
            storage_url,
            width: request.output_width,
            height: request.output_height,
        })
    }
}

fn file_extension_for_mime_type(mime_type: &str) -> &'static str {
    match mime_type {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        "image/bmp" => "bmp",
        "image/tiff" => "tiff",
        "image/avif" => "avif",
        "image/heic" => "heic",
        "image/heif" => "heif",
        _ => "bin",
    }
}

fn sanitize_path_component(value: &str) -> String {
    let sanitized = value
        .chars()
        .map(|ch| match ch {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' => ch,
            _ => '_',
        })
        .collect::<String>();

    if sanitized.is_empty() {
        "local-user".to_string()
    } else {
        sanitized
    }
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "Failed to create local output directory `{}`: {err}",
                parent.display()
            )
        })?;
    }

    fs::write(path, bytes).map_err(|err| {
        format!(
            "Failed to write local output file `{}`: {err}",
            path.display()
        )
    })
}

fn write_json(path: &Path, value: &serde_json::Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "Failed to create local records directory `{}`: {err}",
                parent.display()
            )
        })?;
    }

    let serialized = serde_json::to_vec_pretty(value).map_err(|err| {
        format!(
            "Failed to serialize local JSON record `{}`: {err}",
            path.display()
        )
    })?;

    fs::write(path, serialized).map_err(|err| {
        format!(
            "Failed to write local JSON record `{}`: {err}",
            path.display()
        )
    })
}

fn join_url(base: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}
