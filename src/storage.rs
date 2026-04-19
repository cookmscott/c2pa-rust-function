use aws_config::BehaviorVersion;
use aws_sdk_s3::{
    config::Region, presigning::PresigningConfig, primitives::ByteStream, Client as S3Client,
};
use chrono::Utc;
use reqwest::Client as HttpClient;
use serde_json::{json, Value};
use std::{collections::BTreeMap, env, time::Duration};
use uuid::Uuid;

use crate::local::LocalStorage;

#[derive(Clone)]
pub(crate) enum StorageService {
    Production(ProductionStorage),
    Local(LocalStorage),
}

impl StorageService {
    pub(crate) async fn from_env() -> Result<Self, String> {
        let backend = env::var("APP_BACKEND").unwrap_or_else(|_| "production".to_string());

        if backend.eq_ignore_ascii_case("local") {
            Ok(Self::Local(LocalStorage::from_env()))
        } else {
            Ok(Self::Production(ProductionStorage::from_env().await?))
        }
    }

    pub(crate) async fn persist(&self, request: PersistRequest<'_>) -> Result<StoredPhoto, String> {
        match self {
            Self::Production(storage) => storage.persist(request).await,
            Self::Local(storage) => storage.persist(request).await,
        }
    }

    pub(crate) async fn create_temp_upload(
        &self,
        request: PresignTempUploadRequest<'_>,
    ) -> Result<PresignedTempUpload, String> {
        match self {
            Self::Production(storage) => storage.create_temp_upload(request).await,
            Self::Local(_) => Err(
                "Presigned temp uploads are unavailable when `APP_BACKEND=local`. Keep using the legacy multipart upload flow for local-only development.".to_string(),
            ),
        }
    }

    pub(crate) async fn load_temp_upload(
        &self,
        request: TempUploadRequest<'_>,
    ) -> Result<TempUploadObject, String> {
        match self {
            Self::Production(storage) => storage.load_temp_upload(request).await,
            Self::Local(_) => {
                Err("Temp S3 uploads are unavailable when `APP_BACKEND=local`.".to_string())
            }
        }
    }

    pub(crate) async fn delete_temp_upload(&self, request: TempUploadRequest<'_>) {
        match self {
            Self::Production(storage) => storage.delete_temp_upload(request).await,
            Self::Local(_) => {}
        }
    }
}

pub(crate) struct PersistRequest<'a> {
    pub(crate) user_id: &'a str,
    pub(crate) original_filename: Option<&'a str>,
    pub(crate) mime_type: &'a str,
    pub(crate) output_bytes: &'a [u8],
    pub(crate) original_file_size: usize,
    pub(crate) original_width: u32,
    pub(crate) original_height: u32,
    pub(crate) output_width: u32,
    pub(crate) output_height: u32,
    pub(crate) manifest: Option<&'a Value>,
    pub(crate) c2pa_verified: bool,
    pub(crate) has_ai: bool,
}

#[derive(Clone)]
pub(crate) struct StoredPhoto {
    pub(crate) id: String,
    pub(crate) storage_url: String,
    pub(crate) width: u32,
    pub(crate) height: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct PresignTempUploadRequest<'a> {
    pub(crate) user_id: &'a str,
    pub(crate) filename: &'a str,
    pub(crate) content_type: &'a str,
}

#[derive(Clone)]
pub(crate) struct PresignedTempUpload {
    pub(crate) upload_url: String,
    pub(crate) tmp_key: String,
    pub(crate) expires_in_seconds: u64,
    pub(crate) required_headers: BTreeMap<String, String>,
}

#[derive(Clone, Copy)]
pub(crate) struct TempUploadRequest<'a> {
    pub(crate) user_id: &'a str,
    pub(crate) tmp_key: &'a str,
}

pub(crate) struct TempUploadObject {
    pub(crate) mime_type: String,
    pub(crate) bytes: Vec<u8>,
}

#[derive(Clone)]
pub(crate) struct ProductionStorage {
    s3_client: S3Client,
    http_client: HttpClient,
    bucket: String,
    region: String,
    tmp_upload_prefix: String,
    public_upload_prefix: String,
    presign_expiry_seconds: u64,
    supabase_url: String,
    service_role_key: String,
}

impl ProductionStorage {
    async fn from_env() -> Result<Self, String> {
        let region = env::var("S3_REGION")
            .map_err(|_| "Missing environment variable `S3_REGION`.".to_string())?;
        let config = aws_config::defaults(BehaviorVersion::latest())
            .region(Region::new(region.clone()))
            .load()
            .await;

        let bucket = env::var("S3_BUCKET")
            .map_err(|_| "Missing environment variable `S3_BUCKET`.".to_string())?;
        let tmp_upload_prefix = normalize_prefix(
            &env::var("TMP_UPLOAD_PREFIX").unwrap_or_else(|_| "tmp".to_string()),
            "TMP_UPLOAD_PREFIX",
        )?;
        let public_upload_prefix = normalize_prefix(
            &env::var("PUBLIC_UPLOAD_PREFIX").unwrap_or_else(|_| "public".to_string()),
            "PUBLIC_UPLOAD_PREFIX",
        )?;
        let presign_expiry_seconds = env::var("PRESIGN_EXPIRY_SECONDS")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(|value| {
                value.parse::<u64>().map_err(|_| {
                    "Invalid environment variable `PRESIGN_EXPIRY_SECONDS`. Use a positive integer."
                        .to_string()
                })
            })
            .transpose()?
            .unwrap_or(600);
        let supabase_url = env::var("SUPABASE_URL")
            .map_err(|_| "Missing environment variable `SUPABASE_URL`.".to_string())?;
        let service_role_key = env::var("SUPABASE_SERVICE_ROLE_KEY")
            .map_err(|_| "Missing environment variable `SUPABASE_SERVICE_ROLE_KEY`.".to_string())?;

        Ok(Self {
            s3_client: S3Client::new(&config),
            http_client: HttpClient::new(),
            bucket,
            region,
            tmp_upload_prefix,
            public_upload_prefix,
            presign_expiry_seconds,
            supabase_url,
            service_role_key,
        })
    }

    async fn create_temp_upload(
        &self,
        request: PresignTempUploadRequest<'_>,
    ) -> Result<PresignedTempUpload, String> {
        let extension = original_file_extension(request.filename).unwrap_or("bin");
        let tmp_key = format!(
            "{}/{}/{}.{}",
            self.tmp_upload_prefix,
            request.user_id,
            Uuid::new_v4(),
            extension
        );

        let presigned_request = self
            .s3_client
            .put_object()
            .bucket(&self.bucket)
            .key(&tmp_key)
            .content_type(request.content_type)
            .presigned(
                PresigningConfig::expires_in(Duration::from_secs(self.presign_expiry_seconds))
                    .map_err(|err| format!("Unable to build presign expiry config: {err}"))?,
            )
            .await
            .map_err(|err| format!("Unable to presign temp upload: {err}"))?;

        Ok(PresignedTempUpload {
            upload_url: presigned_request.uri().to_string(),
            tmp_key,
            expires_in_seconds: self.presign_expiry_seconds,
            required_headers: BTreeMap::from([(
                "Content-Type".to_string(),
                request.content_type.to_string(),
            )]),
        })
    }

    async fn load_temp_upload(
        &self,
        request: TempUploadRequest<'_>,
    ) -> Result<TempUploadObject, String> {
        self.validate_temp_upload_key(request.user_id, request.tmp_key)?;

        let output = self
            .s3_client
            .get_object()
            .bucket(&self.bucket)
            .key(request.tmp_key)
            .send()
            .await
            .map_err(|err| format!("Unable to load temp upload from S3: {err}"))?;
        let mime_type = output
            .content_type()
            .unwrap_or("application/octet-stream")
            .to_string();
        let bytes = output
            .body
            .collect()
            .await
            .map_err(|err| format!("Unable to read temp upload bytes: {err}"))?
            .into_bytes()
            .to_vec();

        Ok(TempUploadObject { mime_type, bytes })
    }

    async fn persist(&self, request: PersistRequest<'_>) -> Result<StoredPhoto, String> {
        let photo_id = Uuid::new_v4().to_string();
        let file_ext = file_extension_for_mime_type(request.mime_type);
        let object_key = format!(
            "{}/{}/{}.{}",
            self.public_upload_prefix, request.user_id, photo_id, file_ext
        );

        self.s3_client
            .put_object()
            .bucket(&self.bucket)
            .key(&object_key)
            .body(ByteStream::from(request.output_bytes.to_vec()))
            .content_type(request.mime_type)
            .send()
            .await
            .map_err(|err| format!("Unable to upload processed image: {err}"))?;

        let public_url = public_object_url(&self.bucket, &self.region, &object_key);

        let photo_row = json!({
            "id": photo_id,
            "user_id": request.user_id,
            "storage_url": public_url,
            "storage_key": object_key,
            "storage_provider": "s3",
            "object_key": object_key,
            "public_url": public_url,
            "signed_url": Value::Null,
            "file_ext": file_ext,
            "width": request.original_width,
            "height": request.original_height,
            "title": request.original_filename.unwrap_or("uploaded photo"),
            "is_public": true,
            "status": "ready",
        });

        let photo_resp = insert_supabase_row(
            &self.http_client,
            &self.supabase_url,
            &self.service_role_key,
            "photos",
            &photo_row,
            Some("return=representation"),
        )
        .await
        .map_err(|err| format!("photos insert request failed: {err}"));

        let photo_resp = match photo_resp {
            Ok(response) => response,
            Err(err) => {
                self.delete_uploaded_object(&object_key).await;
                return Err(err);
            }
        };

        if !photo_resp.status().is_success() {
            let detail = photo_resp
                .text()
                .await
                .unwrap_or_else(|_| "photos insert failed".to_string());
            self.delete_uploaded_object(&object_key).await;
            return Err(detail);
        }

        let metadata_row = json!({
            "photo_id": photo_id,
            "file_size": request.original_file_size,
            "mime_type": request.mime_type,
            "c2pa_manifest": request.manifest.cloned(),
            "c2pa_verified": request.c2pa_verified,
            "c2pa_verified_at": request.c2pa_verified.then(|| Utc::now().to_rfc3339()),
            "has_ai": request.has_ai,
            "original_filename": request.original_filename,
            "file_ext": file_ext,
            "metadata_extracted_at": Utc::now().to_rfc3339(),
        });

        let metadata_resp = insert_supabase_row(
            &self.http_client,
            &self.supabase_url,
            &self.service_role_key,
            "photos_metadata",
            &metadata_row,
            None,
        )
        .await
        .map_err(|err| format!("metadata insert request failed: {err}"));

        let metadata_resp = match metadata_resp {
            Ok(response) => response,
            Err(err) => {
                self.delete_supabase_photo(&photo_id).await;
                self.delete_uploaded_object(&object_key).await;
                return Err(err);
            }
        };

        if !metadata_resp.status().is_success() {
            let detail = metadata_resp
                .text()
                .await
                .unwrap_or_else(|_| "metadata insert failed".to_string());
            self.delete_supabase_photo(&photo_id).await;
            self.delete_uploaded_object(&object_key).await;
            return Err(detail);
        }

        Ok(StoredPhoto {
            id: photo_id,
            storage_url: public_url,
            width: request.output_width,
            height: request.output_height,
        })
    }

    async fn delete_uploaded_object(&self, object_key: &str) {
        let _ = self
            .s3_client
            .delete_object()
            .bucket(&self.bucket)
            .key(object_key)
            .send()
            .await;
    }

    async fn delete_temp_upload(&self, request: TempUploadRequest<'_>) {
        if self
            .validate_temp_upload_key(request.user_id, request.tmp_key)
            .is_ok()
        {
            self.delete_uploaded_object(request.tmp_key).await;
        }
    }

    async fn delete_supabase_photo(&self, photo_id: &str) {
        let _ = self
            .http_client
            .delete(format!(
                "{}/rest/v1/photos?id=eq.{}",
                self.supabase_url, photo_id
            ))
            .header("apikey", &self.service_role_key)
            .header("Authorization", format!("Bearer {}", self.service_role_key))
            .send()
            .await;
    }

    fn validate_temp_upload_key(&self, user_id: &str, tmp_key: &str) -> Result<(), String> {
        let expected_prefix = format!("{}/{}/", self.tmp_upload_prefix, user_id);
        if tmp_key.starts_with(&expected_prefix) {
            Ok(())
        } else {
            Err("Temp upload key is not owned by the authenticated user.".to_string())
        }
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

fn public_object_url(bucket: &str, region: &str, object_key: &str) -> String {
    if region == "us-east-1" {
        format!("https://{bucket}.s3.amazonaws.com/{object_key}")
    } else {
        format!("https://{bucket}.s3.{region}.amazonaws.com/{object_key}")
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

fn normalize_prefix(value: &str, env_name: &str) -> Result<String, String> {
    let normalized = value.trim().trim_matches('/').to_string();
    if normalized.is_empty() {
        Err(format!(
            "Environment variable `{env_name}` must not be empty or `/`."
        ))
    } else {
        Ok(normalized)
    }
}

fn original_file_extension(filename: &str) -> Option<&str> {
    let extension = filename.rsplit('.').next()?;
    if extension.eq_ignore_ascii_case(filename) || extension.is_empty() {
        None
    } else {
        Some(extension)
    }
}
