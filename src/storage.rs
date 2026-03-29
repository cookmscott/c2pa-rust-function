use aws_config::BehaviorVersion;
use aws_sdk_s3::{config::Region, primitives::ByteStream, Client as S3Client};
use chrono::Utc;
use reqwest::Client as HttpClient;
use serde_json::{json, Value};
use std::env;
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

#[derive(Clone)]
pub(crate) struct ProductionStorage {
    s3_client: S3Client,
    http_client: HttpClient,
    bucket: String,
    region: String,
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
        let supabase_url = env::var("SUPABASE_URL")
            .map_err(|_| "Missing environment variable `SUPABASE_URL`.".to_string())?;
        let service_role_key = env::var("SUPABASE_SERVICE_ROLE_KEY").map_err(|_| {
            "Missing environment variable `SUPABASE_SERVICE_ROLE_KEY`.".to_string()
        })?;

        Ok(Self {
            s3_client: S3Client::new(&config),
            http_client: HttpClient::new(),
            bucket,
            region,
            supabase_url,
            service_role_key,
        })
    }

    async fn persist(&self, request: PersistRequest<'_>) -> Result<StoredPhoto, String> {
        let photo_id = Uuid::new_v4().to_string();
        let file_ext = file_extension_for_mime_type(request.mime_type);
        let object_key = format!("{}/{}.{}", request.user_id, photo_id, file_ext);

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
        .map_err(|err| {
            format!("photos insert request failed: {err}")
        });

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
        .map_err(|err| {
            format!("metadata insert request failed: {err}")
        });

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

    async fn delete_supabase_photo(&self, photo_id: &str) {
        let _ = self
            .http_client
            .delete(format!("{}/rest/v1/photos?id=eq.{}", self.supabase_url, photo_id))
            .header("apikey", &self.service_role_key)
            .header("Authorization", format!("Bearer {}", self.service_role_key))
            .send()
            .await;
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
    if mime_type == "image/png" {
        "png"
    } else {
        "jpg"
    }
}
