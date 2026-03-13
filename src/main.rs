use bytes::Bytes;
use c2pa::Reader;
use lambda_http::{run, service_fn, Body, Error, Request, Response};
use std::io::Cursor;

async fn handler(event: Request) -> Result<Response<Body>, Error> {
    let content_type = event
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let boundary = multer::parse_boundary(&content_type)
        .map_err(|e| format!("Bad content-type: {e}"))?;

    let body_bytes = match event.into_body() {
        Body::Binary(b) => Bytes::from(b),
        Body::Text(t)   => Bytes::from(t.into_bytes()),
        Body::Empty     => return Err("Empty body".into()),
    };

    let stream = futures_util::stream::once(
        async move { Ok::<Bytes, std::io::Error>(body_bytes) }
    );
    let mut multipart = multer::Multipart::new(stream, boundary);

    let mut image_bytes: Vec<u8> = vec![];
    let mut mime_type = "image/jpeg".to_string();

    while let Some(field) = multipart.next_field().await? {
        if field.name() == Some("file") {
            mime_type = field
                .content_type()
                .map(|m| m.to_string())
                .unwrap_or("image/jpeg".to_string());
            image_bytes = field.bytes().await?.to_vec();
        }
    }

    if image_bytes.is_empty() {
        return Err("No 'file' field found in multipart body".into());
    }

    // ── C2PA check ──────────────────────────────────────────────
    let result = match Reader::from_stream(&mime_type, Cursor::new(&image_bytes)) {
        Ok(reader) => {
            serde_json::json!({
                "has_c2pa": true,
                "manifest": serde_json::from_str::<serde_json::Value>(&reader.json()).ok(),
            })
        }
        Err(e) => {
            serde_json::json!({
                "has_c2pa": false,
                "reason": e.to_string(),
            })
        }
    };

    Ok(Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(serde_json::to_string_pretty(&result)?.into())?)
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    run(service_fn(handler)).await
}