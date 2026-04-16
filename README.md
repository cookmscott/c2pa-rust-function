# C2PA Rust Lambda

This repository contains a Rust AWS Lambda that can either presign a temporary S3 upload or process an uploaded image, optionally resize it, update provenance, and return both the raw manifest data and a server-side provenance analysis.

The Lambda currently supports three request shapes:

- `POST /upload/presign`: returns a presigned S3 `PUT` URL for a private temp object under `tmp/{user_id}/...`
- `POST /upload/process`: reads a previously uploaded temp object from S3, processes it, stores the final asset under `public/{user_id}/...`, inserts the Supabase rows, and deletes the temp object
- `POST /upload`: preserves the legacy multipart upload flow as a rollback path for manual compatibility testing

The processing pipeline does the following:

- reads image bytes from either the temp S3 object or the legacy multipart fallback
- resizes JPEG and PNG uploads so the longest edge stays within a configured limit
- signs resized outputs with a new C2PA manifest action describing the resize
- attempts to read C2PA data from the uploaded asset
- walks the manifest lineage from active manifest back to origin
- returns analysis checks, a policy-style verdict, and the processed image payload

## Current Repo Shape

- [src/main.rs](/Users/scottcook/Documents/side-projects/c2pa-rust-function/src/main.rs): the Lambda entrypoint, module wiring, shared image/C2PA helpers, and unit tests
- [src/app.rs](/Users/scottcook/Documents/side-projects/c2pa-rust-function/src/app.rs): request orchestration, response building, and handler flow
- [src/auth.rs](/Users/scottcook/Documents/side-projects/c2pa-rust-function/src/auth.rs): auth backends for Supabase JWT verification and local development
- [src/storage.rs](/Users/scottcook/Documents/side-projects/c2pa-rust-function/src/storage.rs): production persistence and the shared storage boundary
- [src/local.rs](/Users/scottcook/Documents/side-projects/c2pa-rust-function/src/local.rs): local filesystem persistence that avoids S3 and Supabase
- [Cargo.toml](/Users/scottcook/Documents/side-projects/c2pa-rust-function/Cargo.toml): Rust package metadata, Lambda binary config, and dependencies
- [index.html](/Users/scottcook/Documents/side-projects/c2pa-rust-function/index.html): optional local-only browser client for manually testing the Lambda endpoint

The production app now uses only the presign/process flow. The legacy multipart route remains in the Lambda as a rollback path, but it is no longer the frontend's primary upload path.

## Response Shape

When C2PA data is present, the Lambda returns JSON with this structure:

```json
{
  "has_c2pa": true,
  "verdict": {
    "origin_status": "camera_capture",
    "ai_status": "none_detected",
    "manifest_trust": "weak",
    "decision": "accept_weak",
    "reasons": [
      "signingCredential.untrusted",
      "origin.camera_capture",
      "ai.none_detected"
    ]
  },
  "analysis": {
    "summary": {
      "active_manifest_label": "manifest.active",
      "origin_manifest_label": "manifest.origin",
      "manifest_count": 2,
      "manifest_lineage": ["manifest.active", "manifest.origin"]
    },
    "credential": {
      "issuer": null,
      "common_name": null,
      "cert_serial_number": null,
      "signing_time": null,
      "signature_valid": true,
      "inside_validity": false,
      "cert_expired": false,
      "cert_trusted": false,
      "timestamp_authority": null,
      "timestamp_valid": false
    },
    "checks": [
      {
        "id": "captured_by_c2pa_device",
        "label": "Captured by a C2PA camera/device",
        "result": true,
        "summary": "Origin manifest indicates camera capture.",
        "details": {}
      },
      {
        "id": "has_edits",
        "label": "Human edits detected in provenance",
        "result": false,
        "summary": "No edit actions were detected in the manifest lineage.",
        "details": {}
      },
      {
        "id": "has_ai_operations",
        "label": "AI operations detected in provenance",
        "result": false,
        "summary": "No AI-related operations were detected in the manifest lineage.",
        "details": {}
      }
    ]
  },
  "manifest": {}
}
```

When the uploaded file does not contain readable C2PA data, the Lambda still returns HTTP 200 with a JSON body containing `has_c2pa: false`, a rejecting verdict, and the parse error string.

## What The Lambda Checks

The analysis layer currently includes three checks:

- `captured_by_c2pa_device`: inspects the origin manifest's `c2pa.created` action and determines whether its `digitalSourceType` indicates camera capture
- `has_edits`: looks across the manifest lineage for edit-style actions such as `c2pa.edited`, `c2pa.cropped`, `c2pa.filtered`, and similar operations
- `has_ai_operations`: looks for AI-related source types declared in manifest actions

These checks are project-defined heuristics built on top of the parsed C2PA data. They are not direct C2PA spec field names.

## Verdict Logic

The Lambda also returns a top-level verdict derived from the analysis and C2PA validation status codes.

Current verdict dimensions:

- `origin_status`: `camera_capture`, `non_camera`, or `unknown`
- `ai_status`: `none_detected`, `ai_edited`, `ai_generated`, or `unknown`
- `manifest_trust`: `strong`, `weak`, `untrusted`, or `none`
- `decision`: `accept_strong`, `accept_weak`, `reject_ai`, `reject_non_camera`, or `reject_unknown`

Important note:

The verdict is application policy, not a C2PA requirement. If this Lambda becomes your official policy enforcement service, keeping the verdict here is reasonable. If you later want this function to be a lower-level provenance inspector, the caller should own the final allow/reject decision and this Lambda should return evidence only.

## Running Locally

### Prerequisites

- [Rust](https://www.rust-lang.org/tools/install)
- [Cargo Lambda](https://www.cargo-lambda.info/guide/installation.html)

### Start the local Lambda

For local development, copy `.env.example` to `.env`.

Production-like local mode still uses your real S3 and Supabase configuration:

```bash
cp .env.example .env
cargo lambda watch
```

Fully local mode avoids external writes and stores outputs on disk instead:

```bash
cp .env.example .env
echo 'APP_BACKEND=local' >> .env
echo 'LOCAL_AUTH_TOKEN=local-dev-token' >> .env
cargo lambda watch
```

Local URL:

```text
http://localhost:9000/lambda-url/bootstrap/
```

### Test with curl

```bash
curl -X POST http://localhost:9000/lambda-url/bootstrap/ \
  -H "Authorization: Bearer <supabase-access-token-or-local-token>" \
  -F "file=@/absolute/path/to/image.jpg"
```

For the new presign flow:

```bash
curl -X POST http://localhost:9000/upload/presign \
  -H "Authorization: Bearer <supabase-access-token>" \
  -H "Content-Type: application/json" \
  -d '{"filename":"photo.jpg","contentType":"image/jpeg","fileSize":12345}'
```

Then upload the file directly to the returned `uploadUrl`, and finally call:

```bash
curl -X POST http://localhost:9000/upload/process \
  -H "Authorization: Bearer <supabase-access-token>" \
  -H "Content-Type: application/json" \
  -d '{"tmpKey":"tmp/<user-id>/<uuid>.jpg","originalFilename":"photo.jpg"}'
```

You can override the longest-side resize limit with the `long` query param:

```bash
curl -X POST "http://localhost:9000/lambda-url/bootstrap/?long=1080" \
  -H "Authorization: Bearer <supabase-access-token-or-local-token>" \
  -F "file=@/absolute/path/to/image.jpg"
```

### Local signing env vars

The function automatically loads `.env` at startup in local development.

Required in all modes:

- `C2PA_SIGN_CERT_PATH`: path to a PEM file containing the signing certificate followed by any intermediates
- `C2PA_SIGN_KEY_PATH`: path to the PEM private key for that signing cert

- `APP_BACKEND`: `production` or `local` (defaults to `production`)

Required for `APP_BACKEND=production`:

- `S3_REGION`: AWS region for the target S3 bucket
- `S3_BUCKET`: bucket name where processed images are uploaded
- `TMP_UPLOAD_PREFIX`: private prefix for presigned temp uploads, defaults to `tmp`
- `PUBLIC_UPLOAD_PREFIX`: public prefix for final processed images, defaults to `public`
- `PRESIGN_EXPIRY_SECONDS`: presigned upload lifetime in seconds, defaults to `600`
- `SUPABASE_URL`: your Supabase project URL
- `SUPABASE_SERVICE_ROLE_KEY`: service-role key used for the server-side inserts
- `SUPABASE_JWT_SECRET`: JWT secret used to verify the caller's Bearer token

Optional for `APP_BACKEND=local`:

- `LOCAL_AUTH_TOKEN`: token the local auth backend accepts in the Bearer header
- `LOCAL_USER_ID`: user id written into local records, defaults to `local-user`
- `LOCAL_BASE_URL`: base URL used when returning local image URLs, defaults to `http://localhost:8000`
- `LOCAL_PUBLIC_PATH_PREFIX`: URL path prefix for locally served files, defaults to `local-output`
- `LOCAL_OUTPUT_DIR`: directory where local files and JSON records are written, defaults to `local-output`

Other optional settings:

- `C2PA_SIGN_ALG`: signing algorithm such as `es256` or `ps256`
- `C2PA_TIMESTAMP_URL`: timestamp authority URL

You can also provide the PEM contents directly with `C2PA_SIGN_CERT_PEM` and `C2PA_SIGN_KEY_PEM` instead of file paths.

### Optional browser client

If you want a quick manual upload UI during local development, serve [index.html](/Users/scottcook/Documents/side-projects/c2pa-rust-function/index.html) from the repo root in a second terminal:

```bash
python3 -m http.server 8000
```

Then open:

```text
http://localhost:8000/index.html
```

The page is already prefilled with the local Lambda URL and includes fields for `Longest Side` and an access token. The upload request sends `?long=<value>` plus `Authorization: Bearer <token>`.

When `APP_BACKEND=local`, processed images and JSON records are written under `local-output/` by default. If you also serve the repo root with `python3 -m http.server 8000`, the returned `photo.storage_url` points at those local files so the browser preview still works.

### Run tests

```bash
cargo test
```

## Deployment

This project is currently deployed with Cargo Lambda.

### AWS CLI setup

AWS CLI is configured locally with an access key and secret.

### Build

```bash
cargo lambda build --release --arm64
```

### Deploy

```bash
cargo lambda deploy --binary-name bootstrap c2pa-photo-upload
```

That command creates or updates the `c2pa-photo-upload` Lambda function.

The actual Lambda logic lives in [src/main.rs](/Users/scottcook/Documents/side-projects/c2pa-rust-function/src/main.rs). That is the file to treat as the production implementation.
