# Migration Guide: Supabase Functions + Storage → AWS Lambda + S3

## Architecture Overview

**What you're keeping:** Supabase Auth, Supabase Database (Postgres)
**What you're replacing:** Supabase Edge Functions → AWS Lambda, Supabase Storage → S3
**What you're moving server-side:** C2PA verification (currently client-side JS → now your Rust Lambda)

### Current Flow

```
Browser (Svelte)
  ├── User drops image
  ├── Client-side C2PA verification (JS)
  ├── supabase.functions.invoke('photo-upload', { body: formData })
  │     └── Supabase Edge Function (index.ts):
  │           ├── Auth: verifies JWT automatically via supabase-js
  │           ├── Upload file to Supabase Storage
  │           ├── INSERT into photos table
  │           └── INSERT into photos_metadata table
  └── Done
```

### New Flow (Option A — Client calls Lambda directly)

```
Browser (Svelte)
  ├── User drops image
  ├── Gets Supabase access_token from session
  ├── fetch("https://your-api-gateway-url/upload", {
  │     headers: { Authorization: "Bearer <supabase_access_token>" },
  │     body: formData (just the raw image)
  │   })
  │     └── Lambda (Rust — your main.rs, extended):
  │           ├── Auth: verify Supabase JWT with SUPABASE_JWT_SECRET
  │           ├── C2PA verification + resize (existing code)
  │           ├── PUT processed image to S3
  │           ├── INSERT into photos table (via Supabase PostgREST)
  │           ├── INSERT into photos_metadata table (via Supabase PostgREST)
  │           └── Return { success, photo, verdict }
  └── Done
```

---

## Part 1: What You Do in the AWS Console

These are the concrete steps, in order, with the exact screens you'll navigate.

### Step 1: Create the S3 Bucket

1. Go to **S3** in the AWS Console
2. Click **Create bucket**
3. **Bucket name:** something like `yourapp-photos` (globally unique)
4. **Region:** pick the same region you'll use for Lambda (e.g. `us-east-1`)
5. **Object Ownership:** leave as "ACLs disabled"
6. **Block Public Access:** **uncheck** "Block all public access" and acknowledge the warning (required for a public bucket)
7. Leave versioning and encryption as defaults, click **Create bucket**

After creation, go into the bucket → **Permissions** tab → **Bucket policy** → Edit, and paste:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PublicRead",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::yourapp-photos/*"
    }
  ]
}
```

Replace `yourapp-photos` with your actual bucket name. Save.

Your public URLs will be: `https://yourapp-photos.s3.amazonaws.com/{user_id}/{photo_id}.jpg`

---

### Step 2: Create an IAM Role for Lambda

1. Go to **IAM → Roles → Create role**
2. **Trusted entity type:** AWS service
3. **Use case:** Lambda
4. Click **Next**
5. **Attach policies:** search for and check `AWSLambdaBasicExecutionRole` (this gives CloudWatch logging)
6. Click **Next**, name it `c2pa-lambda-role`, click **Create role**

Now add the S3 permission:

7. Go into the role you just created → **Permissions** tab → **Add permissions → Create inline policy**
8. Switch to the **JSON** tab and paste:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:PutObject",
        "s3:DeleteObject"
      ],
      "Resource": "arn:aws:s3:::proof-in-bio-photos/*"
    }
  ]
}
```

9. Name it `s3-photo-upload`, save

---

### Step 3: Create the Lambda Function

1. Go to **Lambda → Create function**
2. **Author from scratch**
3. **Function name:** `c2pa-photo-upload`
4. **Runtime:** "Provide your own bootstrap on Amazon Linux 2023" (custom runtime — this is what Rust compiles to)
5. **Architecture:** `x86_64` (or `arm64` if you cross-compile for Graviton — arm64 is cheaper)
6. **Permissions → Use an existing role:** select `c2pa-lambda-role`
7. Click **Create function**

**Configure the function:**

8. Go to **Configuration → General configuration → Edit:**
   - **Memory:** 1024 MB (image processing is CPU-bound; Lambda allocates CPU proportional to memory)
   - **Timeout:** 60 seconds
   - **Ephemeral storage:** 512 MB (default, fine for images)
   - Save

9. Go to **Configuration → Environment variables → Edit**, add:

| Key | Value |
|-----|-------|
| `S3_BUCKET` | `yourapp-photos` |
| `S3_REGION` | `us-east-1` (your bucket's region) |
| `SUPABASE_URL` | `https://yourproject.supabase.co` |
| `SUPABASE_SERVICE_ROLE_KEY` | (from Supabase dashboard → Settings → API) |
| `SUPABASE_JWT_SECRET` | (from Supabase dashboard → Settings → API → JWT Secret) |
| `C2PA_SIGN_CERT_PEM` | (your C2PA signing cert, or use `C2PA_SIGN_CERT_PATH` if bundled in the zip) |
| `C2PA_SIGN_KEY_PEM` | (your C2PA signing key) |
| `C2PA_SIGN_ALG` | `ES256` (or whatever you use) |
| `C2PA_TIMESTAMP_URL` | (your TSA URL, if applicable) |

Save.

**Deploy your code (CLI — recommended):**

10. Install the tools:

```bash
cargo install cargo-lambda
brew install awscli        # or your OS equivalent
aws configure              # enter Access Key ID, Secret, region (e.g. us-east-1)
```

You get your AWS Access Key from **IAM → Users → your user → Security credentials → Create access key**.

11. Your CLI user needs Lambda permissions. Go to **IAM → Users → your-cli-user → Permissions → Add permissions → Attach policies directly** and attach `AWSLambda_FullAccess`. For a more scoped policy, use this inline policy instead:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "lambda:GetFunction",
        "lambda:UpdateFunctionCode",
        "lambda:UpdateFunctionConfiguration"
      ],
      "Resource": "arn:aws:lambda:us-east-1:YOUR_ACCOUNT_ID:function:c2pa-photo-upload"
    }
  ]
}
```

> **Note:** IAM policy changes can take up to a minute to propagate. If you get `AccessDeniedException` right after attaching, wait and retry.

12. Build and deploy:

```bash
cargo lambda build --release --x86-64    # match the architecture you chose in step 5
cargo lambda deploy --binary-name bootstrap c2pa-photo-upload
```

> **Important: the `--binary-name` flag.** If your `Cargo.toml` has a `[[bin]]` section with `name = "bootstrap"`, the compiled binary ends up at `target/lambda/bootstrap/bootstrap`. The deploy command needs `--binary-name bootstrap` to find it — without this flag you'll get `binary file for bootstrap not found`.
>
> To check what your binary is named: `grep '^name' Cargo.toml` and `ls target/lambda/`.

For subsequent deploys after code changes, it's the same two commands: `cargo lambda build`, then `cargo lambda deploy`.

**Deploy your code (manual zip upload — alternative):**

If you prefer not to use the CLI, you can build locally, zip the binary, and upload it in the console:

```bash
cargo lambda build --release --x86-64
cd target/lambda/bootstrap
zip lambda.zip bootstrap
# If you bundle cert files: zip lambda.zip bootstrap certs/signing.pem certs/key.pem
```

Then in the Lambda console: **Code** tab → **Upload from → .zip file** → upload `lambda.zip`.

---

### Step 4: Create the API Gateway

1. Go to **API Gateway → Create API**
2. Choose **HTTP API** → Build
3. **Add integration:** Lambda → select your `c2pa-photo-upload` function
4. **API name:** `c2pa-api`
5. Click **Next**

**Configure routes:**

6. The route configuration screen during creation can be finicky — the "Add route" button may not work. If so, click **Review and create** to skip it and add routes after creation:
   - In the left sidebar, click **Routes → Create**
   - Method: **POST**, Path: `/upload`
   - Click **Create**
   - Click on the `POST /upload` route → **Attach integration** → select your `c2pa-photo-upload` Lambda

7. When prompted about stages, the `$default` stage with **auto-deploy enabled** is created automatically. With auto-deploy on, every change to routes/CORS goes live immediately — you never need to manually deploy.

> **Note:** If you see a "Deploy API" dialog asking you to select a stage and the dropdown is empty, click "create a new stage", name it `$default`, and enable auto-deploy. If `$default` already exists with auto-deploy enabled, just close the dialog — you're already deployed.

**Configure CORS:**

8. In the left sidebar, click **CORS**
9. Click **Configure** and set:
    - **Access-Control-Allow-Origin:** `https://yourapp.com` (or `*` for development)
    - **Access-Control-Allow-Headers:** `authorization, content-type`
    - **Access-Control-Allow-Methods:** `POST, OPTIONS`
    - **Access-Control-Max-Age:** `86400`
10. Save

The HTTP API handles `OPTIONS` preflight automatically once CORS is configured, so you don't need a separate OPTIONS route.

**Your endpoint is now live.** It will look something like:
```
https://abc123def4.execute-api.us-east-1.amazonaws.com/upload
```

You can find this URL under **Stages → $default → Invoke URL**.

---

### Step 5 (Optional): Custom Domain

If you want `api.yourapp.com/upload` instead of the auto-generated URL:

1. Go to **Certificate Manager (ACM)** → **Request certificate**
   - Request a public certificate for `api.yourapp.com`
   - Validate via DNS (add the CNAME record it gives you)
   - Wait for status to show "Issued"

2. Go back to **API Gateway → Custom domain names → Create**
   - **Domain name:** `api.yourapp.com`
   - **ACM certificate:** select the one you just created
   - **API mapping:** map `/` to your `c2pa-api`, stage `$default`

3. In your DNS provider, add a CNAME record:
   - `api.yourapp.com` → the "API Gateway domain name" shown on the custom domain page

---

## Part 2: What You Change in Your Code

### 2A. Modify the Rust Lambda (main.rs)

Your current `handler` function receives the image, resizes it, runs C2PA analysis, and returns the verdict + base64 image. You need to extend it to also:

1. **Verify the Supabase JWT** (new, at the top of handler)
2. **Upload the processed image to S3** (new, after processing)
3. **Insert rows into your Supabase DB** (new, after S3 upload)
4. **Stop returning base64** — the client doesn't need the image bytes anymore since they're in S3

Here's what to add, in pseudocode mapped to your existing handler structure:

```rust
// Add to Cargo.toml:
// aws-sdk-s3, jsonwebtoken, reqwest (for Supabase PostgREST calls)

async fn handler(event: Request) -> Result<Response<Body>, Error> {
    // --- CORS (existing) ---
    if event.method() == Method::OPTIONS {
        return json_response(204, String::new());
    }

    // ============================================
    // NEW: Step 1 — Authenticate the Supabase user
    // ============================================
    let auth_header = event.headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or("Missing Bearer token")?;

    let jwt_secret = env::var("SUPABASE_JWT_SECRET")?;
    let token_data = jsonwebtoken::decode::<serde_json::Value>(
        token,
        &DecodingKey::from_secret(jwt_secret.as_bytes()),
        &Validation::new(Algorithm::HS256),
    ).map_err(|_| "Invalid token")?;

    let user_id = token_data.claims["sub"]
        .as_str()
        .ok_or("No sub in token")?
        .to_string();

    // Check expiry (jsonwebtoken does this automatically with Validation defaults)

    // ============================================
    // EXISTING: Step 2 — Parse, resize, C2PA verify
    // ============================================
    let max_dimension = requested_max_dimension(&event)?;
    let (mime_type, image_bytes) = parse_uploaded_image(event).await?;
    let resize_result = resize_image_to_limit(&mime_type, &image_bytes, max_dimension)?;

    // ... your existing sign_resized_image, build_analysis, build_verdict ...
    // (all stays the same)

    // At this point you have:
    //   output_bytes: Vec<u8>     — the final processed image
    //   verdict: Verdict          — accept/reject decision
    //   analysis: ManifestAnalysis
    //   processing: ProcessingSummary
    //   resize_result             — dimensions

    // ============================================
    // NEW: Step 3 — Upload processed image to S3
    // ============================================
    let bucket = env::var("S3_BUCKET")?;
    let photo_id = uuid::Uuid::new_v4().to_string();
    let file_ext = if mime_type == "image/png" { "png" } else { "jpg" };
    let object_key = format!("{}/{}.{}", user_id, photo_id, file_ext);

    let s3_client = aws_sdk_s3::Client::new(&aws_config::load_from_env().await);

    s3_client.put_object()
        .bucket(&bucket)
        .key(&object_key)
        .body(ByteStream::from(output_bytes.clone()))
        .content_type(&mime_type)
        .send()
        .await?;

    let public_url = format!("https://{}.s3.amazonaws.com/{}", bucket, object_key);

    // ============================================
    // NEW: Step 4 — Insert into Supabase DB
    // ============================================
    let supabase_url = env::var("SUPABASE_URL")?;
    let service_role_key = env::var("SUPABASE_SERVICE_ROLE_KEY")?;
    let http_client = reqwest::Client::new();

    // Insert into photos table
    let photo_row = json!({
        "id": photo_id,
        "user_id": user_id,
        "storage_url": public_url,
        "storage_key": object_key,
        "storage_provider": "s3",
        "file_ext": file_ext,
        "width": resize_result.output_width,
        "height": resize_result.output_height,
        "title": "uploaded photo",
        "is_public": true,
        "status": "ready",
    });

    let photo_resp = http_client
        .post(format!("{}/rest/v1/photos", supabase_url))
        .header("apikey", &service_role_key)
        .header("Authorization", format!("Bearer {}", service_role_key))
        .header("Content-Type", "application/json")
        .header("Prefer", "return=representation")
        .json(&photo_row)
        .send()
        .await?;

    if !photo_resp.status().is_success() {
        // Cleanup S3 on failure
        s3_client.delete_object()
            .bucket(&bucket)
            .key(&object_key)
            .send().await.ok();
        return error_response(500, "DB insert failed", "photos insert failed");
    }

    // Insert into photos_metadata table
    let metadata_row = json!({
        "photo_id": photo_id,
        "file_size": image_bytes.len(),
        "mime_type": mime_type,
        "c2pa_manifest": analysis.manifest,     // or however you serialize it
        "c2pa_verified": matches!(verdict.decision, Decision::AcceptStrong | Decision::AcceptWeak),
        "c2pa_verified_at": chrono::Utc::now().to_rfc3339(),
        "has_ai": matches!(verdict.ai_status, AiStatus::AiEdited | AiStatus::AiGenerated),
        // ... map the rest of your metadata fields
    });

    let meta_resp = http_client
        .post(format!("{}/rest/v1/photos_metadata", supabase_url))
        .header("apikey", &service_role_key)
        .header("Authorization", format!("Bearer {}", service_role_key))
        .header("Content-Type", "application/json")
        .json(&metadata_row)
        .send()
        .await?;

    if !meta_resp.status().is_success() {
        // Cleanup photo row + S3
        http_client.delete(format!("{}/rest/v1/photos?id=eq.{}", supabase_url, photo_id))
            .header("apikey", &service_role_key)
            .header("Authorization", format!("Bearer {}", service_role_key))
            .send().await.ok();
        s3_client.delete_object()
            .bucket(&bucket)
            .key(&object_key)
            .send().await.ok();
        return error_response(500, "DB insert failed", "metadata insert failed");
    }

    // ============================================
    // NEW: Step 5 — Return response (no more base64)
    // ============================================
    let response = json!({
        "success": true,
        "photo": {
            "id": photo_id,
            "storage_url": public_url,
            "width": resize_result.output_width,
            "height": resize_result.output_height,
        },
        "verdict": verdict,
        "processing": processing,
    });

    json_response(200, serde_json::to_string_pretty(&response)?)
}
```

**New Cargo.toml dependencies:**

```toml
aws-config = { version = "1", features = ["behavior-version-latest"] }
aws-sdk-s3 = "1"
jsonwebtoken = "9"
reqwest = { version = "0.12", features = ["json"] }
uuid = { version = "1", features = ["v4"] }
chrono = { version = "0.4", features = ["serde"] }
```

---

### 2B. Modify the Svelte Upload Dialog (c2pa-upload-dialog.svelte)

The changes here are minimal. In `handleUpload()`, replace `supabase.functions.invoke` with a direct `fetch`:

```javascript
// BEFORE (your current code, lines 158-165):
const { error: uploadError } = await withTimeout(
  supabase.functions.invoke('photo-upload', {
    body: formData
  }),
  UPLOAD_REQUEST_TIMEOUT_MS,
  'Upload request timed out'
);

// AFTER:
const { data: { session } } = await supabase.auth.getSession();

const response = await withTimeout(
  fetch('https://your-api-gateway-url.execute-api.us-east-1.amazonaws.com/upload', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${session.access_token}`,
    },
    body: formData,  // just the file, no metadata — Lambda extracts everything
  }),
  UPLOAD_REQUEST_TIMEOUT_MS,
  'Upload request timed out'
);

if (!response.ok) {
  const err = await response.json();
  throw new Error(err.detail || 'Upload failed');
}

const result = await response.json();
// result.verdict has the C2PA decision
// result.photo has the DB record
```

**What you can remove from the Svelte component:**

- All the client-side C2PA imports and verification (`loadC2pa`, `analyzeProvenance`, `normalizeManifestStore`, etc.) — the Lambda does this now
- The `extractImageMetadata` call and metadata assembly — the Lambda extracts everything server-side
- The metadata JSON you were building client-side and sending as a form field

**What stays the same:**

- The drag-and-drop UI
- The file selection logic
- The `supabase.auth.getSession()` call (you still need the token)
- The upload progress/error UX

The C2PA status badges you currently show during the pre-upload preview will need a decision: either remove them (since verification happens server-side now) or keep a lightweight client-side check for preview purposes only and let the Lambda be the source of truth.

---

### 2C. Delete the Supabase Edge Function

Delete the `supabase/functions/photo-upload/` directory entirely. The Lambda replaces it.

---

### 2D. Rust Code Review Notes

A few things to watch for when compiling the updated `main.rs`:

**`matches!` inside `json!` and ownership:** If you use `verdict.reasons` (a `Vec<String>`) in the `metadata_row` JSON and then again in the final `AnalysisResponse`, the compiler will complain about a move. Clone any non-Copy fields you use in both places:

```rust
let has_ai = matches!(verdict.ai_status, AiStatus::AiEdited | AiStatus::AiGenerated);
let c2pa_verified = matches!(verdict.decision, Decision::AcceptStrong | Decision::AcceptWeak);

let metadata_row = json!({
    "has_ai": has_ai,
    "c2pa_verified": c2pa_verified,
    "reasons": verdict.reasons.clone(),  // clone because verdict is used again later
    // ...
});
```

**Initialize S3 and HTTP clients once (optimization):** Creating `S3Client` and `reqwest::Client` on every invocation re-negotiates TLS and re-loads AWS config. For warm Lambda reuse, initialize them in `main` and pass as references:

```rust
#[tokio::main]
async fn main() -> Result<(), Error> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt().with_env_filter("info").init();

    let s3_client = s3_client_from_env().await?;
    let http_client = HttpClient::new();

    run(service_fn(|event| handler(event, &s3_client, &http_client))).await
}
```

Then update the handler signature to accept `&S3Client` and `&HttpClient`. This shaves ~50-100ms off warm invocations. Not required for correctness — get it working first, optimize later.

---

## Part 3: Things to Watch Out For

### Payload Size Limit

API Gateway HTTP APIs have a **10 MB request payload limit**. If users upload images larger than 10 MB, the request will be rejected before it hits your Lambda.

**If this is a problem,** the standard pattern is:

1. Client requests a presigned S3 upload URL from a lightweight Lambda
2. Client uploads directly to S3 using the presigned URL (no size limit)
3. S3 triggers your C2PA Lambda via an S3 event notification
4. Lambda processes the image, replaces it in S3 with the processed version, and updates the DB

This is more complex but handles arbitrarily large files. For photos under 10 MB, the direct approach described in this guide works fine.

### Lambda Response Size

API Gateway HTTP APIs also have a **10 MB response limit**. Since you're no longer returning the base64-encoded image in the response (it's in S3 now), this shouldn't be an issue — your JSON response will be small.

### Cold Starts

Your Rust Lambda will have cold starts of ~200-500ms on the first invocation after a period of inactivity. This is fast compared to Node/Python/Java Lambdas. If cold starts matter, you can enable **Provisioned Concurrency** in the Lambda console (Configuration → Provisioned concurrency), but this costs money for always-on instances.

### API Gateway URL in Production

Don't hardcode the API Gateway URL in your Svelte code. Use an environment variable in your build system (e.g. `VITE_UPLOAD_API_URL`) so you can swap between dev/staging/prod endpoints.

### Supabase RLS (Row Level Security)

Your current Edge Function uses the `service_role_key` which bypasses RLS. The Lambda will also use the `service_role_key` for DB writes via PostgREST, so RLS behavior stays identical. The user_id you extract from the JWT is what you insert into the `user_id` column — the Lambda is responsible for ensuring this is correct (which it is, since you verify the JWT).

---

## Summary Checklist

### AWS Console

- [ ] Create S3 bucket with public read policy
- [ ] Create IAM role (`c2pa-lambda-role`) with Lambda execution + S3 write permissions
- [ ] Create Lambda function with custom runtime, 1024 MB memory, 60s timeout
- [ ] Set environment variables on the Lambda
- [ ] Add Lambda permissions to your CLI IAM user (`AWSLambda_FullAccess` or scoped policy)
- [ ] Deploy compiled Rust binary via `cargo lambda deploy --binary-name bootstrap c2pa-photo-upload`
- [ ] Create HTTP API in API Gateway
- [ ] Add `POST /upload` route (may need to do this after creation, not during the wizard)
- [ ] Attach Lambda integration to the route
- [ ] Configure CORS on the API Gateway
- [ ] Verify `$default` stage exists with auto-deploy enabled
- [ ] (Optional) Set up custom domain with ACM certificate

### Code Changes

- [ ] Add JWT verification to the top of your Rust handler
- [ ] Add S3 upload (aws-sdk-s3) after image processing
- [ ] Add Supabase PostgREST calls for photos + photos_metadata inserts
- [ ] Add cleanup logic (delete S3 object if DB insert fails, delete photo row if metadata insert fails)
- [ ] Remove base64 image from the response payload
- [ ] Fix ownership: clone `verdict.reasons` and extract `has_ai`/`c2pa_verified` as locals before building JSON
- [ ] (Optional) Move S3Client and HttpClient initialization into `main` for warm-start performance
- [ ] Update Svelte `handleUpload()` to use `fetch` instead of `supabase.functions.invoke`
- [ ] Remove client-side C2PA verification (or keep for preview only)
- [ ] Delete the `supabase/functions/photo-upload/` Edge Function
- [ ] Add API Gateway URL as an environment variable in your frontend build (`VITE_UPLOAD_API_URL`)