# Migration Guide: Supabase Functions + Storage → AWS Lambda + S3

## Architecture Overview

**What you're keeping:** Supabase Auth, Supabase Database (Postgres)
**What you're replacing:** Supabase Edge Functions → AWS Lambda
**Storage note:** you originally used Supabase Storage, but your live uploads already go to AWS S3 through Lambda. The remaining storage work in this guide is about reorganizing that existing S3 bucket into private `tmp/` uploads and public `public/` finals.
**What you're moving server-side:** C2PA verification (currently client-side JS → now your Rust Lambda)

### Historical Flow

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

### Current Live AWS Flow

```
Browser (Svelte)
  ├── User drops image
  ├── Client-side C2PA verification (JS)
  ├── POST https://kz053hdb9k.execute-api.us-east-1.amazonaws.com/upload
  │     └── API Gateway: c2pa-api
  │           └── Lambda: c2pa-photo-upload
  │                 ├── Verifies Supabase JWT
  │                 ├── Reads multipart image body
  │                 ├── C2PA verification + resize
  │                 ├── PUT final image to S3 bucket proof-in-bio-photos
  │                 ├── INSERT into photos table
  │                 └── INSERT into photos_metadata table
  └── Done
```

### Target Flow

```
Browser (Svelte)
  ├── User drops image
  ├── Gets Supabase access_token from session
  ├── POST https://kz053hdb9k.execute-api.us-east-1.amazonaws.com/upload/presign
  │     └── Lambda verifies JWT and returns a presigned S3 PUT URL for tmp/{user_id}/...
  ├── PUT original file directly to S3 via presigned URL
  ├── POST https://kz053hdb9k.execute-api.us-east-1.amazonaws.com/upload/process with { tmpKey, originalFilename }
  │     └── Lambda (Rust — your main.rs, extended):
  │           ├── Auth: verify Supabase JWT with SUPABASE_JWT_SECRET
  │           ├── GET temp image from S3
  │           ├── C2PA verification + resize (existing code)
  │           ├── PUT processed image to S3 under public/{user_id}/...
  │           ├── INSERT into photos table (via Supabase PostgREST)
  │           ├── INSERT into photos_metadata table (via Supabase PostgREST)
  │           ├── DELETE temp upload from S3
  │           └── Return { success, photo, verdict }
  └── Done
```

---

## Part 1: What You Do in the AWS Console

These are the concrete changes to make on top of your existing live AWS setup:

- **S3 bucket:** `proof-in-bio-photos`
- **API Gateway:** `c2pa-api`
- **API endpoint:** `https://kz053hdb9k.execute-api.us-east-1.amazonaws.com`
- **Lambda function:** `c2pa-photo-upload`
- **Lambda execution role:** `c2pa-lambda-role`
- **Current S3 inline policy name:** `s3-photo-upload`

### Step 1: Update the S3 Bucket Policy for `public/`

Right now your bucket policy exposes **every object** publicly:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PublicRead",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::proof-in-bio-photos/*"
    }
  ]
}
```

That must change before `tmp/` uploads can be private.

Go to **S3 → proof-in-bio-photos → Permissions → Bucket policy → Edit** and replace it with:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PublicRead",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::proof-in-bio-photos/public/*"
    }
  ]
}
```

This keeps final processed images public while making everything outside `public/` private by default.

Your final public URLs will become:

```text
https://proof-in-bio-photos.s3.amazonaws.com/public/{user_id}/{photo_id}.jpg
```

Important rollout note:

- Do **not** tighten the policy until your existing public objects have been moved or copied into `public/...`
- Today your older objects are still likely at `{user_id}/{photo_id}.jpg`, so changing the policy too early would break existing image URLs

### Step 2: Add Logical `tmp/` and `public/` Prefixes

S3 does not need real directories. You do not create folders in advance unless you want them for clarity in the console.

What matters is that your app and Lambda start writing keys in these shapes:

- Temp uploads: `tmp/{user_id}/{uuid}.{ext}`
- Final public uploads: `public/{user_id}/{photo_id}.{ext}`

You can optionally create empty placeholder folders in the S3 console:

1. Open **S3 → proof-in-bio-photos → Create folder**
2. Create `tmp`
3. Create `public`

This is optional. The prefixes will exist automatically as soon as Lambda writes objects under those keys.

---

### Step 3: Add a Lifecycle Rule for `tmp/`

Go to **S3 → proof-in-bio-photos → Management → Lifecycle rules → Create lifecycle rule** and configure:

- **Rule name:** `expire-temp-uploads`
- **Choose a rule scope:** Limit the scope using a prefix
- **Prefix:** `tmp/`
- **Lifecycle rule actions:** Expire current versions of objects
- **Days after object creation:** `1`

This gives you automatic cleanup for abandoned temp uploads.

---

### Step 4: Update the Lambda IAM Policy

You already have the role `c2pa-lambda-role` and an inline policy `s3-photo-upload`.

Your current inline policy is:

```json
{
  "Effect": "Allow",
  "Action": [
    "s3:PutObject",
    "s3:DeleteObject"
  ],
  "Resource": "arn:aws:s3:::proof-in-bio-photos/*"
}
```

Update that inline policy so the Lambda can:

- write temp uploads when generating presigned URLs
- read temp uploads back during processing
- delete temp uploads after processing
- write final public uploads

Go to **IAM → Roles → c2pa-lambda-role → Permissions → s3-photo-upload → Edit policy** and use:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:PutObject",
        "s3:GetObject",
        "s3:HeadObject",
        "s3:DeleteObject"
      ],
      "Resource": [
        "arn:aws:s3:::proof-in-bio-photos/tmp/*",
        "arn:aws:s3:::proof-in-bio-photos/public/*"
      ]
    }
  ]
}
```

---

### Step 5: Update Bucket CORS for Browser `PUT` Uploads

Your API Gateway CORS is already configured for:

- Origins: `https://proof-in-bio.com`, `http://localhost:5173`
- Methods: `POST`, `OPTIONS`
- Headers: `authorization`, `content-type`

That is fine for the API routes. But presigned S3 uploads also require **bucket CORS** so the browser can `PUT` directly to S3.

Go to **S3 → proof-in-bio-photos → Permissions → Cross-origin resource sharing (CORS) → Edit** and set:

```json
[
  {
    "AllowedHeaders": [
      "Content-Type",
      "x-amz-*"
    ],
    "AllowedMethods": [
      "PUT",
      "HEAD"
    ],
    "AllowedOrigins": [
      "https://proof-in-bio.com",
      "http://localhost:5173"
    ],
    "ExposeHeaders": [
      "ETag"
    ],
    "MaxAgeSeconds": 86400
  }
]
```

---

### Step 6: Update the Existing Lambda Configuration

You already have the Lambda function `c2pa-photo-upload`, so this is an **update**, not a creation flow.

Go to **Lambda → c2pa-photo-upload → Configuration → Environment variables → Edit** and make sure these values exist:

| Key | Value |
|-----|-------|
| `S3_BUCKET` | `proof-in-bio-photos` |
| `S3_REGION` | `us-east-1` |
| `TMP_UPLOAD_PREFIX` | `tmp` |
| `PUBLIC_UPLOAD_PREFIX` | `public` |
| `PRESIGN_EXPIRY_SECONDS` | `600` |
| `SUPABASE_URL` | `https://yourproject.supabase.co` |
| `SUPABASE_SERVICE_ROLE_KEY` | (from Supabase dashboard → Settings → API) |
| `SUPABASE_JWT_SECRET` | (from Supabase dashboard → Settings → API → JWT Secret) |
| `C2PA_SIGN_CERT_PEM` | (your C2PA signing cert, or use `C2PA_SIGN_CERT_PATH` if bundled in the zip) |
| `C2PA_SIGN_KEY_PEM` | (your C2PA signing key) |
| `C2PA_SIGN_ALG` | `ES256` (or whatever you use) |
| `C2PA_TIMESTAMP_URL` | (your TSA URL, if applicable) |

Save.

While you are there, confirm these existing Lambda settings still make sense:

- **Timeout:** at least `30` seconds, ideally `60` if you want more headroom for larger images
- **Memory:** `1024 MB` is a good default for image processing

---

### Step 7: Update the Existing API Gateway Routes

You already have the HTTP API `c2pa-api` pointed at `c2pa-photo-upload`.

Current live behavior:

- `POST /upload` → Lambda
- CORS allows `POST, OPTIONS`

You now need to add two new routes while keeping the current one temporarily:

- `POST /upload/presign`
- `POST /upload/process`
- keep `POST /upload` during rollout as the legacy fallback

In **API Gateway → c2pa-api → Routes**, make sure these exist and all point to `c2pa-photo-upload`:

- `POST /upload`
- `POST /upload/presign`
- `POST /upload/process`

Because you are using the `$default` stage with auto-deploy, route changes should go live immediately after saving.

Your final endpoints will be:

```text
https://kz053hdb9k.execute-api.us-east-1.amazonaws.com/upload
https://kz053hdb9k.execute-api.us-east-1.amazonaws.com/upload/presign
https://kz053hdb9k.execute-api.us-east-1.amazonaws.com/upload/process
```

API Gateway CORS should remain:

- **Allowed origins:** `https://proof-in-bio.com`, `http://localhost:5173`
- **Allowed methods:** `POST`, `OPTIONS`
- **Allowed headers:** `authorization`, `content-type`

---

### Step 8: Deploy the Lambda Update

If you are deploying from the CLI, the commands remain:

1. Install the tools if needed:

```bash
cargo install cargo-lambda
brew install awscli        # or your OS equivalent
aws configure              # enter Access Key ID, Secret, region (e.g. us-east-1)
```

You get your AWS Access Key from **IAM → Users → your user → Security credentials → Create access key**.

2. Your CLI user needs Lambda permissions. Go to **IAM → Users → your-cli-user → Permissions → Add permissions → Attach policies directly** and attach `AWSLambda_FullAccess`. For a more scoped policy, use this inline policy instead:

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

3. Build and deploy:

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
### Step 9 (Optional): Custom Domain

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

### 2A. What Is Already Implemented in the Rust Lambda

The Rust side has already been updated to support the presigned temp-upload architecture.

What is already in place:

1. **Route-based handler flow**
   - `POST /upload/presign`
   - `POST /upload/process`
   - legacy `POST /upload` kept temporarily as a fallback
2. **Supabase JWT verification**
   - the Lambda still authenticates users with `SUPABASE_JWT_SECRET`
3. **Presigned S3 temp uploads**
   - Lambda generates a presigned `PUT` URL under `tmp/{user_id}/...`
4. **Process-from-S3 flow**
   - Lambda reads the temp object back from S3 using the provided `tmpKey`
5. **Final S3 persistence**
   - processed images are written under `public/{user_id}/{photo_id}.{ext}`
6. **Supabase DB inserts**
   - Lambda still inserts into `photos` and `photos_metadata`
7. **Temp-object cleanup**
   - Lambda deletes the temp object after processing or terminal failure where possible

Code layout in the repo:

- `src/app.rs`
  - request routing
  - auth check
  - presign endpoint
  - process endpoint
  - legacy multipart fallback
- `src/storage.rs`
  - presigned temp upload generation
  - temp-object fetch/delete
  - final public-object persistence
  - Supabase `photos` / `photos_metadata` inserts

Important current-state note:

- This implementation is **not** a future pseudocode step anymore
- The main runtime behavior lives in `src/app.rs` and `src/storage.rs`
- `src/main.rs` is now mostly shared image/C2PA logic plus the Lambda bootstrap

### 2B. What Is Already Implemented in the App

The frontend upload dialog has already been updated to use the new two-step AWS flow.

Current behavior:

1. Read the current Supabase session and access token
2. `POST` to `PUBLIC_UPLOAD_PRESIGN_API_URL`
3. Upload the original file directly to S3 via the returned presigned `PUT` URL
4. `POST` to `PUBLIC_UPLOAD_API_URL` with `{ tmpKey, originalFilename }`
5. Refresh the page data after success

What stays the same right now:

- drag-and-drop UI
- file selection flow
- current per-file upload UX
- client-side C2PA gating before upload

Important current-state note:

- We intentionally **did not remove** the existing client-side C2PA parsing yet
- The dialog still keeps that pre-upload filtering logic for now
- The new AWS transport is layered underneath it

### 2C. What Still Uses Supabase

Supabase is still part of the live architecture, just not for file storage.

Still using Supabase:

- **Auth**
  - frontend gets the user session/access token from Supabase
  - Lambda verifies the Bearer token using `SUPABASE_JWT_SECRET`
- **Database**
  - Lambda inserts into `photos`
  - Lambda inserts into `photos_metadata`

Not using Supabase anymore for this upload path:

- **Supabase Storage**
  - file bytes now go to S3
  - first to `tmp/...`
  - then final processed assets to `public/...`

### 2D. What Is Still Left To Do Later

These are follow-up cleanup items that are **not** part of the current implementation:

1. **Remove old Supabase Storage-era documentation and code paths**
   - some historical guidance in this repo still talks about the old Supabase upload flow
2. **Decide whether to remove client-side C2PA verification**
   - right now it is still used as a pre-upload filter
   - later you may want the server to become the only source of truth
3. **Remove the legacy multipart `/upload` route**
   - keep it until the presign/process flow is fully validated in production
4. **Delete any obsolete Supabase Edge Function upload code**
   - only once you are certain nothing still depends on it
5. **Migrate existing S3 object keys and DB URLs**
   - move/copy old root-level objects into `public/...`
   - update `storage_url`, `storage_key`, `object_key`, and `public_url`
   - then tighten the bucket policy to `public/*` only

### 2E. Practical Notes

- The Lambda still relies on Supabase service-role DB writes, so there are **no required Supabase schema changes** in this phase.
- There are **no required RLS changes** in this phase.
- There are **no required Supabase dashboard changes** beyond keeping the existing URL, anon key, JWT secret, and service-role key available to the app/Lambda.

---

## Part 3: Things to Watch Out For

### Payload Size Limit

API Gateway HTTP APIs have a **10 MB request payload limit**. If users upload images larger than 10 MB, the request will be rejected before it hits your Lambda.

**If this is a problem,** the standard pattern is:

1. Client requests a presigned S3 upload URL from a lightweight Lambda
2. Client uploads directly to S3 using the presigned URL (no size limit)
3. Browser calls your processing endpoint with the uploaded `tmpKey`
4. Lambda processes the image, writes the final version to `public/...`, and updates the DB

That is the pattern this guide is moving you to. It removes the API Gateway request-size bottleneck because API Gateway only sees JSON, not the raw image bytes.

### Lambda Response Size

API Gateway HTTP APIs also have a **10 MB response limit**. Since you're no longer returning the base64-encoded image in the response (it's in S3 now), this shouldn't be an issue — your JSON response will be small.

### Cold Starts

Your Rust Lambda will have cold starts of ~200-500ms on the first invocation after a period of inactivity. This is fast compared to Node/Python/Java Lambdas. If cold starts matter, you can enable **Provisioned Concurrency** in the Lambda console (Configuration → Provisioned concurrency), but this costs money for always-on instances.

### API Gateway URL in Production

Don't hardcode the API Gateway URL in your Svelte code. Use environment variables so you can swap between dev/staging/prod endpoints. In this app those are `PUBLIC_UPLOAD_API_URL` and `PUBLIC_UPLOAD_PRESIGN_API_URL`.

### Supabase RLS (Row Level Security)

Your current Edge Function uses the `service_role_key` which bypasses RLS. The Lambda will also use the `service_role_key` for DB writes via PostgREST, so RLS behavior stays identical. The user_id you extract from the JWT is what you insert into the `user_id` column — the Lambda is responsible for ensuring this is correct (which it is, since you verify the JWT).

---

## Summary Checklist

### AWS Console

- [ ] Replace the bucket policy so only `proof-in-bio-photos/public/*` is public
- [ ] Add `tmp/` and `public/` key prefixes to the upload design
- [ ] Add a lifecycle rule that expires `tmp/` after 1 day
- [ ] Update the `s3-photo-upload` IAM policy on `c2pa-lambda-role` for `tmp/*` and `public/*`
- [ ] Add S3 bucket CORS for browser `PUT` uploads from `https://proof-in-bio.com` and `http://localhost:5173`
- [ ] Set `TMP_UPLOAD_PREFIX`, `PUBLIC_UPLOAD_PREFIX`, and `PRESIGN_EXPIRY_SECONDS` on the Lambda
- [ ] Add Lambda permissions to your CLI IAM user (`AWSLambda_FullAccess` or scoped policy)
- [ ] Deploy compiled Rust binary via `cargo lambda deploy --binary-name bootstrap c2pa-photo-upload`
- [ ] Add `POST /upload/presign` and `POST /upload/process` routes to `c2pa-api`
- [ ] Keep `POST /upload` temporarily as the legacy fallback route
- [ ] Verify all three routes point to `c2pa-photo-upload`
- [ ] Confirm API Gateway CORS still allows `POST, OPTIONS` with `authorization, content-type`
- [ ] Verify `$default` stage still has auto-deploy enabled
- [ ] (Optional) Set up custom domain with ACM certificate

### Code Changes

- [ ] Add presign route support in the Lambda
- [ ] Add process-by-`tmpKey` route support in the Lambda
- [ ] Read temp objects from S3 and write final objects under `public/...`
- [ ] Add cleanup logic for temp objects after processing
- [ ] Keep legacy multipart `/upload` temporarily for rollback safety
- [ ] Update the frontend to call `PUBLIC_UPLOAD_PRESIGN_API_URL`, upload directly to S3, then call `PUBLIC_UPLOAD_API_URL`
- [ ] Keep client-side C2PA verification for now, since that cleanup is a later pass
- [ ] Update existing object keys and DB URLs from root-level keys to `public/...` before tightening the bucket policy
