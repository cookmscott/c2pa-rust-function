# C2PA Test Lambda

This project is a local C2PA inspection tool built as a Rust Lambda. You upload an image to the local Lambda endpoint, it reads the embedded C2PA manifest, and it returns:

- the raw parsed manifest JSON
- a manifest lineage summary
- server-side provenance checks

There is also a small standalone HTML page for manual testing, but the important logic lives in the Lambda so the browser is only a client.

## What This Project Does

The Lambda accepts a multipart upload with a `file` field, reads the asset with the Rust `c2pa` crate, and returns a JSON response shaped roughly like this:

```json
{
  "has_c2pa": true,
  "analysis": {
    "summary": {
      "active_manifest_label": "...",
      "origin_manifest_label": "...",
      "manifest_count": 2,
      "manifest_lineage": ["active", "origin"]
    },
    "checks": [
      {
        "id": "captured_by_c2pa_device",
        "status": "pass"
      },
      {
        "id": "has_edits",
        "status": "fail"
      },
      {
        "id": "has_edits_or_ai",
        "status": "fail"
      }
    ]
  },
  "manifest": {}
}
```

Today the Lambda performs three checks:

- `captured_by_c2pa_device`: looks at the origin manifest and checks whether the `c2pa.created` action declares a camera capture source type.
- `has_edits`: looks across the manifest lineage for edit actions like `c2pa.edited`, `c2pa.cropped`, `c2pa.filtered`, `c2pa.redacted`, and similar.
- `has_edits_or_ai`: looks for the same edit actions plus AI-related source types such as `trainedAlgorithmicMedia`, `algorithmicMedia`, `compositeSynthetic`, and related values.

These checks are heuristics built by this project. They are not raw manifest fields.

## Project Files

- [src/main.rs](/Users/scottcook/Documents/side-projects/c2pa-test/src/main.rs): Lambda handler and provenance checks.
- [index.html](/Users/scottcook/Documents/side-projects/c2pa-test/index.html): standalone upload UI for local testing.
- [Cargo.toml](/Users/scottcook/Documents/side-projects/c2pa-test/Cargo.toml): Rust dependencies and Lambda binary config.

## Running It Locally

### Prerequisites

- [Rust](https://www.rust-lang.org/tools/install)
- [Cargo Lambda](https://www.cargo-lambda.info/guide/installation.html)

### Start the local Lambda

```bash
cargo lambda watch
```

The local Lambda URL used by the browser page is:

```text
http://localhost:9000/lambda-url/bootstrap/
```

### Option 1: Use the HTML page

Open [index.html](/Users/scottcook/Documents/side-projects/c2pa-test/index.html) in a browser, choose an image, and inspect the JSON response.

### Option 2: Use curl

```bash
curl -X POST http://localhost:9000/lambda-url/bootstrap/ \
  -F "file=@/absolute/path/to/image.jpg"
```

### Run tests

```bash
cargo test
```

## How The Provenance Logic Works

The Lambda tries to walk from the active manifest back to the origin manifest using parent ingredients. That gives a manifest lineage, which is then used for policy-style checks.

High level flow:

1. Parse the uploaded file and read the C2PA manifest.
2. Find the active manifest.
3. Follow parent ingredients to find the origin manifest.
4. Read `c2pa.actions` assertions from the manifest chain.
5. Classify capture, edits, and AI-related signals.

Important distinction:

- `manifest` in the response is the raw parsed C2PA data.
- `analysis` in the response is this project’s interpretation layer.

That means names like `edit_actions`, `flagged_actions`, and `created_action` are our output fields, not official C2PA manifest field names.

## Authentication, Verification, And Approval Levels

This project is useful for separating three related ideas:

- Authentication: was the manifest cryptographically signed in a way the parser accepts?
- Verification: what does the manifest actually say about origin, edits, and AI-related operations?
- Approval: what does your application decide to accept, reject, or flag based on that evidence?

The first two come from the C2PA data and validation path. The third is a product or policy decision.

Below is the approval model reflected in your diagram.

### 1. Accept: Strong provenance

This is the strongest case.

Signals:

- origin manifest includes `c2pa.created`
- origin `digitalSourceType` is a camera capture type
- signing credential chains to a trusted certificate authority on your trusted C2PA trust list

Examples:

- Sony, Leica, Nikon, or another camera vendor whose signing cert is on your trust list

Interpretation:

- strong evidence of direct capture provenance
- highest-confidence accept state

### 2. Accept: Weaker provenance

This is your current practical case for some real camera/device content.

Signals:

- origin manifest includes `c2pa.created`
- origin `digitalSourceType` is a camera capture type
- cryptographic validation succeeds
- but the signing credential is not trusted by your configured trust list

Example from your diagram:

- Google-origin content where the signature is cryptographically valid, but `signingCredential.untrusted` is still present because that signer is not yet on the trust list you are using

Interpretation:

- likely authentic provenance
- weaker trust posture than a trusted hardware/vendor signer
- acceptable if your product wants to admit valid-but-not-yet-trusted signers

### 3. Accept: Edited but human origin preserved

This is a chained provenance case.

Signals:

- origin manifest still points to camera capture
- later manifests record edits layered on top of that origin
- edit actions are non-AI or otherwise allowed by policy

Examples:

- `c2pa.color_adjustments`
- `c2pa.cropped`
- `c2pa.filtered`
- `c2pa.resized`

Interpretation:

- the file was edited, but provenance still preserves a human-captured origin
- acceptable if your product allows post-processing while keeping human-origin status

### 4. Reject: AI generated

This is the hard reject case in your diagram.

Signals:

- the origin manifest’s `c2pa.created` action declares an AI/synthetic source type

Examples:

- `trainedAlgorithmicMedia`
- `algorithmicMedia`
- `compositeSynthetic`

Interpretation:

- origin is synthetic, not a real-world capture
- should be rejected if your policy is "human camera capture only"

### 5. Reject or Flag: No usable C2PA provenance

This is the unknown-origin bucket.

Signals:

- `has_c2pa: false`
- no manifest
- manifest exists but there is no usable `c2pa.created` action
- manifest chain is incomplete or not sufficient to determine origin

Interpretation:

- provenance is missing or inconclusive
- you can either reject or send to manual review depending on product policy

## Recommended Decision Model

A practical policy for this repo is:

1. Reject or flag files with no usable C2PA provenance.
2. Hard reject files whose origin manifest indicates synthetic/AI generation.
3. Accept camera-captured origin with trusted signer as strongest provenance.
4. Optionally accept camera-captured origin with valid but untrusted signer as weaker provenance.
5. Optionally accept edited files if the origin remains camera-captured and later changes are allowed by policy.

## Important Caveats

- This repo currently returns low-level checks, not a final policy verdict.
- Trusted vs untrusted signer handling is described here as policy guidance; the current Lambda does not yet produce a final trust-tier classification.
- Edit and AI detection are heuristic and based on declared C2PA actions and source types.
- If a tool omits actions or uses incomplete manifests, the result may be `unknown` even if the asset was edited or AI-assisted.
- Approval levels are application policy, not part of the C2PA spec itself.

## Future Extensions

Good next steps for this repo:

- add a top-level policy verdict such as `accept_strong`, `accept_weaker`, `accept_edited`, `reject_ai`, or `flag_unknown`
- add explicit signer trust reporting
- distinguish origin-AI from edit-AI more clearly
- show allowed edit classes versus disallowed edit classes
- surface validation and trust-chain details alongside the manifest checks
