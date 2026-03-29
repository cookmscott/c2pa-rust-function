use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use lambda_http::Request;
use serde_json::Value;
use std::env;

#[derive(Clone)]
pub(crate) enum AuthService {
    Supabase(SupabaseJwtVerifier),
    Local(LocalAuthVerifier),
}

impl AuthService {
    pub(crate) fn from_env() -> Result<Self, String> {
        let backend = env::var("APP_BACKEND").unwrap_or_else(|_| "production".to_string());

        if backend.eq_ignore_ascii_case("local") {
            Ok(Self::Local(LocalAuthVerifier::from_env()))
        } else {
            Ok(Self::Supabase(SupabaseJwtVerifier::from_env()?))
        }
    }

    pub(crate) fn verify_user_id(&self, request: &Request) -> Result<String, String> {
        match self {
            Self::Supabase(verifier) => verifier.verify_user_id(request),
            Self::Local(verifier) => verifier.verify_user_id(request),
        }
    }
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

#[derive(Clone)]
pub(crate) struct SupabaseJwtVerifier {
    jwt_secret: String,
}

impl SupabaseJwtVerifier {
    fn from_env() -> Result<Self, String> {
        let jwt_secret = env::var("SUPABASE_JWT_SECRET")
            .map_err(|_| "Missing environment variable `SUPABASE_JWT_SECRET`.".to_string())?;

        Ok(Self { jwt_secret })
    }

    fn verify_user_id(&self, request: &Request) -> Result<String, String> {
        let token = bearer_token_from_request(request)?;
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_aud = false;

        let token_data = decode::<Value>(
            token,
            &DecodingKey::from_secret(self.jwt_secret.as_bytes()),
            &validation,
        )
        .map_err(|_| "Invalid token".to_string())?;

        token_data.claims["sub"]
            .as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| "No `sub` claim found in token".to_string())
    }
}

#[derive(Clone)]
pub(crate) struct LocalAuthVerifier {
    user_id: String,
    expected_token: Option<String>,
}

impl LocalAuthVerifier {
    fn from_env() -> Self {
        let user_id = env::var("LOCAL_USER_ID").unwrap_or_else(|_| "local-user".to_string());
        let expected_token = env::var("LOCAL_AUTH_TOKEN")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());

        Self {
            user_id,
            expected_token,
        }
    }

    fn verify_user_id(&self, request: &Request) -> Result<String, String> {
        let token = bearer_token_from_request(request)?;

        if let Some(expected_token) = &self.expected_token {
            if token != expected_token {
                return Err("Invalid local auth token".to_string());
            }
        }

        Ok(self.user_id.clone())
    }
}
