use base64::{engine::general_purpose, Engine as _};

const BASE62_ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

const KNOWN_PUBLIC_VALUES: &[&str] = &[
    "AKIAIOSFODNN7EXAMPLE",
    "AKIAI44QH8DHBEXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY",
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==",
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validation {
    Verified,
    Plausible,
    Weak,
    Invalid,
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

pub fn base62_checksum(value: u32) -> String {
    let mut digits: Vec<u8> = Vec::with_capacity(6);
    let mut remaining = value;
    while remaining > 0 {
        let index = (remaining % 62) as usize;
        digits.push(BASE62_ALPHABET[index]);
        remaining /= 62;
    }
    while digits.len() < 6 {
        digits.push(b'0');
    }
    digits.reverse();
    String::from_utf8_lossy(&digits).into_owned()
}

pub fn prefixed_checksum_valid(token: &str) -> bool {
    let Some((_, body)) = token.split_once('_') else {
        return false;
    };
    if body.len() != 36 || !body.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    let (random, checksum) = body.split_at(30);
    base62_checksum(crc32(random.as_bytes())) == checksum
}

pub fn is_known_public_value(value: &str) -> bool {
    let trimmed = value.trim_matches(|c: char| c == '"' || c == '\'' || c.is_whitespace());
    KNOWN_PUBLIC_VALUES.iter().any(|known| trimmed.contains(known))
}

fn decode_base64_url(segment: &str) -> Option<Vec<u8>> {
    let cleaned = segment.trim_end_matches('=');
    general_purpose::URL_SAFE_NO_PAD
        .decode(cleaned)
        .ok()
        .or_else(|| general_purpose::STANDARD_NO_PAD.decode(cleaned).ok())
}

fn extract_jwt(value: &str) -> Option<&str> {
    let start = value.find("eyJ")?;
    let candidate = &value[start..];
    let end = candidate
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' || c == '='))
        .unwrap_or(candidate.len());
    Some(&candidate[..end])
}

pub fn validate_jwt(value: &str) -> Validation {
    let Some(token) = extract_jwt(value) else {
        return Validation::Invalid;
    };
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts[2].len() < 16 {
        return Validation::Invalid;
    }
    let Some(header_bytes) = decode_base64_url(parts[0]) else {
        return Validation::Invalid;
    };
    let Ok(header) = serde_json::from_slice::<serde_json::Value>(&header_bytes) else {
        return Validation::Invalid;
    };
    if header.get("alg").and_then(|alg| alg.as_str()).is_none() {
        return Validation::Invalid;
    }
    let Some(payload_bytes) = decode_base64_url(parts[1]) else {
        return Validation::Invalid;
    };
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&payload_bytes) else {
        return Validation::Invalid;
    };
    let Some(claims) = payload.as_object() else {
        return Validation::Invalid;
    };
    let name = claims.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let subject = claims.get("sub").and_then(|v| v.as_str()).unwrap_or("");
    if name == "John Doe" || subject == "1234567890" {
        return Validation::Invalid;
    }
    let role = claims.get("role").and_then(|v| v.as_str()).unwrap_or("");
    if role == "anon" {
        return Validation::Invalid;
    }
    if let Some(expiry) = claims.get("exp").and_then(|v| v.as_f64()) {
        if expiry < unix_now() {
            return Validation::Invalid;
        }
    }
    if role == "service_role" {
        return Validation::Verified;
    }
    Validation::Plausible
}

fn unix_now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs_f64())
        .unwrap_or(0.0)
}

fn validate_aws_key_id(value: &str) -> Validation {
    let Some(start) = value.find(|c: char| c.is_ascii_uppercase()) else {
        return Validation::Invalid;
    };
    let candidate: String = value[start..].chars().take(20).collect();
    if candidate.len() != 20 || candidate.ends_with("EXAMPLE") {
        return Validation::Invalid;
    }
    let body = &candidate[4..];
    if body.bytes().all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)) {
        Validation::Plausible
    } else {
        Validation::Weak
    }
}

fn validate_github_classic(value: &str) -> Validation {
    if prefixed_checksum_valid(value) {
        Validation::Verified
    } else {
        Validation::Invalid
    }
}

fn validate_npm_token(value: &str) -> Validation {
    let Some(start) = value.find("npm_") else {
        return Validation::Invalid;
    };
    let token: String = value[start..].chars().take(40).collect();
    if prefixed_checksum_valid(&token) {
        Validation::Verified
    } else {
        Validation::Plausible
    }
}

const SLACK_OPAQUE_SEGMENT: usize = 20;
const SLACK_MIN_TOKEN: usize = 24;

fn validate_slack_token(value: &str) -> Validation {
    let segments: Vec<&str> = value.split('-').collect();
    let numeric = |s: &str| s.len() >= 8 && s.bytes().all(|b| b.is_ascii_digit());
    let version = |s: &str| s.len() == 1 && s.bytes().all(|b| b.is_ascii_digit());
    let opaque = |s: &str| s.len() >= SLACK_OPAQUE_SEGMENT && s.bytes().all(|b| b.is_ascii_alphanumeric());
    match segments.as_slice() {
        [_, first, second, _, ..] if numeric(first) && numeric(second) => Validation::Plausible,
        [_, first, last] if (numeric(first) || version(first)) && opaque(last) => Validation::Plausible,
        _ if value.len() >= SLACK_MIN_TOKEN => Validation::Weak,
        _ => Validation::Invalid,
    }
}

fn validate_discord_token(value: &str) -> Validation {
    let Some(first) = value.split('.').next() else {
        return Validation::Invalid;
    };
    match decode_base64_url(first) {
        Some(bytes) if bytes.len() >= 17 && bytes.iter().all(|b| b.is_ascii_digit()) => {
            Validation::Verified
        }
        _ => Validation::Weak,
    }
}

fn validate_telegram_token(value: &str) -> Validation {
    match value.split_once(':') {
        Some((_, secret)) if secret.starts_with("AA") => Validation::Plausible,
        Some(_) => Validation::Weak,
        None => Validation::Invalid,
    }
}

pub fn validate_structure(rule_id: &str, value: &str) -> Validation {
    if is_known_public_value(value) {
        return Validation::Invalid;
    }
    match rule_id {
        "AWS Key" => validate_aws_key_id(value),
        "GitHub Token" => validate_github_classic(value),
        "NPM Auth Token" => validate_npm_token(value),
        "Slack Token" => validate_slack_token(value),
        "Discord Bot Token" => validate_discord_token(value),
        "Telegram Bot Token" => validate_telegram_token(value),
        "JSON Web Token (JWT)" | "Supabase Service Key" => validate_jwt(value),
        _ => Validation::Plausible,
    }
}

#[cfg(test)]
mod tests {

    fn encode_segment(json: &str) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes())
    }

    fn jwt_with(payload: &str) -> String {
        format!(
            "{}.{}.{}",
            encode_segment(r#"{"alg":"HS256","typ":"JWT"}"#),
            encode_segment(payload),
            "dBjftJeZ4CVPmB92K27uhbUJU1p1rwW1gFWFOEjXk"
        )
    }

    #[test]
    fn test_jwt_claims_drive_validation() {
        assert_eq!(validate_jwt(&jwt_with(r#"{"sub":"svc","exp":4102444800}"#)), Validation::Plausible);
        assert_eq!(validate_jwt(&jwt_with(r#"{"sub":"svc","exp":1500000000}"#)), Validation::Invalid);
        assert_eq!(validate_jwt(&jwt_with(r#"{"iss":"supabase","role":"anon"}"#)), Validation::Invalid);
        assert_eq!(validate_jwt(&jwt_with(r#"{"iss":"supabase","role":"service_role"}"#)), Validation::Verified);
    }

    use super::*;

    pub fn build_prefixed_token(prefix: &str, random: &str) -> String {
        format!("{}_{}{}", prefix, random, base62_checksum(crc32(random.as_bytes())))
    }

    #[test]
    fn crc32_matches_reference_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn github_checksum_roundtrip() {
        let token = build_prefixed_token("ghp", "Zx81kQm2Lp0aRtY7vWn3Hc5Jd9Fg6B");
        assert_eq!(validate_structure("GitHub Token", &token), Validation::Verified);
    }

    #[test]
    fn github_bad_checksum_is_invalid() {
        let token = concat!("ghp_", "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345abcd");
        assert_eq!(validate_structure("GitHub Token", token), Validation::Invalid);
    }

    #[test]
    fn aws_example_keys_are_invalid() {
        assert_eq!(validate_structure("AWS Key", "AKIAIOSFODNN7EXAMPLE"), Validation::Invalid);
        assert_eq!(validate_structure("AWS Key", "AKIA222222222EXAMPLE"), Validation::Invalid);
    }

    #[test]
    fn aws_base32_charset_is_plausible() {
        assert_eq!(validate_structure("AWS Key", concat!("AKIA", "Z7QM4KXV2HJD5NPR")), Validation::Plausible);
        assert_eq!(validate_structure("AWS Key", concat!("AKIA", "1234567890123456")), Validation::Weak);
    }

    #[test]
    fn jwt_io_example_is_invalid() {
        let token = [
            "token",
            " = ",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            ".",
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ",
            ".",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ]
        .concat();
        assert_eq!(validate_jwt(&token), Validation::Invalid);
    }

    #[test]
    fn slack_structure() {
        assert_eq!(
            validate_structure("Slack Token", concat!("xoxb-", "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx")),
            Validation::Plausible
        );
        assert_eq!(validate_structure("Slack Token", "xoxb-your-token-here"), Validation::Invalid);
    }
}
