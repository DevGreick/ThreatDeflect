use crate::confidence::calculate_entropy;

const SUPPRESSION_MARKERS: &[&str] = &[
    "threatdeflect:ignore",
    "threatdeflect:allow",
    "gitleaks:allow",
    "pragma: allowlist secret",
    "nosec",
    "trufflehog:ignore",
];

const PLACEHOLDER_FRAGMENTS: &[&str] = &[
    "example",
    "sample",
    "dummy",
    "placeholder",
    "changeme",
    "change_me",
    "change-me",
    "your_",
    "your-",
    "yourkey",
    "yourtoken",
    "yoursecret",
    "yourpassword",
    "insert_",
    "insert-",
    "replace_",
    "replace-",
    "replaceme",
    "redacted",
    "lorem",
    "ipsum",
    "notreal",
    "not_real",
    "not-real",
    "notasecret",
    "_here",
    "-here",
    "fake",
    "mock",
    "testkey",
    "test_key",
    "test-key",
    "testtoken",
    "test_token",
    "testsecret",
    "test_secret",
    "secretkey",
    "secret_key",
    "secret-key",
    "apikey",
    "api_key",
    "api-key",
    "todo",
    "fixme",
    "xxxx",
    "****",
    "....",
    "<",
    ">",
    "${",
    "{{",
];

const PLACEHOLDER_TOKENS: &[&str] = &[
    "test", "tests", "demo", "foo", "bar", "baz", "qux", "abc", "abcd", "abcdef", "key", "token",
    "secret", "password", "pass", "value", "string", "null", "none", "undefined", "true", "false",
    "default", "dev", "local", "sandbox", "staging",
];

const VARIABLE_MARKERS: &[&str] = &[
    "${", "$(", "{{", "#{", "%(", "%s", "%d", "{0}", "{}", "process.env", "os.environ",
    "os.getenv", "getenv(", "env(", "env[", "env.", "system.getenv", "getenvironmentvariable",
    "secrets.", "vars.", "inputs.", "config.", "settings.", "params.", "vault:", "ssm:",
    "secretsmanager", "keyvault", "<%", "@{",
];

const WEAK_PASSWORDS: &[&str] = &[
    "password", "passw0rd", "p@ssw0rd", "p@ssword", "pass", "passwd", "pwd", "secret", "root",
    "toor", "admin", "administrator", "example", "changeme", "test", "testing", "guest", "demo",
    "default", "postgres", "postgresql", "mysql", "mariadb", "mongo", "mongodb", "redis",
    "rabbitmq", "guest", "user", "username", "123456", "12345678", "123456789", "qwerty",
    "letmein", "sa", "oracle", "master", "dev", "development", "local", "docker", "app",
    "dbpass", "dbpassword", "mypassword", "mysecret", "supersecret", "s3cr3t", "secret123",
    "password123", "admin123", "keycloak", "airflow", "superset", "grafana",
];

pub fn has_suppression_marker(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    SUPPRESSION_MARKERS.iter().any(|marker| lower.contains(marker))
}

pub fn extract_assigned_value(matched: &str) -> &str {
    let separator = matched.find(['=', ':']);
    let raw = match separator {
        Some(index) => &matched[index + 1..],
        None => matched,
    };
    raw.trim()
        .trim_start_matches(['>', '='])
        .trim()
        .trim_matches(|c: char| c == '"' || c == '\'' || c == '`' || c == ',' || c == ';')
}

pub fn is_variable_reference(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if lower.starts_with('$') || lower.starts_with('%') && lower.ends_with('%') {
        return true;
    }
    VARIABLE_MARKERS.iter().any(|marker| lower.contains(marker))
}

fn split_tokens(value: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut previous_lower = false;
    for c in value.chars() {
        if !c.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
            previous_lower = false;
            continue;
        }
        if c.is_ascii_uppercase() && previous_lower && !current.is_empty() {
            tokens.push(current.to_ascii_lowercase());
            current.clear();
        }
        previous_lower = c.is_ascii_lowercase();
        current.push(c);
    }
    if !current.is_empty() {
        tokens.push(current.to_ascii_lowercase());
    }
    tokens
}

pub fn longest_repeated_run(value: &str) -> usize {
    let mut longest = 0;
    let mut current = 0;
    let mut previous: Option<char> = None;
    for c in value.chars() {
        if Some(c) == previous {
            current += 1;
        } else {
            current = 1;
            previous = Some(c);
        }
        longest = longest.max(current);
    }
    longest
}

pub fn longest_sequential_run(value: &str) -> usize {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return 0;
    }
    let mut longest = 1;
    let mut ascending = 1;
    let mut descending = 1;
    for pair in bytes.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        ascending = if b == a.wrapping_add(1) { ascending + 1 } else { 1 };
        descending = if a == b.wrapping_add(1) { descending + 1 } else { 1 };
        longest = longest.max(ascending).max(descending);
    }
    longest
}

pub fn unique_char_count(value: &str) -> usize {
    let mut seen: Vec<char> = Vec::new();
    for c in value.chars() {
        if !seen.contains(&c) {
            seen.push(c);
        }
    }
    seen.len()
}

pub fn is_placeholder_value(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if PLACEHOLDER_FRAGMENTS.iter().any(|fragment| lower.contains(fragment)) {
        return true;
    }
    if split_tokens(trimmed)
        .iter()
        .any(|token| PLACEHOLDER_TOKENS.contains(&token.as_str()))
    {
        return true;
    }
    if longest_repeated_run(trimmed) >= 5 || longest_sequential_run(trimmed) >= 6 {
        return true;
    }
    trimmed.len() >= 16 && unique_char_count(trimmed) < 8
}

pub fn is_identifier_like(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
    let only_word_chars = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'-' || b == b'.' || b == b'/');
    if !has_digit && only_word_chars {
        return true;
    }
    let constant_case = trimmed.contains('_')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    constant_case
}

pub fn looks_random(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.len() < 16 {
        return false;
    }
    let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = trimmed.bytes().any(|b| b.is_ascii_alphabetic());
    if !(has_digit && has_alpha) {
        return false;
    }
    let is_hex = trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    let entropy = calculate_entropy(trimmed);
    let threshold = if is_hex { 3.0 } else { 3.5 };
    entropy >= threshold
        && !is_placeholder_value(trimmed)
        && !is_identifier_like(trimmed)
}

pub fn is_placeholder_body(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    PLACEHOLDER_FRAGMENTS
        .iter()
        .filter(|fragment| fragment.len() >= 4 || !fragment.chars().all(|c| c.is_ascii_alphanumeric()))
        .any(|fragment| lower.contains(fragment))
        || longest_repeated_run(value) >= 6
        || longest_sequential_run(value) >= 7
        || (value.len() >= 16 && unique_char_count(value) < 8)
}

pub fn is_weak_password(password: &str) -> bool {
    let lower = password.trim().to_ascii_lowercase();
    lower.len() < 6
        || WEAK_PASSWORDS.contains(&lower.as_str())
        || is_placeholder_value(&lower)
        || is_variable_reference(&lower)
}

pub fn is_local_host(host: &str) -> bool {
    let lower = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    !lower.contains('.')
        || lower.starts_with("127.")
        || lower.starts_with("0.0.0.0")
        || lower == "::1"
        || lower == "host.docker.internal"
        || lower.ends_with(".local")
        || lower.ends_with(".localhost")
        || lower.ends_with(".test")
        || lower.ends_with(".example")
        || lower.ends_with(".invalid")
        || lower.ends_with("example.com")
        || lower.ends_with("example.org")
        || lower.ends_with("example.net")
}

pub struct UrlCredentials<'a> {
    pub user: &'a str,
    pub password: &'a str,
    pub host: &'a str,
}

pub fn parse_url_credentials(url: &str) -> Option<UrlCredentials<'_>> {
    let (_, rest) = url.split_once("://")?;
    let at = rest.find('@')?;
    let (userinfo, after) = rest.split_at(at);
    let (user, password) = userinfo.split_once(':')?;
    let host_part = &after[1..];
    let host_end = host_part
        .find(|c: char| c == ':' || c == '/' || c == '?' || c == '#' || c.is_whitespace() || c == '"' || c == '\'')
        .unwrap_or(host_part.len());
    Some(UrlCredentials {
        user,
        password,
        host: &host_part[..host_end],
    })
}

pub fn is_secret_like(value: &str) -> bool {
    let trimmed = value
        .trim()
        .trim_matches(|c: char| c == '"' || c == '\'' || c == '`');
    if trimmed.len() < 8 || trimmed.len() > 512 || trimmed.contains(char::is_whitespace) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("://") {
        return match parse_url_credentials(trimmed) {
            Some(credentials) => {
                !is_weak_password(credentials.password) && !is_variable_reference(credentials.password)
            }
            None => false,
        };
    }
    if lower.starts_with('/') || lower.starts_with("./") || lower.starts_with("~/") {
        return false;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':' | b'_' | b'+'))
    {
        return false;
    }
    !is_variable_reference(trimmed)
        && !is_placeholder_value(trimmed)
        && !is_weak_password(trimmed)
        && !is_identifier_like(trimmed)
}

pub fn is_minified_line(line: &str) -> bool {
    line.len() > 1000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assignment_value_extraction() {
        assert_eq!(extract_assigned_value("api_key = \"abc123\""), "abc123");
        assert_eq!(extract_assigned_value("SECRET_KEY: 'zz9'"), "zz9");
    }

    #[test]
    fn placeholders() {
        assert!(is_placeholder_value("your-api-key-here"));
        assert!(is_placeholder_value("xxxxxxxxxxxxxxxxxxxx"));
        assert!(is_placeholder_value("1234567890abcdef1234"));
        assert!(is_placeholder_value("test-token-0001"));
        assert!(!is_placeholder_value(concat!("k3J9xQ2m", "Z8vB7nL4pW6tR1yH5")));
    }

    #[test]
    fn identifiers() {
        assert!(is_identifier_like("AWS_SECRET_ACCESS_KEY"));
        assert!(is_identifier_like("access_token_cookie_name"));
        assert!(is_identifier_like("settings.auth.token"));
        assert!(!is_identifier_like(concat!("k3J9xQ2m", "Z8vB7nL4pW6tR1yH5")));
    }

    #[test]
    fn randomness() {
        assert!(looks_random(concat!("k3J9xQ2m", "Z8vB7nL4pW6tR1yH5")));
        assert!(!looks_random("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"));
        assert!(!looks_random("my-super-secret-key-for-dev"));
    }

    #[test]
    fn variables() {
        assert!(is_variable_reference("${DB_PASSWORD}"));
        assert!(is_variable_reference("$GITHUB_TOKEN"));
        assert!(is_variable_reference("process.env.API_KEY"));
        assert!(!is_variable_reference(concat!("k3J9xQ2m", "Z8vB7nL4pW6tR1yH5")));
    }

    #[test]
    fn url_credentials() {
        let creds = parse_url_credentials(concat!("postgres://app:Xk9m", "P2vL8qR4@db.prod.acme-corp.net:5432/app"));
        assert!(creds.is_some());
        let creds = creds.unwrap_or(UrlCredentials { user: "", password: "", host: "" });
        assert_eq!(creds.password, concat!("Xk9m", "P2vL8qR4"));
        assert_eq!(creds.host, "db.prod.acme-corp.net");
        assert!(is_local_host("db"));
        assert!(!is_local_host("db.prod.acme-corp.net"));
        assert!(is_weak_password("postgres"));
    }

    #[test]
    fn secret_like_values() {
        assert!(is_secret_like("k3J9xQ2mZ8vB7nL4"));
        assert!(!is_secret_like("${DB_PASSWORD}"));
        assert!(!is_secret_like("changeme"));
        assert!(!is_secret_like("America/Sao_Paulo"));
        assert!(!is_secret_like("8080"));
        assert!(!is_secret_like("https://api.service.io/v1"));
        assert!(is_secret_like(concat!("postgres://svc:Xk9m", "P2vL8qR4wZ@db.prod.acme-corp.net/app")));
    }

    #[test]
    fn suppression() {
        assert!(has_suppression_marker("key = 'abc' # threatdeflect:ignore"));
        assert!(has_suppression_marker("token = x // gitleaks:allow"));
    }
}
