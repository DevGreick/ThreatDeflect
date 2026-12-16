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
    "${",
    "{{",
];

const PLACEHOLDER_TOKENS: &[&str] = &[
    "test", "tests", "demo", "foo", "bar", "baz", "qux", "abc", "abcd", "abcdef", "value", "string",
    "null", "none", "undefined", "true", "false", "default", "dev", "local", "sandbox", "staging",
];

const SECRET_NOUN_TOKENS: &[&str] = &["key", "token", "secret", "password", "pass"];

const STRONG_REMAINDER_LENGTH: usize = 16;
const CRYPT_ID_MAX_LENGTH: usize = 16;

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

const SECRET_NAME_NOUNS: &[&str] = &[
    "key", "secret", "token", "apikey", "apisecret", "apitoken", "accesskey", "accesstoken", "authkey",
    "authtoken", "secretkey", "privatekey", "clientsecret", "signingkey", "encryptionkey", "masterkey",
    "sessiontoken", "refreshtoken", "bearertoken", "appsecret", "appkey",
];

const NON_SECRET_NAME_QUALIFIERS: &[&str] = &[
    "public", "pub", "publishable", "site", "cache", "primary", "foreign", "sort", "partition", "range",
    "hash", "idempotency", "dedup", "dedupe", "lookup", "map", "dict", "storage", "translation", "i18n",
    "label", "message", "registry", "row", "column", "field", "query", "next", "continuation", "page",
    "pagination", "cursor", "marker", "result", "sync", "csrf", "xsrf", "lexer", "parser", "design", "cancellation",
    "cancel", "request", "unique", "composite", "index", "object", "file", "test", "mock", "fake",
    "dummy", "example", "sample", "demo",
];

const NON_SECRET_TOKEN_QUALIFIERS: &[&str] = &["client"];

const ANYWHERE_NON_SECRET_QUALIFIERS: &[&str] = &[
    "public", "pub", "publishable", "test", "mock", "fake", "dummy", "example", "sample", "demo",
];

const SECRET_NAME_QUALIFIERS: &[&str] = &[
    "secret", "api", "access", "auth", "signing", "encryption", "private", "master",
];

const PUBLIC_VALUE_PREFIXES: &[&str] = &["pk_live_", "pk_test_"];

pub fn is_secret_name(name: &str) -> bool {
    let tokens = split_tokens(name);
    let Some((last, qualifiers)) = tokens.split_last() else {
        return false;
    };
    if !SECRET_NAME_NOUNS.contains(&last.as_str()) {
        return false;
    }
    if qualifiers.iter().any(|q| ANYWHERE_NON_SECRET_QUALIFIERS.contains(&q.as_str())) {
        return false;
    }
    let Some(previous) = qualifiers.last() else {
        return true;
    };
    if last == "token" && NON_SECRET_TOKEN_QUALIFIERS.contains(&previous.as_str()) {
        return false;
    }
    if SECRET_NAME_QUALIFIERS.contains(&previous.as_str()) || last.contains("secret") {
        return true;
    }
    !NON_SECRET_NAME_QUALIFIERS.contains(&previous.as_str())
}

pub fn assigned_name(matched: &str) -> &str {
    let end = matched.find(['=', ':']).unwrap_or(matched.len());
    matched[..end]
        .trim()
        .trim_matches(|c: char| c == '"' || c == '\'' || c == '`')
}

pub fn is_public_value(value: &str) -> bool {
    PUBLIC_VALUE_PREFIXES.iter().any(|prefix| value.starts_with(prefix))
}

fn camel_segments(value: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut segments = Vec::new();
    let mut i = 0;
    while i < value.len() {
        if value[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < value.len() && value[i].is_ascii_uppercase() {
            i += 1;
        }
        let middle = i;
        while i < value.len() && value[i].is_ascii_lowercase() {
            i += 1;
        }
        segments.push((&value[start..middle], &value[middle..i]));
    }
    segments
}

const MAX_PHRASE_DIGIT_GROUPS: usize = 2;

pub fn is_identifier_phrase(value: &str) -> bool {
    let bytes = value.as_bytes();
    if !bytes.iter().all(u8::is_ascii_alphanumeric) {
        return false;
    }
    let digit_groups = bytes
        .iter()
        .enumerate()
        .filter(|(index, byte)| byte.is_ascii_digit() && (*index == 0 || !bytes[index - 1].is_ascii_digit()))
        .count();
    if digit_groups > MAX_PHRASE_DIGIT_GROUPS {
        return false;
    }
    let segments = camel_segments(bytes);
    let letters: usize = segments.iter().map(|(upper, lower)| upper.len() + lower.len()).sum();
    let words: Vec<usize> = segments
        .iter()
        .filter(|(upper, lower)| {
            lower.len() >= 3
                && upper.last().into_iter().chain(lower.iter()).any(|b| b"aeiouAEIOU".contains(b))
        })
        .map(|(upper, lower)| upper.len() + lower.len())
        .collect();
    let word_letters: usize = words.iter().sum();
    words.len() >= 3 && letters >= 8 && word_letters * 10 >= letters * 8
}

const COMMENT_OPENERS: &[&str] = &["<!--", "//", "/*", "--", "#", ";", "*", "%"];

fn contains_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack.windows(needle.len()).any(|window| window.eq_ignore_ascii_case(needle))
}

fn marker_in_comment(lower: &str, marker: &str) -> bool {
    let mut from = 0;
    while let Some(offset) = lower.get(from..).and_then(|rest| rest.find(marker)) {
        let start = from + offset;
        let end = start + marker.len();
        from = end;
        let bounded = !lower
            .get(end..)
            .and_then(|rest| rest.chars().next())
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if !bounded {
            continue;
        }
        let before = lower.get(..start).unwrap_or("").trim_end();
        let Some(opener) = COMMENT_OPENERS.iter().find(|opener| before.ends_with(*opener)) else {
            continue;
        };
        let lead = before.get(..before.len() - opener.len()).unwrap_or("");
        let anchored = lead
            .chars()
            .next_back()
            .is_none_or(|c| c.is_whitespace() || matches!(c, ';' | ',' | ')' | '}' | ']' | '"' | '\'' | '`'));
        if anchored {
            return true;
        }
    }
    false
}

pub fn has_suppression_marker(line: &str) -> bool {
    let bytes = line.as_bytes();
    if !contains_ignore_case(bytes, b"nosec")
        && !contains_ignore_case(bytes, b"allow")
        && !contains_ignore_case(bytes, b"ignore")
    {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    SUPPRESSION_MARKERS.iter().any(|marker| marker_in_comment(&lower, marker))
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

fn is_dollar_reference(rest: &str) -> bool {
    let bytes = rest.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    if matches!(first, b'{' | b'(') || bytes.iter().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let crypt_end = bytes
        .iter()
        .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
        .unwrap_or(bytes.len());
    if crypt_end > 0 && crypt_end <= CRYPT_ID_MAX_LENGTH && bytes.get(crypt_end) == Some(&b'$') {
        return true;
    }
    if !(first.is_ascii_alphabetic() || *first == b'_') {
        return false;
    }
    let name_end = bytes
        .iter()
        .position(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
        .unwrap_or(bytes.len());
    match bytes.get(name_end) {
        None | Some(b'.' | b':' | b'[') => true,
        Some(b'-') => bytes.get(name_end + 1) == Some(&b'>'),
        _ => false,
    }
}

pub fn is_variable_reference(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if lower.strip_prefix('$').is_some_and(is_dollar_reference) {
        return true;
    }
    if lower.len() > 2 && lower.starts_with('%') && lower.ends_with('%') {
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

fn has_angle_placeholder(value: &str) -> bool {
    if value.len() > 1 && value.starts_with('<') && value.ends_with('>') {
        return true;
    }
    let bytes = value.as_bytes();
    let mut from = 0;
    while let Some(offset) = value.get(from..).and_then(|rest| rest.find('<')) {
        let start = from + offset + 1;
        let mut end = start;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b' ' | b'_' | b'-')) {
            end += 1;
        }
        if end > start && bytes[start].is_ascii_alphabetic() && bytes.get(end) == Some(&b'>') {
            return true;
        }
        from = start;
    }
    false
}

fn has_strong_remainder(tokens: &[String]) -> bool {
    let remainder: String = tokens
        .iter()
        .filter(|token| !SECRET_NOUN_TOKENS.contains(&token.as_str()))
        .map(String::as_str)
        .collect();
    remainder.len() >= STRONG_REMAINDER_LENGTH
        && remainder.bytes().any(|b| b.is_ascii_digit())
        && remainder.bytes().any(|b| b.is_ascii_alphabetic())
        && unique_char_count(&remainder) >= 8
}

pub fn is_placeholder_value(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if PLACEHOLDER_FRAGMENTS.iter().any(|fragment| lower.contains(fragment)) || has_angle_placeholder(trimmed) {
        return true;
    }
    let tokens = split_tokens(trimmed);
    if tokens.iter().any(|token| PLACEHOLDER_TOKENS.contains(&token.as_str())) {
        return true;
    }
    if tokens.iter().any(|token| SECRET_NOUN_TOKENS.contains(&token.as_str())) && !has_strong_remainder(&tokens) {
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

fn has_placeholder_fragment(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    PLACEHOLDER_FRAGMENTS
        .iter()
        .filter(|fragment| fragment.len() >= 4 || !fragment.chars().all(|c| c.is_ascii_alphanumeric()))
        .any(|fragment| lower.contains(fragment))
}

pub fn is_placeholder_body(value: &str) -> bool {
    has_placeholder_fragment(value)
        || longest_repeated_run(value) >= 6
        || longest_sequential_run(value) >= 7
        || (value.len() >= 16 && unique_char_count(value) < 8)
}

const KEY_BODY_ZERO_RUN_LIMIT: usize = 24;

fn longest_runs_split(value: &str, special: char) -> (usize, usize) {
    let mut others = 0;
    let mut special_run = 0;
    let mut current = 0;
    let mut previous: Option<char> = None;
    for c in value.chars() {
        if Some(c) == previous {
            current += 1;
        } else {
            current = 1;
            previous = Some(c);
        }
        if c == special {
            special_run = special_run.max(current);
        } else {
            others = others.max(current);
        }
    }
    (others, special_run)
}

pub fn is_placeholder_key_body(body: &str) -> bool {
    let (other_run, zero_run) = longest_runs_split(body, 'A');
    has_placeholder_fragment(body)
        || other_run >= 6
        || zero_run >= KEY_BODY_ZERO_RUN_LIMIT
        || longest_sequential_run(body) >= 7
        || (body.len() >= 16 && unique_char_count(body) < 8)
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
    let boundary = rest
        .find(|c: char| c == '?' || c == '#' || c.is_whitespace() || c == '"' || c == '\'')
        .unwrap_or(rest.len());
    let head = rest.get(..boundary)?;
    let authority_end = head.find('/').unwrap_or(head.len());
    let at = match head.get(..authority_end)?.rfind('@') {
        Some(index) => index,
        None => {
            let index = head.rfind('@')?;
            let secret = head.get(..index)?.split_once(':')?.1;
            let leading = secret.split('/').next().unwrap_or("");
            if leading.is_empty() || leading.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            index
        }
    };
    let (userinfo, after) = rest.split_at(at);
    let (user, password) = userinfo.split_once(':')?;
    if user.contains('/') {
        return None;
    }
    let host_part = after.get(1..)?;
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
    fn secret_names_follow_the_closest_qualifier() {
        for name in [
            "OBJECT_STORAGE_SECRET_KEY", "FILE_ENCRYPTION_KEY", "MESSAGE_SIGNING_KEY", "PAGE_ACCESS_TOKEN",
            "CSRF_SECRET", "client_access_token", "STORAGE_ACCOUNT_KEY", "apiKey",
        ] {
            assert!(is_secret_name(name), "{name}");
        }
        for name in [
            "cache_key", "storage_key", "primary_key", "next_page_token", "csrf_token", "client_token",
            "public_api_key", "test_api_key", "sort_key",
        ] {
            assert!(!is_secret_name(name), "{name}");
        }
    }

    #[test]
    fn dollar_values_need_a_variable_shape() {
        for value in [
            "$DB_PASSWORD", "${DB_PASSWORD}", "$(cat /run/secrets/db)", "$env:DB_PASSWORD", "$config['password']",
            "$this->password", "$1", "$2b$12$abcdefghijklmnopqrstuv", "$argon2id$v=19$m=65536", "%DB_PASSWORD%",
        ] {
            assert!(is_variable_reference(value), "{value}");
        }
        for value in [concat!("$k3J9xQ2m", "!Z8vB7nL4"), concat!("$9fQ2", "#mZ8vB7nL4pW6")] {
            assert!(!is_variable_reference(value), "{value}");
        }
    }

    #[test]
    fn angle_brackets_only_mark_named_slots() {
        assert!(is_placeholder_value("<your-password>"));
        assert!(is_placeholder_value("Bearer <token>"));
        assert!(!is_placeholder_value(concat!("k3J9xQ2m", ">Z8vB7nL4", "<pW6tR1yH5")));
    }

    #[test]
    fn secret_nouns_do_not_hide_a_random_body() {
        assert!(!is_placeholder_value(concat!("key-", "3ax6", "xnjp", "29jd", "6fds", "4gc3", "73sg", "vjxt", "eol0")));
        assert!(is_placeholder_value("my-secret-token"));
        assert!(is_placeholder_value("test-token-0001"));
    }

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
    fn secret_names() {
        for name in ["KEY", "newKey", "CHALLENGE_79_KEY", "encryptedKey", "secret", "x-api-key", "APIKey", "client_secret", "JWT_SECRET"] {
            assert!(is_secret_name(name), "{name}");
        }
        for name in ["monkey", "public_key", "cache_key", "NextToken", "ClientToken", "accessKeyId", "secretKeyRef", "token_type", "mockApiKey", "site_key", "result_key"] {
            assert!(!is_secret_name(name), "{name}");
        }
        assert_eq!(assigned_name("\"key\":\"abc\""), "key");
        assert_eq!(assigned_name("KEY = \"abc\""), "KEY");
        assert_eq!(assigned_name("'x-api-key' => 'abc'"), "x-api-key");
        assert!(is_public_value("pk_live_51Habc"));
    }

    #[test]
    fn identifier_phrases() {
        for value in [
            "Ipv6CidrBlockAssociations",
            "S3AccessPointAttachments",
            "ServerlessV2ScalingConfiguration",
            "listObjectsV2Result",
        ] {
            assert!(is_identifier_phrase(value), "{value}");
        }
        for value in [
            concat!("k3J9xQ2m", "Z8vB7nL4pW6tR1yH5"),
            concat!("q8Rz2LmW", "7vNc4KpX9tYb3HsJ"),
            "8fa2803c4b9d1e7f6a5b0c3d2e1f4a9b",
            concat!("mISydDlR", "V1jN6xqW5PVa6E0g8sYbP47LxMgqwhm8sXY="),
            "Qev2IdcApplications",
        ] {
            assert!(!is_identifier_phrase(value), "{value}");
        }
    }

    #[test]
    fn openssh_key_body_is_not_placeholder() {
        let body = concat!(
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW",
            "QyNTUxOQAAACBz9wQkR2c8nL5vXq3PjT7mY1hK0dWfU6aEoG4tJiZlrAAAAJgR7kpwEe5K"
        );
        assert!(is_placeholder_body(body));
        assert!(!is_placeholder_key_body(body));
        assert!(is_placeholder_key_body(&"A".repeat(64)));
        assert!(is_placeholder_key_body(&format!("MIIEpAIBAAKCAQEA{}", "A".repeat(40))));
        assert!(is_placeholder_key_body("MIIEpAIBAAKCAQEAexampleexampleexample"));
        assert!(is_placeholder_key_body("MIIEpAIBAAKCAQEA0000000000ZZZZZZZZZ"));
    }

    #[test]
    fn suppression() {
        assert!(has_suppression_marker("key = 'abc' # threatdeflect:ignore"));
        assert!(has_suppression_marker("token = x // gitleaks:allow"));
    }
}
