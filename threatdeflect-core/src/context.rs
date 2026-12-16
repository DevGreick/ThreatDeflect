use crate::types::FileContext;

pub fn classify_file_context(file_path: &str) -> FileContext {
    let normalized = format!("/{}", file_path.to_lowercase());
    let file_name = normalized.rsplit('/').next().unwrap_or(&normalized);

    const TEST_DIRS: &[&str] = &[
        "/tests/", "/test/", "/spec/", "/specs/", "/__tests__/", "/__mocks__/", "/testing/",
        "/fixtures/", "/fixture/", "/testdata/", "/test_data/", "/test-data/", "/mocks/", "/mock/",
        "/e2e/", "/cypress/", "/playwright/", "/integration_tests/", "/unit_tests/",
    ];
    const TEST_SUFFIXES: &[&str] = &[
        "_test.py", "_tests.py", "_test.go", "_test.rb", "_spec.rb", ".test.js", ".test.ts",
        ".test.jsx", ".test.tsx", ".spec.js", ".spec.ts", ".spec.jsx", ".spec.tsx", "test.java",
        "tests.java", "tests.cs", "test.cs", "test.kt", "tests.py",
    ];
    const TEST_SUPPORT_STEMS: &[&str] = &["testing", "testutil", "testutils", "testhelper", "testhelpers"];
    if TEST_DIRS.iter().any(|dir| normalized.contains(dir))
        || file_name.starts_with("test_")
        || file_name.starts_with("testing_")
        || file_name.starts_with("benchmark_")
        || TEST_SUPPORT_STEMS.contains(&file_name.split('.').next().unwrap_or(file_name))
        || file_name == "conftest.py"
        || TEST_SUFFIXES.iter().any(|suffix| file_name.ends_with(suffix))
    {
        return FileContext::Test;
    }

    const EXAMPLE_DIRS: &[&str] = &[
        "/examples/", "/example/", "/samples/", "/sample/", "/demo/", "/demos/", "/tutorial/",
        "/tutorials/", "/quickstart/", "/quickstarts/", "/playground/", "/sandbox/", "/_archived/",
    ];
    let stem = file_name.split('.').next().unwrap_or(file_name);
    if EXAMPLE_DIRS.iter().any(|dir| normalized.contains(dir))
        || ["example", "examples", "sample", "samples", "demo"]
            .iter()
            .any(|word| stem == *word || stem.starts_with(&format!("{}-", word)) || stem.starts_with(&format!("{}_", word)))
        || ["_example", "-example", "_sample", "-sample"].iter().any(|suffix| stem.ends_with(suffix))
    {
        return FileContext::Example;
    }

    if file_name.contains(".example")
        || file_name.contains(".sample")
        || file_name.contains(".template")
        || file_name.contains("skeleton")
    {
        return FileContext::Template;
    }

    if normalized.contains("/docs/")
        || normalized.contains("/doc/")
        || file_name.ends_with(".md")
        || file_name.ends_with(".rst")
        || file_name.ends_with(".txt")
        || file_name.ends_with(".adoc")
        || file_name.ends_with(".ipynb")
        || file_name == "readme"
        || normalized.starts_with("/docs/")
        || normalized.starts_with("/doc/")
    {
        return FileContext::Documentation;
    }

    FileContext::Production
}

pub fn is_likely_comment(line: &str, extension: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return true;
    }
    match extension {
        "py" | "pyw" | "sh" | "bash" | "zsh" | "ksh" | "fish" | "yaml" | "yml" | "toml" | "conf"
        | "dockerfile" | "rb" | "pl" | "ps1" | "psm1" | "r" | "tf" | "hcl" | "makefile" | "justfile"
        | "rakefile" | "vagrantfile" | "gemfile" | "procfile" => trimmed.starts_with('#'),
        "php" => {
            trimmed.starts_with("//")
                || trimmed.starts_with('*')
                || trimmed.starts_with("/*")
                || (trimmed.starts_with('#') && !trimmed.starts_with("#["))
        }
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "java" | "c" | "cc" | "cpp" | "h" | "hpp" | "rs"
        | "go" | "swift" | "kt" | "kts" | "cs" | "scala" | "dart" | "groovy" | "gradle" | "zig"
        | "jenkinsfile" => trimmed.starts_with("//") || trimmed.starts_with('*') || trimmed.starts_with("/*"),
        "sql" | "lua" => trimmed.starts_with("--"),
        "bat" | "cmd" => {
            let lower = trimmed.to_ascii_lowercase();
            lower.starts_with("rem ") || lower.starts_with("@rem ") || trimmed.starts_with("::")
        }
        _ => false,
    }
}

pub fn is_safe_context_for_suspicious_commands(file_path: &str, extension: &str) -> bool {
    let path_lower = file_path.to_lowercase();

    if [
        "json", "yaml", "yml", "toml", "xml", "html", "css", "scss", "less", "svg", "txt", "md",
        "csv", "sql", "lock",
    ]
    .contains(&extension)
    {
        return true;
    }

    if [
        "c", "cpp", "h", "hpp", "rs", "go", "java", "class", "o", "obj", "a", "lib", "dll", "so",
    ]
    .contains(&extension)
    {
        return true;
    }

    if path_lower.contains("/vendor/")
        || path_lower.contains("_vendored")
        || path_lower.contains("/includes/")
        || path_lower.contains("/debug")
        || path_lower.contains("/deps/")
        || path_lower.contains("/node_modules/")
    {
        return true;
    }

    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Script,
    CiConfig,
    DeployConfig,
    Compiled,
    Data,
}

const LOCKFILES: &[&str] = &[
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
    "cargo.lock", "poetry.lock", "pipfile.lock", "uv.lock", "pdm.lock", "go.sum", "composer.lock",
    "gemfile.lock", "mix.lock", "podfile.lock", "packages.lock.json", "gradle.lockfile",
    "flake.lock", "pubspec.lock", "deno.lock",
];

pub fn is_lockfile(file_name_lower: &str) -> bool {
    LOCKFILES.contains(&file_name_lower)
}

const SCRIPT_FILE_NAMES: &[&str] = &[
    "makefile", "gnumakefile", "vagrantfile", "procfile", "taskfile", "justfile", "rakefile", "package.json",
    "configure", "gradlew", "mvnw", "pkgbuild", "apkbuild", "install", "bootstrap", "setup", "entrypoint",
    ".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile", ".zshenv", ".envrc", "binding.gyp", "build.rs",
];

const SCRIPT_PATH_MARKERS: &[&str] = &["/.husky/", "/.git/hooks/", "/.githooks/", "/.git-hooks/"];

const SCRIPT_PATH_SUFFIXES: &[&str] =
    &["/.vscode/tasks.json", "/.devcontainer/devcontainer.json", "/.devcontainer.json"];

pub fn classify_file_kind(file_path: &str, file_name_lower: &str, extension: &str) -> FileKind {
    let path = format!("/{}", file_path.replace('\\', "/").to_ascii_lowercase());
    if SCRIPT_PATH_MARKERS.iter().any(|marker| path.contains(marker))
        || SCRIPT_PATH_SUFFIXES.iter().any(|suffix| path.ends_with(suffix))
    {
        return FileKind::Script;
    }
    if path.contains("/.github/workflows/")
        || path.contains("/.circleci/")
        || file_name_lower.starts_with(".gitlab-ci")
        || file_name_lower.starts_with("azure-pipelines")
        || file_name_lower.starts_with("bitbucket-pipelines")
        || file_name_lower == ".travis.yml"
        || file_name_lower.starts_with("cloudbuild")
        || file_name_lower == "jenkinsfile"
    {
        return FileKind::CiConfig;
    }
    if file_name_lower.starts_with("dockerfile")
        || file_name_lower.ends_with(".dockerfile")
        || file_name_lower.starts_with("containerfile")
        || matches!(extension, "yml" | "yaml" | "tf" | "hcl")
    {
        return FileKind::DeployConfig;
    }
    if SCRIPT_FILE_NAMES.contains(&file_name_lower) {
        return FileKind::Script;
    }
    match extension {
        "sh" | "bash" | "zsh" | "ksh" | "fish" | "ps1" | "psm1" | "bat" | "cmd" | "py" | "pyw"
        | "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "rb" | "pl" | "php" | "lua" | "r"
        | "groovy" | "gradle" | "kts" | "mk" | "cmake" | "service" | "gyp" | "gypi" | "desktop" => {
            FileKind::Script
        }
        "c" | "cc" | "cpp" | "h" | "hpp" | "rs" | "go" | "java" | "kt" | "scala" | "cs" | "swift"
        | "dart" | "zig" => FileKind::Compiled,
        _ => FileKind::Data,
    }
}

const TRUSTED_INSTALLERS: &[(&str, &str)] = &[
    ("astral.sh", "/"), ("sh.rustup.rs", ""), ("rustup.rs", "/"), ("get.docker.com", ""),
    ("get.helm.sh", ""), ("deb.nodesource.com", ""), ("rpm.nodesource.com", ""),
    ("install.python-poetry.org", ""), ("bun.sh", "/"), ("deno.land", "/"), ("get.pnpm.io", ""),
    ("sdk.cloud.google.com", ""), ("get.k3s.io", ""), ("pyenv.run", ""), ("get.volta.sh", ""),
    ("fnm.vercel.app", ""), ("tailscale.com", "/install.sh"), ("cli.doppler.com", ""),
    ("getcomposer.org", ""), ("get.sdkman.io", ""), ("ollama.com", "/install.sh"), ("starship.rs", "/"),
    ("dot.net", "/v1/dotnet-install"), ("dotnet.microsoft.com", "/download/dotnet/scripts"),
    ("packages.microsoft.com", ""), ("apt.releases.hashicorp.com", ""),
    ("install.determinate.systems", ""), ("nixos.org", "/nix/install"),
    ("raw.githubusercontent.com", "/nvm-sh/"), ("raw.githubusercontent.com", "/homebrew/"),
    ("raw.githubusercontent.com", "/ohmyzsh/"), ("raw.githubusercontent.com", "/helm/helm/"),
    ("raw.githubusercontent.com", "/creationix/nvm/"), ("get.rvm.io", ""), ("foundry.paradigm.xyz", ""),
    ("cli.github.com", "/packages"), ("download.docker.com", ""), ("repo.anaconda.com", ""),
    ("micro.mamba.pm", ""), ("pixi.sh", "/"), ("mise.run", ""), ("get.jenkins.io", ""),
    ("aka.ms", "/install-azd"), ("awscli.amazonaws.com", ""), ("yarnpkg.com", "/install.sh"),
    ("get.scoop.sh", ""), ("community.chocolatey.org", "/install.ps1"),
    ("chocolatey.org", "/install.ps1"), ("bootstrap.pypa.io", ""), ("get.acme.sh", ""),
    ("get.haskellstack.org", ""), ("fly.io", "/install.sh"),
    ("raw.githubusercontent.com", "/golangci/golangci-lint/"),
    ("raw.githubusercontent.com", "/aquasecurity/trivy/"),
    ("raw.githubusercontent.com", "/kubernetes-sigs/kustomize/"),
    ("raw.githubusercontent.com", "/k3d-io/k3d/"), ("raw.githubusercontent.com", "/rust-lang/rustup/"),
    ("raw.githubusercontent.com", "/pyenv/pyenv-installer/"),
    ("raw.githubusercontent.com", "/astral-sh/"),
    ("raw.githubusercontent.com", "/docker/docker-install/"),
];

const SUSPICIOUS_HOSTS: &[&str] = &[
    "pastebin.com", "paste.ee", "hastebin.com", "ghostbin.co", "rentry.co", "rentry.org",
    "dpaste.org", "dpaste.com", "controlc.com", "transfer.sh", "temp.sh", "0x0.st", "file.io",
    "gofile.io", "anonfiles.com", "catbox.moe", "litterbox.catbox.moe", "termbin.com", "ix.io",
    "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "serveo.net", "localtunnel.me",
    "loca.lt", "pinggy.link", "bore.pub", "localhost.run", "bit.ly", "tinyurl.com", "is.gd",
    "cutt.ly", "rebrand.ly", "t.ly", "shorturl.at", "rb.gy", "cdn.discordapp.com",
    "media.discordapp.net", "duckdns.org", "ddns.net", "hopto.org", "no-ip.org", "zapto.org",
    "sytes.net", "webhook.site", "requestbin.net", "pipedream.net", "interact.sh",
    "oast.fun", "oast.me", "burpcollaborator.net",
];
const SUSPICIOUS_TLDS: &[&str] = &[
    "tk", "ml", "ga", "cf", "gq", "top", "zip", "mov", "click", "cam", "rest", "icu", "buzz",
    "monster", "sbs", "cfd", "bond", "quest", "lol",
];

pub fn url_host(url: &str) -> &str {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let without_user = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    without_user.split(':').next().unwrap_or("")
}

pub fn is_ip_host(host: &str) -> bool {
    !host.is_empty() && (host.bytes().all(|b| b.is_ascii_digit() || b == b'.') || host.starts_with('['))
}

pub fn is_suspicious_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if is_ip_host(&lower) {
        return true;
    }
    if SUSPICIOUS_HOSTS
        .iter()
        .any(|h| lower == *h || lower.ends_with(&format!(".{}", h)))
    {
        return true;
    }
    match lower.rsplit_once('.') {
        Some((_, tld)) => SUSPICIOUS_TLDS.contains(&tld),
        None => false,
    }
}

pub fn is_private_network_host(host: &str) -> bool {
    let lower = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if let Ok(ip) = lower.parse::<std::net::Ipv4Addr>() {
        return ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified();
    }
    if let Ok(ip) = lower.parse::<std::net::Ipv6Addr>() {
        return ip.is_loopback() || ip.is_unspecified() || ip.is_unique_local() || ip.is_unicast_link_local();
    }
    !lower.is_empty()
        && (!lower.contains('.')
            || lower == "localhost"
            || lower.ends_with(".local")
            || lower.ends_with(".test")
            || lower.ends_with(".example")
            || PRIVATE_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix)))
}

fn path_has_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() || prefix == "/" {
        return true;
    }
    match path.strip_prefix(prefix) {
        Some(rest) => prefix.ends_with('/') || rest.is_empty() || rest.starts_with(['/', '.']),
        None => false,
    }
}

pub fn is_trusted_installer_url(url: &str) -> bool {
    let cleaned = url
        .trim()
        .trim_end_matches(['.', ',', ';', ')', ']', '}', '`', '"', '\'']);
    if cleaned.contains(['\\', ' ', '\t']) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(cleaned) else {
        return false;
    };
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
    {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    let path = parsed.path().to_ascii_lowercase();
    TRUSTED_INSTALLERS
        .iter()
        .any(|(trusted_host, prefix)| host == *trusted_host && path_has_prefix(&path, prefix))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommentSyntax {
    CFamily,
    Python,
    LineOnly,
}

#[derive(Clone, Copy)]
struct PythonString {
    quote: u8,
    docstring: bool,
}

pub struct BlockCommentTracker {
    extension: String,
    syntax: CommentSyntax,
    line_comments: bool,
    hash_comments: bool,
    backtick_strings: bool,
    in_block: bool,
    in_template: bool,
    python_string: Option<PythonString>,
    depth: usize,
    continued: bool,
    lines_seen: usize,
    opened_at: Option<usize>,
}

fn find_unescaped(bytes: &[u8], from: usize, target: u8) -> Option<usize> {
    let mut index = from;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'\\' {
            index += 2;
            continue;
        }
        if byte == target {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn is_triple_quote(bytes: &[u8], at: usize, quote: u8) -> bool {
    bytes.get(at) == Some(&quote) && bytes.get(at + 1) == Some(&quote) && bytes.get(at + 2) == Some(&quote)
}

fn find_triple_quote(bytes: &[u8], from: usize, quote: u8) -> Option<usize> {
    let mut index = from;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'\\' {
            index += 2;
            continue;
        }
        if is_triple_quote(bytes, index, quote) {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn python_string_start(bytes: &[u8], at: usize) -> Option<usize> {
    let mut index = at;
    while index < at + 2 {
        match bytes.get(index) {
            Some(b'r' | b'R' | b'b' | b'B' | b'u' | b'U' | b'f' | b'F') => index += 1,
            _ => break,
        }
    }
    match bytes.get(index) {
        Some(b'"' | b'\'') => Some(index),
        _ => None,
    }
}

fn starts_python_statement(line: &str) -> bool {
    ["def ", "class ", "async def ", "import ", "from ", "@", "if __name__"]
        .iter()
        .any(|keyword| line.starts_with(keyword))
}

impl BlockCommentTracker {
    pub fn new(extension: &str) -> Self {
        let syntax = match extension {
            "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "java" | "c" | "cc" | "cpp" | "h" | "hpp"
            | "rs" | "go" | "php" | "swift" | "kt" | "kts" | "cs" | "scala" | "dart" | "groovy"
            | "gradle" | "zig" | "css" => CommentSyntax::CFamily,
            "py" | "pyw" => CommentSyntax::Python,
            _ => CommentSyntax::LineOnly,
        };
        BlockCommentTracker {
            extension: extension.to_string(),
            syntax,
            line_comments: extension != "css",
            hash_comments: extension == "php",
            backtick_strings: matches!(extension, "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "go"),
            in_block: false,
            in_template: false,
            python_string: None,
            depth: 0,
            continued: false,
            lines_seen: 0,
            opened_at: None,
        }
    }

    pub fn update(&mut self, line: &str) -> bool {
        let index = self.lines_seen;
        self.lines_seen += 1;
        match self.syntax {
            CommentSyntax::CFamily => self.update_c_family(line, index),
            CommentSyntax::Python => self.update_python(line, index),
            CommentSyntax::LineOnly => is_likely_comment(line, &self.extension),
        }
    }

    pub fn open_since(&self) -> Option<usize> {
        self.opened_at
    }

    fn update_c_family(&mut self, line: &str, index: usize) -> bool {
        let bytes = line.as_bytes();
        let mut position = 0;
        let mut has_code = false;
        while let Some(&byte) = bytes.get(position) {
            if self.in_block {
                match line.get(position..).and_then(|rest| rest.find("*/")) {
                    Some(offset) => {
                        self.in_block = false;
                        self.opened_at = None;
                        position += offset + 2;
                    }
                    None => break,
                }
                continue;
            }
            if self.in_template {
                has_code = true;
                match find_unescaped(bytes, position, b'`') {
                    Some(end) => {
                        self.in_template = false;
                        position = end + 1;
                    }
                    None => break,
                }
                continue;
            }
            if byte.is_ascii_whitespace() {
                position += 1;
                continue;
            }
            let next = bytes.get(position + 1).copied();
            if byte == b'/' && next == Some(b'/') && self.line_comments {
                break;
            }
            if byte == b'#' && self.hash_comments && next != Some(b'[') {
                break;
            }
            let escaped = position > 0 && bytes.get(position - 1) == Some(&b'\\');
            if byte == b'/' && next == Some(b'*') && !escaped {
                self.in_block = true;
                self.opened_at = Some(index);
                position += 2;
                continue;
            }
            has_code = true;
            if byte == b'"' || byte == b'\'' {
                position = find_unescaped(bytes, position + 1, byte).map_or(bytes.len(), |end| end + 1);
                continue;
            }
            if byte == b'`' && self.backtick_strings {
                match find_unescaped(bytes, position + 1, b'`') {
                    Some(end) => position = end + 1,
                    None => {
                        self.in_template = true;
                        position = bytes.len();
                    }
                }
                continue;
            }
            position += 1;
        }
        !has_code
    }

    fn update_python(&mut self, line: &str, index: usize) -> bool {
        let bytes = line.as_bytes();
        let mut position = 0;
        let mut has_code = false;
        if let Some(open) = self.python_string {
            match find_triple_quote(bytes, 0, open.quote) {
                Some(end) => {
                    self.python_string = None;
                    if open.docstring {
                        self.opened_at = None;
                    } else {
                        has_code = true;
                    }
                    position = end + 3;
                }
                None => return open.docstring,
            }
        } else if starts_python_statement(line) {
            self.depth = 0;
            self.continued = false;
        }
        let mut first_token = position == 0;
        while let Some(&byte) = bytes.get(position) {
            if byte.is_ascii_whitespace() {
                position += 1;
                continue;
            }
            if byte == b'#' {
                break;
            }
            if let Some(quote_at) = python_string_start(bytes, position) {
                let quote = bytes.get(quote_at).copied().unwrap_or(b'"');
                if is_triple_quote(bytes, quote_at, quote) {
                    let docstring = first_token && self.depth == 0 && !self.continued;
                    match find_triple_quote(bytes, quote_at + 3, quote) {
                        Some(end) => {
                            if !docstring {
                                has_code = true;
                            }
                            position = end + 3;
                        }
                        None => {
                            self.python_string = Some(PythonString { quote, docstring });
                            if docstring {
                                self.opened_at = Some(index);
                            } else {
                                has_code = true;
                            }
                            position = bytes.len();
                        }
                    }
                } else {
                    has_code = true;
                    position = find_unescaped(bytes, quote_at + 1, quote).map_or(bytes.len(), |end| end + 1);
                }
                first_token = false;
                continue;
            }
            has_code = true;
            first_token = false;
            match byte {
                b'(' | b'[' | b'{' => self.depth += 1,
                b')' | b']' | b'}' => self.depth = self.depth.saturating_sub(1),
                _ => {}
            }
            position += 1;
        }
        self.continued = has_code && line.trim_end().ends_with('\\');
        !has_code
    }
}

const PRIVATE_SUFFIXES: &[&str] = &[
    ".localhost", ".invalid", ".internal", ".lan", ".corp", ".home.arpa", ".intranet",
    ".example.com", ".example.org", ".example.net", ".svc", ".cluster.local",
];

pub fn strip_userinfo(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let (authority, tail) = rest.split_at(authority_end);
            let host = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
            format!("{}://{}{}", scheme, host, tail)
        }
        None => url.to_string(),
    }
}

pub fn is_plain_http(url: &str) -> bool {
    url.get(..7).is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
}

pub fn sanitize_ioc(url_str: &str) -> String {
    let trimmed = url_str.trim_end_matches(['.', ',', ';', ')', ']', '}', '`']);
    let without_suffix = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    match without_suffix.split_once("://") {
        Some((scheme, rest)) => {
            let authority_end = rest.find('/').unwrap_or(rest.len());
            let (authority, path) = rest.split_at(authority_end);
            let host = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
            format!("{}://{}{}", scheme, host, path)
        }
        None => without_suffix.to_string(),
    }
}

const CREDENTIAL_URL_MARKERS: &[&str] = &[
    "discord.com/api/webhooks", "discordapp.com/api/webhooks", "hooks.slack.com/",
    "api.telegram.org/bot", "webhook.office.com", "outlook.office.com/webhook", "hooks.zapier.com",
    "chat.googleapis.com/v1/spaces", "maker.ifttt.com/trigger",
];

pub fn is_public_ioc(url_str: &str) -> bool {
    let lower = url_str.to_ascii_lowercase();
    if CREDENTIAL_URL_MARKERS.iter().any(|marker| lower.contains(marker)) {
        return false;
    }
    if let Ok(parsed) = url::Url::parse(url_str) {
        return match parsed.host() {
            Some(url::Host::Domain(domain)) => !is_non_public_domain(&domain.to_lowercase()),
            Some(url::Host::Ipv4(ip)) => {
                !(ip.is_private()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_broadcast()
                    || ip.is_documentation()
                    || ip.is_unspecified())
            }
            Some(url::Host::Ipv6(ip)) => {
                !(ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_unique_local()
                    || ip.is_unicast_link_local())
            }
            None => false,
        };
    }
    false
}

fn is_non_public_domain(d: &str) -> bool {
    !d.contains('.')
        || PRIVATE_SUFFIXES.iter().any(|suffix| d.ends_with(suffix))
        || d == "localhost"
        || d == "example.com"
        || d.ends_with(".local")
        || d.ends_with(".test")
        || d.ends_with(".example")
        || d == "www.w3.org"
        || d == "schemas.microsoft.com"
        || d == "json-schema.org"
        || d == "bugs.python.org"
        || d == "github.com"
        || d == "gitlab.com"
        || d.ends_with(".github.io")
        || d.ends_with(".githubusercontent.com")
        || d.ends_with(".vercel.app")
        || d.ends_with(".netlify.app")
        || d.ends_with(".herokuapp.com")
        || d.ends_with(".render.com")
        || d.ends_with(".railway.app")
        || d.ends_with(".fly.dev")
        || d.ends_with(".supabase.co")
        || d.ends_with(".firebaseapp.com")
        || d.ends_with(".web.app")
        || d.ends_with(".azurewebsites.net")
        || d.ends_with(".cloudfront.net")
        || d == "registry.npmjs.org"
        || d == "pypi.org"
        || d == "crates.io"
        || d == "rubygems.org"
        || d == "packagist.org"
        || d == "docs.rs"
        || d == "readthedocs.org"
        || d.ends_with(".readthedocs.io")
        || d == "stackoverflow.com"
        || d == "mozilla.org"
        || d.ends_with(".mozilla.org")
        || d == "creativecommons.org"
        || d == "opensource.org"
        || d.ends_with(".apache.org")
        || d == "golang.org"
        || d == "pkg.go.dev"
        || d == "cve.mitre.org"
        || d == "nvd.nist.gov"
}

#[cfg(test)]
mod tests {

    #[test]
    fn test_credential_urls_never_become_iocs() {
        assert!(!is_public_ioc("https://discord.com/api/webhooks/123456789012345678/abcDEF"));
        assert!(!is_public_ioc("https://hooks.slack.com/services/T000/B000/XXXX"));
        assert!(!is_public_ioc("https://api.telegram.org/bot123:ABC/sendMessage"));
    }


    #[test]
    fn test_example_file_names() {
        assert_eq!(classify_file_context("data/iam/examples-1.json"), FileContext::Example);
        assert_eq!(classify_file_context("config/settings_example.py"), FileContext::Example);
        assert_eq!(classify_file_context("src/sample.env"), FileContext::Example);
        assert_eq!(classify_file_context("src/counterexample.py"), FileContext::Production);
    }


    #[test]
    fn test_sanitize_ioc_drops_query_and_credentials() {
        assert_eq!(
            sanitize_ioc("https://u:p@api.evil-host.net/v1/data?token=abc123#frag"),
            "https://api.evil-host.net/v1/data"
        );
        assert!(!is_public_ioc("http://backend/api"));
        assert!(!is_public_ioc("http://db.internal/x"));
        assert!(is_public_ioc("https://update-check.top/a.sh"));
    }


    #[test]
    fn test_suspicious_hosts() {
        assert!(is_suspicious_host("203.0.113.9"));
        assert!(is_suspicious_host("abc.trycloudflare.com"));
        assert!(is_suspicious_host("pastebin.com"));
        assert!(is_suspicious_host("update-check.top"));
        assert!(!is_suspicious_host("raw.githubusercontent.com"));
        assert!(!is_suspicious_host("install.goreleaser.com"));
        assert_eq!(url_host("https://user:pw@evil.tk:8080/x.sh"), "evil.tk");
    }

    use super::*;

    #[test]
    fn test_production_context() {
        assert_eq!(classify_file_context("src/main.py"), FileContext::Production);
    }

    #[test]
    fn test_test_context() {
        assert_eq!(classify_file_context("tests/test_auth.py"), FileContext::Test);
        assert_eq!(classify_file_context("src/auth.test.js"), FileContext::Test);
        assert_eq!(classify_file_context("src/transformers/testing_utils.py"), FileContext::Test);
        assert_eq!(classify_file_context("internal/testutil.go"), FileContext::Test);
        assert_eq!(classify_file_context("src/flask/testing.py"), FileContext::Test);
        assert_eq!(classify_file_context("src/billing/settings.py"), FileContext::Production);
    }

    #[test]
    fn test_example_context() {
        assert_eq!(classify_file_context("examples/demo.py"), FileContext::Example);
    }

    #[test]
    fn test_doc_context() {
        assert_eq!(classify_file_context("docs/setup.md"), FileContext::Documentation);
    }

    #[test]
    fn test_template_context() {
        assert_eq!(classify_file_context("config.example.yaml"), FileContext::Template);
    }

    #[test]
    fn test_public_ioc_private_ip() {
        assert!(!is_public_ioc("http://192.168.1.1/admin"));
        assert!(!is_public_ioc("http://localhost:8080"));
        assert!(!is_public_ioc("http://0.0.0.0:8000/health"));
        assert!(!is_public_ioc("http://[::]:8080/"));
        assert!(!is_public_ioc("http://[fd12:3456:789a::1]/api"));
        assert!(!is_public_ioc("http://[fe80::1]/"));
        assert!(is_public_ioc("http://[2a03:2880:f12f:83:face:b00c::25de]/x"));
    }

    #[test]
    fn test_public_ioc_real() {
        assert!(is_public_ioc("http://payload-drop.top/payload"));
        assert!(!is_public_ioc("http://malware.example.org/payload"));
    }

    #[test]
    fn test_comment_detection() {
        assert!(is_likely_comment("# this is a comment", "py"));
        assert!(is_likely_comment("// this is a comment", "js"));
        assert!(!is_likely_comment("api_key = 'abc'", "py"));
    }
}
