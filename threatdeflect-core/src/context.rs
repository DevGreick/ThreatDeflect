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
        "py" | "sh" | "yaml" | "yml" | "toml" | "conf" | "dockerfile" | "rb" | "pl" => {
            trimmed.starts_with('#')
        }
        "js" | "ts" | "java" | "c" | "cpp" | "h" | "hpp" | "rs" | "go" | "php" | "swift" => {
            trimmed.starts_with("//") || trimmed.starts_with('*') || trimmed.starts_with("/*")
        }
        "sql" => trimmed.starts_with("--"),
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

pub fn classify_file_kind(file_path: &str, file_name_lower: &str, extension: &str) -> FileKind {
    let path = format!("/{}", file_path.to_ascii_lowercase());
    if path.contains("/vendor/")
        || path.contains("_vendored")
        || path.contains("/node_modules/")
        || path.contains("/deps/")
        || path.contains("/third_party/")
        || path.contains("/includes/")
    {
        return FileKind::Data;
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
    if matches!(
        file_name_lower,
        "makefile" | "vagrantfile" | "procfile" | "taskfile" | "justfile" | "rakefile" | "package.json"
    ) {
        return FileKind::Script;
    }
    match extension {
        "sh" | "bash" | "zsh" | "ksh" | "fish" | "ps1" | "psm1" | "bat" | "cmd" | "py" | "pyw"
        | "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "rb" | "pl" | "php" | "lua" | "r"
        | "groovy" | "gradle" | "kts" => FileKind::Script,
        "c" | "cc" | "cpp" | "h" | "hpp" | "rs" | "go" | "java" | "kt" | "scala" | "cs" | "swift"
        | "dart" | "zig" => FileKind::Compiled,
        _ => FileKind::Data,
    }
}

const TRUSTED_INSTALLERS: &[&str] = &[
    "astral.sh/", "sh.rustup.rs", "rustup.rs/", "get.docker.com", "get.helm.sh",
    "deb.nodesource.com", "rpm.nodesource.com", "install.python-poetry.org", "bun.sh/",
    "deno.land/", "get.pnpm.io", "sdk.cloud.google.com", "get.k3s.io", "pyenv.run",
    "get.volta.sh", "fnm.vercel.app", "tailscale.com/install.sh", "cli.doppler.com",
    "getcomposer.org", "get.sdkman.io", "ollama.com/install.sh", "starship.rs/",
    "dot.net/v1/dotnet-install", "dotnet.microsoft.com/download/dotnet/scripts",
    "packages.microsoft.com", "apt.releases.hashicorp.com", "install.determinate.systems",
    "nixos.org/nix/install", "raw.githubusercontent.com/nvm-sh/", "raw.githubusercontent.com/homebrew/",
    "raw.githubusercontent.com/ohmyzsh/", "raw.githubusercontent.com/helm/helm/",
    "raw.githubusercontent.com/creationix/nvm/", "get.rvm.io", "foundry.paradigm.xyz",
    "cli.github.com/packages", "download.docker.com", "repo.anaconda.com", "micro.mamba.pm",
    "pixi.sh/", "mise.run", "get.jenkins.io", "aka.ms/install-azd", "awscli.amazonaws.com",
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

pub fn is_trusted_installer_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    if !lower.starts_with("https://") {
        return false;
    }
    let rest = &lower[8..];
    TRUSTED_INSTALLERS.iter().any(|trusted| rest.starts_with(trusted))
}

pub(crate) enum BlockCommentLang {
    CFamily,
    Python,
    None,
}

pub struct BlockCommentTracker {
    in_block: bool,
    lang_type: BlockCommentLang,
}

impl BlockCommentTracker {
    pub fn new(extension: &str) -> Self {
        let lang_type = match extension {
            "js" | "ts" | "java" | "c" | "cpp" | "h" | "hpp" | "rs" | "go" | "php" | "swift"
            | "css" => BlockCommentLang::CFamily,
            "py" => BlockCommentLang::Python,
            _ => BlockCommentLang::None,
        };
        BlockCommentTracker {
            in_block: false,
            lang_type,
        }
    }

    pub fn update(&mut self, line: &str) -> bool {
        let trimmed = line.trim();
        match self.lang_type {
            BlockCommentLang::CFamily => {
                if self.in_block {
                    if trimmed.contains("*/") {
                        self.in_block = false;
                    }
                    return true;
                }
                if trimmed.contains("/*") && !trimmed.contains("*/") {
                    self.in_block = true;
                    return true;
                }
                false
            }
            BlockCommentLang::Python => {
                if trimmed.starts_with("\"\"\"") || trimmed.starts_with("'''") {
                    let quote = if trimmed.starts_with("\"\"\"") {
                        "\"\"\""
                    } else {
                        "'''"
                    };
                    if self.in_block {
                        self.in_block = false;
                        return true;
                    }
                    let rest = &trimmed[3..];
                    if !rest.contains(quote) {
                        self.in_block = true;
                        return true;
                    }
                    return true;
                }
                self.in_block
            }
            BlockCommentLang::None => false,
        }
    }
}

const PRIVATE_SUFFIXES: &[&str] = &[
    ".localhost", ".invalid", ".internal", ".lan", ".corp", ".home.arpa", ".intranet",
    ".example.com", ".example.org", ".example.net", ".svc", ".cluster.local",
];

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
