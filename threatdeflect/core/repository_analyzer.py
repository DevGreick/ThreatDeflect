import base64
import codecs
import fnmatch
import hashlib
import json
import logging
import os
import posixpath
import re
import stat
from collections import defaultdict
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import yaml

from threatdeflect.api.api_client import ApiClient
from threatdeflect.core.cancellation import (
    CancelCheck,
    cancellable_executor,
    iter_completed,
    raise_if_cancelled,
    run_cancellable,
)
from threatdeflect.core.prompt_builder import UNTRUSTED_RULE, untrusted_field
from threatdeflect.utils.utils import resource_path

try:
    from threatdeflect_rs import RustAnalyzer, file_context, is_secret_like, is_trusted_installer, walk_files
except ImportError as e:
    logging.critical(f"Falha ao importar threatdeflect_rs: {e}")
    raise

ENGINE_VERSION = "precision-4"
IGNORE_FILE_NAME = ".threatdeflectignore"
LOCAL_MAX_FILE_SIZE = 1_048_576
KEY_SNIFF_MAX_SIZE = 65_536
PRIVATE_KEY_MARKER = b"PRIVATE KEY-----"
CONTAINER_BUILD_FILES = ("dockerfile", "containerfile")
LOCAL_OPEN_FLAGS = (
    os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
)
LOCAL_READ_CHUNK = 65_536
MAX_REPO_IGNORE_GLOBS = 200
OFFLINE_NOTE = "Modo offline: dependências e URLs não foram consultadas no OSV, VirusTotal e URLhaus."

SUSPICIOUS_RULE_WORDS = re.compile(
    r"(?i)\b(?:command|execution|c2|loading|injection|hook|mount|deserialization)\b"
)
RISK_SEVERITY_BASE: Dict[str, int] = {"CRITICAL": 85, "HIGH": 65, "MEDIUM": 40, "LOW": 12}
RISK_SEVERITY_CEILING: Dict[str, int] = {"CRITICAL": 100, "HIGH": 90, "MEDIUM": 70, "LOW": 40}
EXACT_VERSION = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+.][0-9A-Za-z.+-]+)?$")
VERSION_NUMBER = re.compile(r"\d+(?:\.\d+)*(?:[-+.][0-9A-Za-z.+-]+)?")
REQUIREMENT_EXTRAS = re.compile(r"\[[^\]\[]*\]")
REQUIREMENT_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(.*)$")
REQUIREMENT_PIN = re.compile(r"^===?\s*([0-9A-Za-z][0-9A-Za-z.!+_-]*)$")
YARN_VERSION = re.compile(r'^version:?\s+"?([^"\s]+)"?$')
SIGNAL_TYPES = frozenset({"High Entropy String", "Suspicious JS Keyword"})
STRONG_EXECUTION_TYPES = frozenset({
    "Remote Code Loading", "Encoded Payload Execution", "Obfuscated JavaScript", "Remote Script Execution",
    "LOLBin Remote Execution", "PowerShell Encoded",
})
HIDDEN_IOC_TYPES = frozenset({
    "Hidden IOC (Base64)", "Hidden IOC (Hex)", "Hidden IOC (URL Encoded)", "Hidden IOC (Char Array)",
})
REVEALABLE_TYPES = frozenset({
    "Remote Script Execution", "Suspicious Command", "PowerShell Encoded", "Cloud Metadata SSRF",
    "Crypto Mining", "JNDI Injection", "Encoded Payload Execution", "Docker Socket Mount",
    "NPM Dangerous Hook", "SSH Key Injection", "Crontab Injection", "Sensitive File Access",
    "Tunnel Service URL", "Unsafe Deserialization", "Remote Code Loading", "Paste Service C2",
    "Trojan Source", "Invisible Whitespace", "Obfuscated JavaScript", "Suspicious JS Keyword",
    "LOLBin Remote Execution", "Credential Exfiltration",
    "Hidden IOC (Base64)", "Hidden IOC (Hex)", "Hidden IOC (Char Array)",
})

INSTALL_HOOKS = frozenset({
    "preinstall", "install", "postinstall", "prepare", "prepublish", "preuninstall", "postuninstall",
})
HOOK_PAYLOAD_PATTERN = re.compile(
    r"(?i)\b(curl|wget|invoke-webrequest|iwr|invoke-expression|iex|certutil|bitsadmin|nc|ncat)\b"
    r"|node\s+-e\b|\beval\b|base64|powershell|https?://|\|\s*(?:ba|z)?sh\b|/dev/tcp/"
)
DOWNLOADER_WORD = re.compile(r"(?i)\b(curl|wget|fetch)\b")
PIPED_SHELL = re.compile(r"(?i)\s*(?:sudo\s+)?(sh|bash|zsh|node|python[23]?)\b")
URL_PATTERN = re.compile(r"https?://[^\s'\"|;)]+")
LOCAL_HOOK_SCRIPT = re.compile(
    r"\b(?:node|sh|bash|python3?|ruby|perl)\s+(?:-\S+\s+){0,8}([\w./-]+\.(?:js|cjs|mjs|sh|py|rb|pl))\b"
)
MAX_HOOK_COMMAND = 8192
HOOK_SEGMENT_SPLIT = re.compile(r"\s*(?:;|&&|\|\||\n)\s*")
HOOK_COMMENT = re.compile(r"(?:^|\s)#.*$")
HOOK_REVIEW_CONFIDENCE = 0.5
HOOK_ESCALATED_CONFIDENCE = 0.85
AI_NOT_CONFIGURED_NOTE = "(sem IA local configurada)"
AI_NOT_USED_NOTE = "(a IA local não participou desta análise)"

TEMPLATE_ENV_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults", ".test", ".tpl", ".ci", ".testing")
SECRET_KEY_NAME = re.compile(
    r"(?i)(secret|token|passw|pwd|api_?key|apikey|private_?key|credential|access_?key|client_?secret|"
    r"\bdsn\b|database_url|connection_?string|auth_?key|signing_?key|encryption_?key)"
)
NON_SECRET_KEY_NAME = re.compile(r"(?i)(_file$|_path$|_url_template|_length$|_ttl$|_expir|_timeout$|_name$|_header$|_field$|_param$|_env$)")
CONFIG_LINE = re.compile(r"^\s*(?:-\s+)?(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]*)\s*[=:]\s*(.+)$")
I18N_HINTS = ("messages", "/i18n/", "/locale", "/lang/", "translation", "strings")
YAML_DOCUMENT_SPLIT = re.compile(r"(?m)^---(?:[ \t][^\n]*)?$")
K8S_SECRET_KIND = re.compile(r"(?m)^[ \t]*(?:-[ \t]+)?kind:[ \t]*[\"']?Secret[\"']?[ \t]*$")
K8S_DATA_HEADER = re.compile(r"^(\s*)(?:-\s+)?(data|stringData):\s*$")
K8S_DATA_ENTRY = re.compile(r"^(\s+)([A-Za-z0-9_.\-]+):\s*[\"']?([^\"'\s#]+)[\"']?\s*$")
CONFIG_YAML_PREFIXES = (
    "application", "database", "secrets", "docker-compose", "compose", "values", "settings", "credentials",
)

CREDENTIAL_FILE_PATTERNS: Dict[str, re.Pattern] = {
    ".git-credentials": re.compile(r"(?<!\S)https?://[^:\s/]+:([^@\s]+)@"),
    ".netrc": re.compile(r"(?i)\bpassword\s+(\S+)"),
    "_netrc": re.compile(r"(?i)\bpassword\s+(\S+)"),
    ".pgpass": re.compile(r"(?m)^[^:#\s]+:[^:\s]*:[^:\s]*:[^:\s]+:(\S+)$"),
    ".htpasswd": re.compile(r"(?m)^[^:\s]+:((?:\$apr1\$|\$2[aby]\$|\{SHA\}|\$5\$|\$6\$)\S+)"),
    ".npmrc": re.compile(r"(?i)(?:_authToken|_password|_auth)\s*=\s*(\S+)"),
    ".pypirc": re.compile(r"(?im)^[ \t]*password[ \t]*[=:][ \t]*(\S+)"),
    ".s3cfg": re.compile(r"(?i)secret_key\s*=\s*(\S+)"),
    ".boto": re.compile(r"(?i)aws_secret_access_key\s*=\s*(\S+)"),
    "credentials": re.compile(r"(?i)aws_secret_access_key\s*=\s*(\S+)"),
    "kubeconfig": re.compile(r"(?im)^[ \t]*(?:-[ \t]+)?(?:token|client-key-data|password)[ \t]*:[ \t]*(\S+)"),
    "kube_config": re.compile(r"(?im)^[ \t]*(?:-[ \t]+)?(?:token|client-key-data|password)[ \t]*:[ \t]*(\S+)"),
    "kubeconfig.yaml": re.compile(r"(?im)^[ \t]*(?:-[ \t]+)?(?:token|client-key-data|password)[ \t]*:[ \t]*(\S+)"),
    "master.key": re.compile(r"^([a-f0-9]{32})\s*$"),
}
ALWAYS_SENSITIVE_FILES = {
    ".bash_history": "MEDIUM", ".zsh_history": "MEDIUM", ".mysql_history": "MEDIUM",
    ".psql_history": "MEDIUM", ".python_history": "MEDIUM", ".node_repl_history": "MEDIUM",
    ".irb_history": "MEDIUM", "terraform.tfstate": "HIGH", "terraform.tfstate.backup": "HIGH",
}

LONG_TOKEN = re.compile(r"(?<![A-Za-z0-9+/=_\-.])[A-Za-z0-9+/=_\-.]{12,}+(?!…)")
TOKEN_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-."
CONTEXT_WINDOW = 2000
CONTEXT_MARGIN = 240
READ_BATCH_SIZE = 64
BINARY_SAMPLE_SIZE = 8192
NOTE_NAME_LIMIT = 3
IGNORED_BY_DEFAULT = "default"
IGNORED_AS_DEPENDENCY = "dependency"
IGNORED_BY_FORMAT = "format"
DEPENDENCY_CACHE_DIRS = frozenset({
    "/node_modules/", "/bower_components/", "/jspm_packages/", "/web_modules/", "/lib/site-packages/",
    "/lib64/site-packages/", "/site-packages/", "/dist-packages/", "/__pycache__/", "/.pytest_cache/",
    "/.mypy_cache/", "/.ruff_cache/", "/.tox/", "/.eggs/", "/.git/", "/.svn/", "/.hg/", "/.bzr/",
    "/.gradle/", "/.m2/", "/ios/pods/", "/.terraform/", "/.venv/", "/venv/", "/virtualenv/",
})
SCRIPT_FILE_NAMES = frozenset({
    "configure", "gradlew", "mvnw", "pkgbuild", "apkbuild", "install", "bootstrap", "setup", "entrypoint",
    ".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile", ".zshenv", "gnumakefile", "binding.gyp",
})
SCRIPT_PATH_MARKERS = ("/.husky/", "/.git/hooks/", "/.githooks/", "/.git-hooks/")
UNSAFE_NOTE_CHARS = re.compile(r"[^\w./ @+\-]")
PEM_HEADER = re.compile(r"-----BEGIN [A-Z ]+-----")
KNOWN_TOKEN = re.compile(
    r"\b(?:gh[pousr]_|github_pat_|glpat-|xox[baprs]-|[sr]k_live_|sk-|AKIA|ASIA|AIza|npm_|pypi-|hf_|SG\.)"
    r"[A-Za-z0-9_\-.]{8,}"
)
ASSIGNED_VALUE = re.compile(
    r"""(?:=>|:=|[:=])\s*(?:"([^"]{4,})"|'([^']{4,})'|`([^`]{4,})`|["'`]?([^"'`\s,;]{4,}))"""
)
URL_PASSWORD = re.compile(r"://[^:/\s@]*:([^@\s/]{4,})@")


def read_local_file(path: str, max_size: int = LOCAL_MAX_FILE_SIZE) -> Optional[bytes]:
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        descriptor = os.open(path, LOCAL_OPEN_FLAGS)
    except (OSError, ValueError):
        return None
    chunks: List[bytes] = []
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > max_size:
            return None
        remaining = max_size + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(remaining, LOCAL_READ_CHUNK))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError:
        return None
    finally:
        os.close(descriptor)
    data = b"".join(chunks)
    return data if len(data) <= max_size else None


def decode_source(raw: bytes) -> Optional[str]:
    if raw.startswith(codecs.BOM_UTF8):
        return raw[len(codecs.BOM_UTF8):].decode("utf-8", errors="replace")
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16", errors="replace")
    sample = raw[:BINARY_SAMPLE_SIZE]
    nul_count = sample.count(0)
    if not nul_count:
        return raw.decode("utf-8", errors="replace")
    if nul_count * 4 >= len(sample):
        even, odd = sample[0::2].count(0), sample[1::2].count(0)
        if odd * 5 >= nul_count * 4 and even * 20 <= nul_count:
            return raw.decode("utf-16-le", errors="replace")
        if even * 5 >= nul_count * 4 and odd * 20 <= nul_count:
            return raw.decode("utf-16-be", errors="replace")
        return None
    if nul_count > max(8, len(sample) // 100):
        return None
    return raw.replace(b"\x00", b" ").decode("utf-8", errors="replace")


def context_window(source_line: str, match: str) -> str:
    if len(source_line) <= CONTEXT_WINDOW:
        return source_line
    position = source_line.find(match[:64]) if match else -1
    start = max(0, position - CONTEXT_MARGIN)
    end = min(len(source_line), start + CONTEXT_WINDOW)
    window = source_line[start:end]
    if start > 0:
        window = window.lstrip(TOKEN_ALPHABET)
    if end < len(source_line):
        window = window.rstrip(TOKEN_ALPHABET)
    return window


def ranged_dependency(name: str, spec: Any) -> Dict[str, Any]:
    text = spec.strip() if isinstance(spec, str) else ""
    if EXACT_VERSION.match(text):
        return {"name": name, "version": text.lstrip("v")}
    lower_bound = None if any(mark in text for mark in ":/") else VERSION_NUMBER.search(text)
    return {"name": name, "version": lower_bound.group(0) if lower_bound else "", "pinned": False}


def requirement_dependency(line: str) -> Optional[Dict[str, Any]]:
    text = REQUIREMENT_EXTRAS.sub("", line.split(" #")[0].split(";")[0]).rstrip("\\").strip()
    if " @ " in text:
        name = text.split(" @ ")[0].strip()
        return {"name": name, "version": "", "pinned": False} if name else None
    match = REQUIREMENT_LINE.match(text)
    if not match or "://" in text:
        return None
    name, spec = match.group(1), match.group(2).strip()
    if pin := REQUIREMENT_PIN.match(spec):
        return {"name": name, "version": pin.group(1)}
    lower_bound = VERSION_NUMBER.search(spec)
    return {"name": name, "version": lower_bound.group(0) if lower_bound else "", "pinned": False}


def yarn_dependencies(content: str) -> List[Dict[str, Any]]:
    found: List[Dict[str, Any]] = []
    current = ""
    for line in content.splitlines():
        if line and not line[0].isspace() and not line.startswith("#"):
            key = line.rstrip(":").split(",")[0].strip().strip('"')
            name = key.rsplit("@", 1)[0] if "@" in key[1:] else key
            current = "" if name == "__metadata" else name
        elif current and (version := YARN_VERSION.match(line.strip())):
            found.append({"name": current, "version": version.group(1)})
            current = ""
    return found


def clean_dependency(entry: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(entry, dict):
        return None
    name, version = entry.get("name"), entry.get("version", "")
    if not isinstance(name, str) or not name.strip():
        return None
    if isinstance(version, (int, float)) and not isinstance(version, bool):
        version = str(version)
    elif not isinstance(version, str):
        version = ""
    cleaned: Dict[str, Any] = {"name": name.strip(), "version": version.strip()}
    if entry.get("pinned") is False:
        cleaned["pinned"] = False
    return cleaned


def stable_order(item: Dict[str, Any]) -> Tuple[str, int, str, str]:
    return (
        str(item.get("file") or ""), int(item.get("line") or 0), str(item.get("type") or ""),
        str(item.get("fingerprint") or item.get("description") or ""),
    )


def sample_names(paths: List[str]) -> str:
    ordered = sorted(set(paths))
    shown = ", ".join(UNSAFE_NOTE_CHARS.sub("?", path)[:80] for path in ordered[:NOTE_NAME_LIMIT])
    extra = len(ordered) - NOTE_NAME_LIMIT
    return f"{shown} e mais {extra}" if extra > 0 else shown


def display_path(path: str) -> str:
    return os.fsencode(path).decode("utf-8", "replace")


def is_container_build_file(name_lower: str) -> bool:
    return any(
        name_lower == base or name_lower.startswith(f"{base}.") or name_lower.endswith(f".{base}")
        for base in CONTAINER_BUILD_FILES
    )


def decode_k8s_value(value: str) -> Optional[str]:
    try:
        return base64.b64decode(value, validate=True).decode("utf-8").strip()
    except (ValueError, UnicodeDecodeError):
        return None


def strip_inline_comment(value: str) -> str:
    index = value.find("#", 1)
    while index != -1:
        if value[index - 1].isspace():
            return value[:index]
        index = value.find("#", index + 1)
    return value


def pipes_download_into_shell(command: str) -> bool:
    segments = command.split("|")
    return any(
        DOWNLOADER_WORD.search(before) is not None and PIPED_SHELL.match(after) is not None
        for before, after in zip(segments, segments[1:])
    )


def _count(amount: int, singular: str, plural: str) -> str:
    return f"{amount} {singular if amount == 1 else plural}"


def _mask_token(token: str) -> str:
    return f"{token[:min(4, len(token) // 4)]}…[{len(token)}]"


def secret_values(match: str) -> List[str]:
    credentials = [m.group(1) for m in URL_PASSWORD.finditer(match)]
    if credentials:
        return credentials
    stripped = match.strip()
    if stripped.lower().startswith(("http://", "https://")):
        tail = stripped.rstrip("/").rsplit("/", 1)[-1]
        return [tail] if len(tail) >= 8 else [stripped]
    values = [next(group for group in m.groups() if group) for m in ASSIGNED_VALUE.finditer(match)]
    return values or ([stripped] if stripped else [])


def mask_evidence(value: str, finding_type: str, secrets: Optional[List[str]] = None) -> str:
    cleaned = " ".join(value.split())
    for secret in sorted(set(secrets or []), key=len, reverse=True):
        if len(secret) >= 4:
            cleaned = cleaned.replace(secret, _mask_token(secret))
    cleaned = KNOWN_TOKEN.sub(lambda m: _mask_token(m.group()), cleaned)
    if finding_type in REVEALABLE_TYPES:
        return cleaned[:160]
    return LONG_TOKEN.sub(
        lambda m: _mask_token(m.group()) if is_secret_like(m.group().strip("=")) else m.group(), cleaned
    )[:160]


class RepositoryAnalyzer:
    MAX_IOC_CHECKS: int = 50
    MAX_AI_CHECKS: int = 50
    REPORT_THRESHOLD: float = 0.60
    REVIEW_THRESHOLD: float = 0.30
    CONFIDENCE_AUTO_DISCARD: float = REVIEW_THRESHOLD
    CONFIDENCE_AUTO_ACCEPT: float = REPORT_THRESHOLD

    def __init__(
        self,
        repo_url: str,
        api_client: ApiClient,
        status_callback: Optional[Callable[[str], None]] = None,
        cached_data: Optional[Dict[str, Any]] = None,
        include_low_confidence: bool = False,
        cancel_check: CancelCheck = None,
        offline: bool = False,
    ) -> None:
        self.repo_url = repo_url
        self.api_client = api_client
        self.cancel_check = cancel_check
        self.offline = offline
        self.trust_repo_ignores = not include_low_confidence
        self.repo_ignore_digest = "none"
        self.repo_hidden_files = 0
        self.repo_hidden_findings = 0
        self.inline_suppressed_findings = 0
        self.default_hidden: Dict[str, Dict[str, Any]] = {}
        self.dependency_files_skipped = 0
        self.dependency_dirs: List[str] = []
        self.oversized_paths: List[str] = []
        self.binary_paths: List[str] = []
        self.fetch_failed_paths: List[str] = []
        self.failed_files = 0
        self.rules_digest = "none"
        self.git_hidden_paths: List[str] = []
        self.results: Dict[str, Any] = {
            "url": repo_url, "risk_score": 0, "findings": [], "review": [], "notes": [],
            "dependencies": {}, "extracted_iocs": [], "stats": {},
        }
        self.status_callback = status_callback
        self.cached_data = cached_data or {}
        self.include_low_confidence = include_low_confidence
        self.local_root: Optional[str] = os.path.abspath(repo_url) if os.path.isdir(repo_url) else None
        self.ignore_dirs: List[str] = []
        self.ignore_files: List[str] = []
        self.interesting_extensions: List[str] = []
        self.sensitive_filenames: List[str] = []
        self.sensitive_paths: List[str] = []
        self.dependency_files: List[str] = []
        self.dependency_files_lower: Set[str] = set()
        self.severity_map: Dict[str, str] = {}
        self.candidates_for_ai_validation: List[Dict[str, Any]] = []
        self.signals: List[Dict[str, Any]] = []
        self.ignore_globs: List[str] = []
        self.ignored_fingerprints: Set[str] = set()
        self.ignored_rules: Set[str] = set()
        self.rust_analyzer: Optional[RustAnalyzer] = None
        self._load_config_from_yaml()

    def _load_config_from_yaml(self) -> None:
        try:
            rules_path = resource_path('rules.yaml')
            with open(rules_path, 'rb') as f:
                raw_rules = f.read()
            self.rules_digest = hashlib.sha256(raw_rules).hexdigest()[:16]
            config = yaml.safe_load(raw_rules.decode('utf-8'))

            self.ignore_dirs = [d.lower() for d in config.get('ignore_patterns', {}).get('directories', [])]
            self.ignore_files = [f.lower() for f in config.get('ignore_patterns', {}).get('files', [])]
            self.interesting_extensions = config.get('file_scan_targets', {}).get('interesting_extensions', [])
            self.sensitive_filenames = [f.lower() for f in config.get('file_scan_targets', {}).get('sensitive_filenames', [])]
            self.sensitive_paths = [entry for entry in self.sensitive_filenames if '/' in entry]
            self.dependency_files = config.get('file_scan_targets', {}).get('dependency_files', [])
            self.dependency_files_lower = {d.lower() for d in self.dependency_files}
            self.severity_map = config.get('severity_map', {})

            rules_map: Dict[str, str] = {}
            suspicious_map: Dict[str, str] = {}
            for rule in config.get('rules', []):
                rule_id = rule.get('id')
                pattern = rule.get('pattern')
                if not rule_id or not pattern:
                    continue
                if rule.get('kind') == 'behavior' or SUSPICIOUS_RULE_WORDS.search(rule_id):
                    suspicious_map[rule_id] = pattern
                else:
                    rules_map[rule_id] = pattern

            self.rust_analyzer = RustAnalyzer(rules_map, suspicious_map)

        except Exception as e:
            logging.error(f"Falha crítica ao configurar o analisador: {e}", exc_info=True)
            raise ValueError("Falha na inicialização da configuração ou do engine Rust.") from e

    def _update_status(self, message: str) -> None:
        if self.status_callback:
            self.status_callback(message)

    def _add_note(self, message: str) -> None:
        if message not in self.results["notes"]:
            self.results["notes"].append(message)
            self._update_status(message)

    def _add_finding(self, description: str, file_path: str, finding_type: str, severity: Optional[str] = None, **extra: Any) -> None:
        final_severity = severity or self.severity_map.get(finding_type, "LOW")
        finding = {"severity": final_severity, "description": description, "file": file_path, "type": finding_type}
        finding.update(extra)
        is_duplicate = any(
            f["type"] == finding_type and f["file"] == file_path and f["description"] == description
            for f in self.results["findings"]
        )
        if not is_duplicate:
            self.results["findings"].append(finding)

    def _register_repo_ignore(self, content: str) -> None:
        if not self.trust_repo_ignores:
            self._add_note(f"O {IGNORE_FILE_NAME} do repositório foi desconsiderado (modo paranoico).")
            return
        self.repo_ignore_digest = hashlib.sha256(content.encode("utf-8", "replace")).hexdigest()[:16]
        self._load_ignore_file(content)

    def _load_ignore_file(self, content: str) -> None:
        truncated = False
        for raw_line in content.splitlines():
            line = raw_line.split('#', 1)[0].strip()
            if not line:
                continue
            if line.lower().startswith("fingerprint:"):
                self.ignored_fingerprints.add(line.split(":", 1)[1].strip().lower())
            elif line.lower().startswith("rule:"):
                self.ignored_rules.add(line.split(":", 1)[1].strip().lower())
            elif len(self.ignore_globs) < MAX_REPO_IGNORE_GLOBS:
                self.ignore_globs.append(line.lstrip("/"))
            else:
                truncated = True
        if truncated:
            self._add_note(
                f"O {IGNORE_FILE_NAME} do repositório tem mais de {MAX_REPO_IGNORE_GLOBS} padrões de caminho; "
                f"só os {MAX_REPO_IGNORE_GLOBS} primeiros foram aplicados."
            )

    def _builtin_ignore_reason(self, path: str, name_lower: str) -> str:
        normalized = "/" + path.replace("\\", "/").lower()
        if any(marker in normalized for marker in SCRIPT_PATH_MARKERS):
            return ""
        hits = [pattern for pattern in self.ignore_dirs if pattern in normalized]
        if any(pattern in DEPENDENCY_CACHE_DIRS for pattern in hits):
            return IGNORED_AS_DEPENDENCY
        if hits:
            return IGNORED_BY_DEFAULT
        if name_lower not in self.dependency_files_lower and name_lower not in self.sensitive_filenames:
            for entry in self.ignore_files:
                if name_lower == entry or (entry.startswith(".") and name_lower.endswith(entry)):
                    return IGNORED_BY_DEFAULT if entry.endswith(".js") else IGNORED_BY_FORMAT
        return ""

    def _is_builtin_ignored(self, path: str, name_lower: str) -> bool:
        reason = self._builtin_ignore_reason(path, name_lower)
        return bool(reason) and (reason != IGNORED_BY_DEFAULT or self.trust_repo_ignores)

    def _is_repo_ignored(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, glob) or fnmatch.fnmatch(path, glob.rstrip("/") + "/*") for glob in self.ignore_globs)

    def _is_inspectable(self, name: str, path: str = "") -> bool:
        name_lower = name.lower()
        path_lower = "/" + path.replace("\\", "/").lower()
        return (
            any(name_lower.endswith(ext.lower()) for ext in self.interesting_extensions)
            or name in self.dependency_files
            or name_lower in self.sensitive_filenames
            or name_lower in SCRIPT_FILE_NAMES
            or any(path_lower.endswith("/" + entry) for entry in self.sensitive_paths)
            or any(marker in path_lower for marker in SCRIPT_PATH_MARKERS)
            or name_lower.startswith(".env")
            or is_container_build_file(name_lower)
            or "/.ssh/" in path_lower
        )

    def _may_hold_private_key(self, file_info: Dict[str, Any]) -> bool:
        return file_info.get("platform") == "local" and 0 < file_info.get("size", 0) <= KEY_SNIFF_MAX_SIZE

    def _cache_scope(self) -> str:
        parts = (ENGINE_VERSION, self.rules_digest, self.repo_ignore_digest, str(int(self.trust_repo_ignores)))
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]

    def _fingerprint(self, finding_type: str, file_path: str, match: str) -> str:
        return hashlib.sha256(f"{finding_type}|{file_path}|{match}".encode("utf-8", "replace")).hexdigest()[:16]

    def _is_suppressed(self, finding: Dict[str, Any]) -> bool:
        return (
            finding.get("fingerprint", "") in self.ignored_fingerprints
            or finding.get("type", "").lower() in self.ignored_rules
        )

    def _prepare_rust_finding(self, finding: Dict[str, Any], lines: List[str]) -> None:
        match = finding.get("match_content", "")
        line_number = finding.get("line", 0)
        finding["fingerprint"] = self._fingerprint(finding["type"], finding["file"], match)
        if finding["type"] == "Private Key":
            secrets = [match.split("-----")[-1]] if "-----" in match else [match]
        elif finding["type"] in REVEALABLE_TYPES:
            secrets = []
        else:
            secrets = secret_values(match)
        value = "|".join(secrets) if secrets else match
        finding["value_id"] = hashlib.sha256(f"{finding['type']}|{value}".encode("utf-8", "replace")).hexdigest()[:16]
        header = PEM_HEADER.search(match) if finding["type"] == "Private Key" else None
        finding["evidence"] = header.group() if header else mask_evidence(match, finding["type"], secrets)
        source_line = lines[line_number - 1] if 0 < line_number <= len(lines) else ""
        finding["context_line"] = mask_evidence(
            context_window(source_line, match), finding["type"], secrets + [match]
        )[:240]

    def _finalize(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        finding.pop("match_content", None)
        finding.pop("context_line", None)
        return finding

    def _triage(self, finding: Dict[str, Any], sink: List[Dict[str, Any]]) -> None:
        if self._is_suppressed(finding):
            self.repo_hidden_findings += 1
            return
        confidence = finding.get("confidence", 0.0)
        if confidence >= self.REPORT_THRESHOLD:
            sink.append(self._finalize(finding))
        elif confidence >= self.REVIEW_THRESHOLD:
            self.candidates_for_ai_validation.append(finding)
        else:
            logging.debug(f"Descartado (conf={confidence:.2f}): {finding.get('type')} em {finding.get('file')}")

    def _is_config_secret_target(self, name_lower: str, path_lower: str) -> bool:
        if name_lower.startswith(".env") or name_lower == ".envrc":
            return not name_lower.endswith(TEMPLATE_ENV_SUFFIXES)
        if any(hint in path_lower for hint in I18N_HINTS):
            return False
        extension = os.path.splitext(name_lower)[1]
        if extension in (".properties", ".ini", ".cfg", ".tfvars"):
            return True
        if extension in (".yml", ".yaml"):
            return name_lower.startswith(CONFIG_YAML_PREFIXES)
        return False

    def _scan_config_secrets(
        self, content: str, file_path: str, name_lower: str, context_name: str,
        multiplier: float, busy_lines: Set[int],
    ) -> List[Dict[str, Any]]:
        if not self._is_config_secret_target(name_lower, "/" + file_path.lower()):
            return []
        findings: List[Dict[str, Any]] = []
        seen_keys: Set[str] = set()
        for line_number, raw_line in enumerate(content.splitlines(), 1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", ";", "//")) or line_number in busy_lines:
                continue
            if "threatdeflect:ignore" in stripped.lower():
                continue
            match = CONFIG_LINE.match(raw_line)
            if not match:
                continue
            key, value = match.group(1), match.group(2)
            if not SECRET_KEY_NAME.search(key) or NON_SECRET_KEY_NAME.search(key) or key in seen_keys:
                continue
            value = strip_inline_comment(value).strip().strip("'\"")
            if not value or value.startswith(("!", "ENC(", "vault:", "{", "[", "&", "*")):
                continue
            if not is_secret_like(value):
                continue
            seen_keys.add(key)
            finding = {
                "type": "Secret in Config File",
                "severity": self.severity_map.get("Secret in Config File", "HIGH"),
                "description": f"Valor sensível atribuído a '{key}' em arquivo de configuração",
                "file": file_path,
                "line": line_number,
                "confidence": round(0.75 * multiplier, 3),
                "file_context": context_name,
                "match_content": value,
            }
            finding["fingerprint"] = self._fingerprint(finding["type"], file_path, f"{key}={value}")
            finding["value_id"] = hashlib.sha256(f"{finding['type']}|{value}".encode("utf-8", "replace")).hexdigest()[:16]
            finding["evidence"] = f"{key}={mask_evidence(value, finding['type'], [value])}"
            finding["context_line"] = finding["evidence"]
            findings.append(finding)
        return findings

    def _scan_k8s_secrets(
        self, content: str, file_path: str, context_name: str, multiplier: float, busy_lines: Set[int],
    ) -> List[Dict[str, Any]]:
        if "kind:" not in content or not K8S_SECRET_KIND.search(content):
            return []
        findings: List[Dict[str, Any]] = []
        offset = 0
        for document in YAML_DOCUMENT_SPLIT.split(content):
            first_line = offset + 1
            offset += document.count("\n")
            if not K8S_SECRET_KIND.search(document):
                continue
            block_indent: Optional[int] = None
            block_kind = ""
            for index, raw_line in enumerate(document.split("\n")):
                line_number = first_line + index
                stripped = raw_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                indent = len(raw_line) - len(raw_line.lstrip(" "))
                if block_indent is not None and indent <= block_indent:
                    block_indent = None
                if header := K8S_DATA_HEADER.match(raw_line):
                    block_indent, block_kind = len(header.group(1)), header.group(2)
                    continue
                entry = K8S_DATA_ENTRY.match(raw_line)
                if block_indent is None or entry is None or line_number in busy_lines:
                    continue
                key, value = entry.group(2), entry.group(3)
                secret = decode_k8s_value(value) if block_kind == "data" else value
                if not secret or not is_secret_like(secret):
                    continue
                evidence = f"{key}: {mask_evidence(value, 'Secret in Config File', [value])}"
                findings.append({
                    "type": "Secret in Config File",
                    "severity": self.severity_map.get("Secret in Config File", "HIGH"),
                    "description": f"Valor sensível no Secret do Kubernetes ('{key}')",
                    "file": file_path,
                    "line": line_number,
                    "confidence": round(0.75 * multiplier, 3),
                    "file_context": context_name,
                    "match_content": value,
                    "fingerprint": self._fingerprint("Secret in Config File", file_path, f"{key}={value}"),
                    "value_id": hashlib.sha256(f"Secret in Config File|{secret}".encode("utf-8", "replace")).hexdigest()[:16],
                    "evidence": evidence,
                    "context_line": evidence,
                })
        return findings

    def _scan_credential_file(
        self, content: str, file_path: str, name_lower: str, context_name: str,
        multiplier: float, has_private_key: bool, busy_lines: Set[int],
    ) -> List[Dict[str, Any]]:
        path_lower = file_path.replace("\\", "/").lower()
        if name_lower in ALWAYS_SENSITIVE_FILES and len(content.strip()) > 20:
            severity = ALWAYS_SENSITIVE_FILES[name_lower]
            return [{
                "type": "Sensitive File", "severity": severity,
                "description": f"Arquivo sensível versionado: {name_lower}",
                "file": file_path, "line": 1, "confidence": round(0.8 * multiplier, 3),
                "file_context": context_name, "evidence": name_lower,
                "fingerprint": self._fingerprint("Sensitive File", file_path, name_lower),
                "value_id": self._fingerprint("Sensitive File", file_path, name_lower),
                "match_content": name_lower, "context_line": name_lower,
            }]
        pattern_key = name_lower
        if name_lower == "config.json" and path_lower.endswith(".docker/config.json"):
            pattern = re.compile(r'"auth"\s*:\s*"([A-Za-z0-9+/=]{12,})"')
        elif name_lower == "config" and path_lower.endswith("kube/config"):
            pattern = CREDENTIAL_FILE_PATTERNS["kubeconfig"]
        else:
            pattern = CREDENTIAL_FILE_PATTERNS.get(pattern_key)
        if pattern is None or has_private_key:
            return []
        for match in pattern.finditer(content):
            value = match.group(1).strip().strip("'\"")
            if not is_secret_like(value) and not value.startswith(("$apr1$", "$2", "{SHA}", "$5$", "$6$")):
                continue
            line_number = content.count("\n", 0, match.start()) + 1
            if line_number in busy_lines:
                continue
            return [{
                "type": "Sensitive File", "severity": "HIGH",
                "description": f"Arquivo de credenciais com segredo: {name_lower}",
                "file": file_path, "line": line_number, "confidence": round(0.85 * multiplier, 3),
                "file_context": context_name, "evidence": mask_evidence(value, "Sensitive File", [value]),
                "fingerprint": self._fingerprint("Sensitive File", file_path, value),
                "value_id": hashlib.sha256(f"Sensitive File|{value}".encode("utf-8", "replace")).hexdigest()[:16],
                "match_content": value, "context_line": name_lower,
            }]
        return []

    @staticmethod
    def _hook_runs_payload(hook_cmd: str) -> bool:
        for raw_segment in HOOK_SEGMENT_SPLIT.split(hook_cmd):
            segment = HOOK_COMMENT.sub("", raw_segment).strip()
            if not segment or not HOOK_PAYLOAD_PATTERN.search(segment):
                continue
            urls = URL_PATTERN.findall(segment)
            if not urls or any(not is_trusted_installer(url) for url in urls):
                return True
        return False

    def _npm_hook_findings(self, data: Dict[str, Any], file_path: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        scripts_block = data.get('scripts', {})
        if not isinstance(scripts_block, dict):
            return findings
        for hook_name, hook_cmd in scripts_block.items():
            if not isinstance(hook_cmd, str):
                continue
            urls = URL_PATTERN.findall(hook_cmd)
            untrusted_urls = [u for u in urls if not is_trusted_installer(u)]
            if pipes_download_into_shell(hook_cmd) and (untrusted_urls or not urls):
                findings.append({
                    "severity": "CRITICAL",
                    "description": f"Script NPM baixa e executa código remoto ('{hook_name}')",
                    "file": file_path, "type": "Remote Code Loading", "confidence": 0.9,
                    "evidence": mask_evidence(hook_cmd, "Remote Code Loading"),
                    "fingerprint": self._fingerprint("Remote Code Loading", file_path, hook_cmd),
                })
                continue
            if hook_name not in INSTALL_HOOKS:
                continue
            if self._hook_runs_payload(hook_cmd):
                findings.append({
                    "severity": self.severity_map.get("NPM Dangerous Hook", "HIGH"),
                    "description": f"Hook de instalação NPM executa comando de rede/shell ('{hook_name}')",
                    "file": file_path, "type": "NPM Dangerous Hook", "confidence": 0.8,
                    "evidence": mask_evidence(hook_cmd, "NPM Dangerous Hook"),
                    "fingerprint": self._fingerprint("NPM Dangerous Hook", file_path, hook_cmd),
                })
                continue
            if script := LOCAL_HOOK_SCRIPT.search(hook_cmd[:MAX_HOOK_COMMAND]):
                target = posixpath.normpath(posixpath.join(posixpath.dirname(file_path), script.group(1)))
                findings.append({
                    "severity": self.severity_map.get("NPM Dangerous Hook", "HIGH"),
                    "description": f"Hook de instalação '{hook_name}' executa script local ({target})",
                    "file": file_path, "type": "NPM Dangerous Hook", "confidence": HOOK_REVIEW_CONFIDENCE,
                    "evidence": mask_evidence(hook_cmd, "NPM Dangerous Hook"),
                    "fingerprint": self._fingerprint("NPM Dangerous Hook", file_path, hook_cmd),
                    "hook_target": target, "file_context": "Production",
                })
        return findings

    def _parse_dependencies(self, content: str, file_name: str, file_path: str) -> Tuple[Dict[str, List[Any]], List[Dict[str, Any]]]:
        local_deps: Dict[str, List[Any]] = {}
        findings: List[Dict[str, Any]] = []
        if file_name not in self.dependency_files:
            return local_deps, findings
        deps: List[Dict[str, Any]] = []
        try:
            if file_name == 'package.json':
                data = json.loads(content)
                if not isinstance(data, dict):
                    return local_deps, findings
                findings.extend(self._npm_hook_findings(data, file_path))
                for section in ('dependencies', 'devDependencies'):
                    section_data = data.get(section)
                    if not isinstance(section_data, dict):
                        continue
                    for pkg, ver in section_data.items():
                        deps.append(ranged_dependency(pkg, ver))
            elif file_name == 'package-lock.json':
                data = json.loads(content)
                lock_deps = (data.get('packages') or data.get('dependencies')) if isinstance(data, dict) else None
                for dep_name, dep_info in (lock_deps.items() if isinstance(lock_deps, dict) else ()):
                    clean_name = dep_name.rsplit('node_modules/', 1)[-1].strip()
                    if clean_name and isinstance(dep_info, dict):
                        deps.append({'name': clean_name, 'version': dep_info.get('version', '')})
            elif file_name == 'yarn.lock':
                deps.extend(yarn_dependencies(content))
            elif file_name == 'requirements.txt':
                for line in content.splitlines():
                    line = line.strip()
                    if not line or line.startswith('#') or line.startswith('-'):
                        continue
                    if requirement := requirement_dependency(line):
                        deps.append(requirement)
            elif file_name == 'Pipfile.lock':
                data = json.loads(content)
                for section in ('default', 'develop'):
                    section_data = data.get(section) if isinstance(data, dict) else None
                    for pkg, info in (section_data.items() if isinstance(section_data, dict) else ()):
                        ver = info.get('version', '').lstrip('=') if isinstance(info, dict) else ''
                        deps.append({'name': pkg, 'version': ver})
            elif file_name == 'Cargo.lock':
                current_pkg = ''
                for line in content.splitlines():
                    stripped = line.strip()
                    if stripped.startswith('name = '):
                        current_pkg = stripped.split('"')[1] if '"' in stripped else ''
                    elif stripped.startswith('version = ') and current_pkg:
                        ver = stripped.split('"')[1] if '"' in stripped else ''
                        deps.append({'name': current_pkg, 'version': ver})
                        current_pkg = ''
            elif file_name == 'go.sum':
                seen_go: Set[str] = set()
                for line in content.splitlines():
                    parts = line.strip().split()
                    if len(parts) >= 2 and parts[0] not in seen_go:
                        seen_go.add(parts[0])
                        deps.append({'name': parts[0], 'version': parts[1].split('/')[0].lstrip('v')})
            elif file_name == 'Gemfile.lock':
                in_specs = False
                for line in content.splitlines():
                    stripped = line.strip()
                    if stripped == 'specs:':
                        in_specs = True
                        continue
                    if in_specs and stripped and not stripped.startswith('('):
                        match = re.match(r'^(\S+)\s*\(([^)]+)\)', stripped)
                        if match:
                            deps.append({'name': match.group(1), 'version': match.group(2)})
                        elif pkg := stripped.split('(')[0].strip():
                            deps.append({'name': pkg, 'version': ''})
                    elif in_specs and not line.startswith(' '):
                        in_specs = False
            elif file_name == 'composer.lock':
                data = json.loads(content)
                for section in ('packages', 'packages-dev'):
                    section_data = data.get(section) if isinstance(data, dict) else None
                    for pkg_info in (section_data if isinstance(section_data, list) else ()):
                        if isinstance(pkg_info, dict) and isinstance(pkg_info.get('name'), str):
                            version = pkg_info.get('version', '')
                            deps.append({
                                'name': pkg_info['name'],
                                'version': version.lstrip('v') if isinstance(version, str) else version,
                            })
            elif file_name == 'pyproject.toml':
                import tomllib
                toml_data = tomllib.loads(content)
                project = toml_data.get('project', {})
                declared = list(project.get('dependencies', []))
                for dep_list in project.get('optional-dependencies', {}).values():
                    declared.extend(dep_list)
                for dep in declared:
                    if isinstance(dep, str) and (requirement := requirement_dependency(dep)):
                        deps.append(requirement)
                poetry = toml_data.get('tool', {}).get('poetry', {})
                for section in ('dependencies', 'dev-dependencies'):
                    for pkg_name, ver_spec in poetry.get(section, {}).items():
                        if pkg_name.lower() == 'python':
                            continue
                        spec = ver_spec.get('version', '') if isinstance(ver_spec, dict) else ver_spec
                        deps.append(ranged_dependency(pkg_name, spec))
            deps = [cleaned for cleaned in map(clean_dependency, deps) if cleaned]
            if deps:
                local_deps[file_name] = deps
        except Exception as e:
            logging.warning(f"Não foi possível analisar as dependências de {file_path}: {e}")
        return local_deps, findings

    def _process_file_content(self, content: str, file_info: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
        file_path = file_info.get('path', 'N/A')
        file_name = file_info.get('name', '')
        name_lower = file_name.lower()

        try:
            rust_findings, rust_iocs = self.rust_analyzer.process_file_content(content, file_path, file_name)
        except Exception as e:
            logging.error(f"Erro no Rust engine ao processar {file_path}: {e}")
            self.failed_files += 1
            return [], [], {}

        context_name, multiplier = file_context(file_path)
        lines = content.splitlines()
        local_findings: List[Dict[str, Any]] = []
        busy_lines: Set[int] = set()
        has_private_key = False

        for f in rust_findings:
            if f.pop("suppressed", False) and self.trust_repo_ignores:
                self.inline_suppressed_findings += 1
                continue
            f["severity"] = self.severity_map.get(f["type"], "LOW")
            self._prepare_rust_finding(f, lines)
            busy_lines.add(f.get("line", 0))
            has_private_key = has_private_key or f["type"] == "Private Key"
            if f["type"] in SIGNAL_TYPES:
                self.signals.append(f)
                continue
            self._triage(f, local_findings)

        extra = self._scan_k8s_secrets(content, file_path, context_name, multiplier, busy_lines)
        busy_lines.update(finding["line"] for finding in extra)
        extra += self._scan_config_secrets(content, file_path, name_lower, context_name, multiplier, busy_lines)
        extra += self._scan_credential_file(content, file_path, name_lower, context_name, multiplier, has_private_key, busy_lines)
        for finding in extra:
            self._triage(finding, local_findings)

        local_deps, dep_findings = self._parse_dependencies(content, file_name, file_path)
        for finding in dep_findings:
            self._triage(finding, local_findings)

        return local_findings, rust_iocs, local_deps

    def _analyze_dependencies(self) -> None:
        if not self.results.get("dependencies"):
            return

        ecosystem_map = {
            'package.json': 'npm', 'package-lock.json': 'npm', 'yarn.lock': 'npm',
            'requirements.txt': 'PyPI', 'Pipfile.lock': 'PyPI', 'pyproject.toml': 'PyPI',
            'Cargo.lock': 'crates.io', 'Cargo.toml': 'crates.io',
            'go.sum': 'Go', 'go.mod': 'Go',
            'Gemfile.lock': 'RubyGems', 'Gemfile': 'RubyGems',
            'composer.lock': 'Packagist', 'composer.json': 'Packagist',
        }
        all_deps = []
        for f, pkgs in self.results["dependencies"].items():
            eco = ecosystem_map.get(os.path.basename(f))
            if not eco:
                continue
            for p in pkgs:
                entry = p if isinstance(p, dict) else {'name': p, 'version': ''}
                version = entry.get('version', '') if entry.get('pinned', True) else ''
                all_deps.append({'pkg': entry['name'], 'version': version, 'eco': eco, 'file': f})

        if not all_deps:
            return

        checked = {(d['eco'], d['pkg']) for d in all_deps if d['version']}
        unchecked = {(d['eco'], d['pkg']) for d in all_deps if not d['version']} - checked
        if unchecked:
            self._add_note(
                _count(len(unchecked), "dependência sem versão exata", "dependências sem versão exata")
                + ": só a consulta de pacote malicioso foi feita, porque as vulnerabilidades dependem da versão."
            )
        self._update_status(f"Analisando vulnerabilidades em {len(all_deps)} dependências...")

        with cancellable_executor(max_workers=10) as executor:
            future_to_dep = {executor.submit(self.api_client.check_package_vulnerability, d['pkg'], d['eco'], d['version']): d for d in all_deps}
            for future in iter_completed(future_to_dep, self.cancel_check):
                dep_info = future_to_dep[future]
                try:
                    if vulns := future.result():
                        mal_ids = [v.get('id', 'N/A') for v in vulns if v.get('id', '').startswith('MAL-')]
                        vuln_ids = [v.get('id', 'N/A') for v in vulns if not v.get('id', '').startswith('MAL-')]
                        if mal_ids:
                            self._add_finding(f"Dependência maliciosa: '{dep_info['pkg']}' (IDs: {', '.join(mal_ids)})", dep_info['file'], "Malicious Dependency", confidence=1.0)
                        if vuln_ids and dep_info['version']:
                            self._add_finding(f"Dependência vulnerável: '{dep_info['pkg']}' {dep_info['version']} (IDs: {', '.join(vuln_ids)})", dep_info['file'], "Vulnerable Dependency", confidence=1.0)
                except Exception as exc:
                    logging.error(f"Erro ao analisar dependência {dep_info['pkg']}: {exc}")

    def _has_reputation_source(self) -> bool:
        return bool(getattr(self.api_client, "vt_api_key", None) or getattr(self.api_client, "urlhaus_api_key", None))

    def _check_extracted_iocs_reputation(self) -> None:
        all_extracted = self.results.get("extracted_iocs", [])
        if not all_extracted:
            return

        unique_urls = sorted({item['ioc'] for item in all_extracted if "reputation" not in item})
        if not unique_urls:
            return

        urls_to_check = unique_urls[:self.MAX_IOC_CHECKS]
        limit_reached = len(unique_urls) > self.MAX_IOC_CHECKS
        if limit_reached and self._has_reputation_source():
            self._add_note(f"{len(unique_urls)} URLs extraídas; reputação consultada para as primeiras {self.MAX_IOC_CHECKS}.")
        self._update_status(f"Verificando reputacao de {len(urls_to_check)} IOCs unicos...")

        url_reputation_map: Dict[str, Any] = {}

        def _check_single_ioc(url: str) -> Tuple[str, Dict[str, Any]]:
            return url, {"virustotal": self.api_client.check_url(url), "urlhaus": self.api_client.check_url_urlhaus(url)}

        with cancellable_executor(max_workers=10) as executor:
            future_to_url = {executor.submit(_check_single_ioc, url): url for url in urls_to_check}
            for completed, future in enumerate(iter_completed(future_to_url, self.cancel_check), 1):
                url = future_to_url[future]
                try:
                    _, reputation_data = future.result()
                    url_reputation_map[url] = reputation_data
                except Exception as exc:
                    logging.error(f"Erro ao verificar IOC {url}: {exc}")
                    url_reputation_map[url] = {"virustotal": {"error": "Falha na verificação"}, "urlhaus": {"error": "Falha na verificação"}}
                if completed % 5 == 0:
                    self._update_status(f"Verificando IOCs: {completed}/{len(urls_to_check)}...")

        for item in all_extracted:
            ioc_url = item.get('ioc')
            if ioc_url in url_reputation_map:
                item['reputation'] = url_reputation_map[ioc_url]
            elif limit_reached:
                item['reputation'] = {"virustotal": {"error": "Ignorado (Limite de Performance)"}}

    def _to_review(self, finding: Dict[str, Any], reason: str) -> None:
        item = {k: finding.get(k) for k in ("type", "file", "line", "description", "confidence", "evidence", "fingerprint", "file_context", "severity")}
        item["line"] = item.get("line") or 0
        item["reason"] = reason
        self.results["review"].append(item)
        if self.include_low_confidence:
            self._add_finding(
                f"[Revisão] {finding.get('description', '')}", finding.get("file", ""), finding.get("type", ""),
                severity="LOW", line=finding.get("line"), confidence=finding.get("confidence"),
                evidence=finding.get("evidence"), fingerprint=finding.get("fingerprint"),
                file_context=finding.get("file_context"),
            )

    def _escalate_install_hooks(self) -> None:
        flagged_files = {f.get("file") for f in self.results["findings"]} | {
            s.get("file") for s in self.signals if s.get("type") == "Suspicious JS Keyword"
        }
        remaining: List[Dict[str, Any]] = []
        for candidate in self.candidates_for_ai_validation:
            target = candidate.get("hook_target")
            if target and target in flagged_files:
                candidate["confidence"] = HOOK_ESCALATED_CONFIDENCE
                candidate["correlated"] = True
                candidate["description"] = (
                    candidate.get("description", "") + " [CORRELADO: o script do hook tem achados próprios]"
                )
                self.results["findings"].append(self._finalize(candidate))
            else:
                remaining.append(candidate)
        self.candidates_for_ai_validation = remaining

    def _validate_findings_with_ai(self) -> None:
        candidates = self.candidates_for_ai_validation
        if not candidates:
            return

        available_models = run_cancellable(self.cancel_check, self.api_client.get_local_models)
        try:
            model_name = available_models[0] if available_models and "erro" not in str(available_models[0]).lower() else None
        except (IndexError, TypeError):
            model_name = None

        if not model_name:
            for finding in candidates:
                self._to_review(finding, "Confiança intermediária (IA local indisponível)")
            self._add_note(
                _count(len(candidates), "item de confiança intermediária aguarda", "itens de confiança intermediária aguardam")
                + f" revisão manual {AI_NOT_CONFIGURED_NOTE}."
            )
            return

        items_to_analyze = candidates[:self.MAX_AI_CHECKS]
        for finding in candidates[self.MAX_AI_CHECKS:]:
            self._to_review(finding, "Excedeu o limite de validação por IA")
        if len(candidates) > self.MAX_AI_CHECKS:
            self._add_note(f"{len(candidates) - self.MAX_AI_CHECKS} itens excederam o limite de validação por IA e foram para revisão manual.")

        self._update_status(f"IA: julgando {len(items_to_analyze)} casos com {model_name}...")

        def validate_single(finding: Dict[str, Any]) -> Tuple[Dict[str, Any], str, float]:
            prompt = (
                "You are a precise secret-scanning triage assistant. Decide if the detection below is a real, "
                "usable credential or a malicious behavior, or a false positive (test data, placeholder, example, "
                "documentation, public identifier, hash, or normal code).\n"
                f"{UNTRUSTED_RULE}\n"
                f"File: {untrusted_field(finding.get('file'))} (context: {finding.get('file_context', 'Unknown')})\n"
                f"Detection type: {finding.get('type')}\n"
                f"Engine confidence: {finding.get('confidence', 0.5):.2f}\n"
                f"Source line (secret masked): {untrusted_field(finding.get('context_line', ''), 240)}\n\n"
                "Respond EXCLUSIVELY in JSON with key 'score' (float 0.0-1.0), where 0.0 means certainly a false "
                "positive and 1.0 means certainly real. Example: {\"score\": 0.15}"
            )
            try:
                raw_response = self.api_client.get_ai_judge_response(model_name, prompt)
                start_idx = raw_response.find('{')
                end_idx = raw_response.rfind('}') + 1
                if start_idx == -1 or end_idx == 0:
                    raise ValueError("A resposta não contém JSON válido.")
                parsed_json = json.loads(raw_response[start_idx:end_idx])
                ai_score = max(0.0, min(1.0, float(parsed_json.get("score", 0.5))))
                if ai_score >= 0.7:
                    return finding, "REAL", ai_score
                if ai_score <= 0.3:
                    return finding, "FALSO", ai_score
                return finding, "INCONCLUSIVO", ai_score
            except Exception as e:
                logging.warning(f"Falha de guardrail na IA para o arquivo {finding.get('file')}: {e}")
                return finding, "FALHA", 0.5

        with cancellable_executor(max_workers=3) as executor:
            futures = [executor.submit(validate_single, f) for f in items_to_analyze]
            for completed, future in enumerate(iter_completed(futures, self.cancel_check), 1):
                try:
                    original_finding, verdict, ai_score = future.result()
                except Exception as e:
                    logging.error(f"Erro na validação por IA: {e}")
                    continue
                if completed % 5 == 0:
                    self._update_status(f"IA: processando {completed}/{len(items_to_analyze)}...")
                if verdict == "REAL":
                    original_finding["confidence"] = ai_score
                    original_finding["description"] = f"[IA confirmou] {original_finding.get('description', '')}"
                    self.results["findings"].append(self._finalize(original_finding))
                elif verdict == "FALSO":
                    self._to_review(original_finding, f"IA: provável falso positivo (nota {ai_score:.2f})")
                else:
                    original_finding["confidence"] = ai_score
                    self._to_review(original_finding, "IA inconclusiva")

    def _correlate_findings(self) -> None:
        findings = self.results.get("findings", [])
        hidden_files = {f.get("file") for f in findings if f.get("type") in HIDDEN_IOC_TYPES}
        execution_files = {f.get("file") for f in findings if f.get("type") in STRONG_EXECUTION_TYPES}

        for f in findings:
            if f.get("correlated") or f.get("type") not in STRONG_EXECUTION_TYPES:
                continue
            if f.get("file") in hidden_files:
                f["severity"] = "CRITICAL"
                f["correlated"] = True
                f["description"] = f.get("description", "") + " [CORRELADO: execução + IOC ofuscado no mesmo arquivo]"

        for signal in self.signals:
            path = signal.get("file")
            if path not in execution_files and path not in hidden_files:
                continue
            promoted = dict(signal)
            promoted["severity"] = "HIGH" if signal.get("type") == "Suspicious JS Keyword" else "MEDIUM"
            promoted["correlated"] = True
            promoted["description"] = signal.get("description", "") + " [CORRELADO: execução/IOC ofuscado no mesmo arquivo]"
            findings.append(self._finalize(promoted))

    def _calculate_risk_score(self, findings: List[Dict[str, Any]]) -> int:
        scored = [f for f in findings if f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]
        if not scored:
            return 0

        peak = 0.0
        ceiling = 0
        unique_types: Set[str] = set()
        production_count = 0

        for f in scored:
            severity = f.get("severity", "LOW")
            confidence = f.get("confidence")
            certainty = confidence if isinstance(confidence, (int, float)) else 0.8
            peak = max(peak, RISK_SEVERITY_BASE[severity] * min(max(certainty, 0.0), 1.0))
            ceiling = max(ceiling, RISK_SEVERITY_CEILING[severity])
            unique_types.add(f.get("type", ""))
            if f.get("file_context", "Production") == "Production":
                production_count += 1

        volume_bonus = min(len(scored) * 0.5, 15)
        diversity_bonus = min(len(unique_types) * 3, 15)
        production_bonus = 10 if production_count / len(scored) > 0.5 else 0
        return min(int(peak + volume_bonus + diversity_bonus + production_bonus), ceiling)

    def _deduplicate_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        groups: Dict[str, List[Dict[str, Any]]] = {}
        for f in findings:
            value_key = f.get("value_id") or f.get("fingerprint") or f"{f.get('file')}|{f.get('description')}"
            groups.setdefault(f"{f.get('type', '')}::{value_key}", []).append(f)

        deduplicated: List[Dict[str, Any]] = []
        for group in groups.values():
            best = min(group, key=lambda x: (-(x.get("confidence") or 0.0), *stable_order(x)))
            if len(group) > 1:
                best["locations"] = [
                    f"{g.get('file', '')}:{g.get('line', '')}".rstrip(":") for g in sorted(group, key=stable_order)
                ]
                best["occurrence_count"] = len(group)
            deduplicated.append(best)
        return deduplicated

    def _relative_local_path(self, absolute: str) -> str:
        return display_path(os.path.relpath(absolute, self.local_root)).replace(os.sep, "/")

    def _list_local_files(self) -> List[Dict[str, Any]]:
        files: List[Dict[str, Any]] = []
        listed, oversized, skipped_dirs = walk_files(self.local_root, self.trust_repo_ignores, True)
        for absolute in listed:
            relative = self._relative_local_path(absolute)
            name = posixpath.basename(relative)
            reason = self._builtin_ignore_reason(relative, name.lower())
            entry = {
                "name": name, "path": relative, "type": "file", "platform": "local",
                "absolute_path": absolute, "ignore_reason": reason,
            }
            if reason and (reason != IGNORED_BY_DEFAULT or self.trust_repo_ignores):
                files.append(dict(entry, sha=None, size=0))
                continue
            try:
                info = os.lstat(absolute)
            except OSError:
                continue
            files.append(dict(entry, sha=f"{info.st_size}-{int(info.st_mtime)}", size=info.st_size))
        for absolute in oversized:
            relative = self._relative_local_path(absolute)
            name = posixpath.basename(relative)
            if self._is_inspectable(name, relative) and not self._is_builtin_ignored(relative, name.lower()):
                self.oversized_paths.append(relative)
        if self.trust_repo_ignores:
            visible = set(listed)
            self.git_hidden_paths = [
                self._relative_local_path(absolute)
                for absolute in walk_files(self.local_root, False, True)[0]
                if absolute not in visible
            ]
        else:
            self.dependency_dirs = [self._relative_local_path(absolute) for absolute in skipped_dirs]
        raw_ignore = read_local_file(os.path.join(self.local_root, IGNORE_FILE_NAME))
        if raw_ignore is not None:
            self._register_repo_ignore(raw_ignore.decode("utf-8", errors="replace"))
        return files

    def _read_file(self, file_info: Dict[str, Any]) -> Optional[str]:
        if file_info.get("platform") != "local":
            return self.api_client.get_repository_file_content(file_info)
        raw = read_local_file(file_info["absolute_path"])
        if raw is None:
            return None
        if file_info.get("sniff") and PRIVATE_KEY_MARKER not in raw and not raw.startswith(b"#!"):
            return None
        content = decode_source(raw)
        if content is None and not file_info.get("sniff"):
            self.binary_paths.append(file_info["path"])
        return content

    def _list_files(self) -> Any:
        if self.local_root:
            return self._list_local_files()
        files = self.api_client.list_repository_files(self.repo_url, should_stop=self.cancel_check)
        if isinstance(files, list):
            ignore_entry = next((f for f in files if f.get("path") == IGNORE_FILE_NAME), None)
            if ignore_entry:
                if content := self.api_client.get_repository_file_content(ignore_entry):
                    self._register_repo_ignore(content)
        return files

    def _count_git_hidden(self) -> int:
        hidden = 0
        for path in self.git_hidden_paths:
            name = posixpath.basename(path)
            if not self._is_builtin_ignored(path, name.lower()) and self._is_inspectable(name, path):
                hidden += 1
        return hidden

    def _add_visibility_notes(self) -> None:
        if self.repo_hidden_files or self.repo_hidden_findings:
            self._add_note(
                f"O {IGNORE_FILE_NAME} do repositório ocultou "
                f"{_count(self.repo_hidden_files, 'arquivo', 'arquivos')} e "
                f"{_count(self.repo_hidden_findings, 'achado', 'achados')}. O modo paranoico desconsidera esse arquivo."
            )
        if self.default_hidden:
            self._add_note(
                f"{_count(len(self.default_hidden), 'arquivo ficou', 'arquivos ficaram')} fora da análise "
                "(pastas de build ou de terceiros e bibliotecas conhecidas). O modo paranoico analisa esses arquivos."
            )
        if self.oversized_paths:
            self._add_note(
                _count(
                    len(set(self.oversized_paths)), "arquivo acima de 1 MB não foi analisado",
                    "arquivos acima de 1 MB não foram analisados",
                ) + f": {sample_names(self.oversized_paths)}."
            )
        if self.binary_paths:
            self._add_note(
                _count(
                    len(set(self.binary_paths)),
                    "arquivo com extensão de código tem conteúdo binário e não foi analisado",
                    "arquivos com extensão de código têm conteúdo binário e não foram analisados",
                ) + f": {sample_names(self.binary_paths)}."
            )
        if self.fetch_failed_paths:
            self._add_note(
                _count(
                    len(set(self.fetch_failed_paths)), "arquivo não pôde ser baixado e ficou fora da análise",
                    "arquivos não puderam ser baixados e ficaram fora da análise",
                ) + f": {sample_names(self.fetch_failed_paths)}."
            )
        if self.failed_files:
            self._add_note(
                f"{_count(self.failed_files, 'arquivo não pôde ser analisado', 'arquivos não puderam ser analisados')} "
                "por erro interno. O resultado pode estar incompleto."
            )
        if self.dependency_dirs:
            self._add_note(
                f"Pastas de dependências instaladas não são analisadas: {sample_names(self.dependency_dirs)}."
            )
        if self.dependency_files_skipped:
            self._add_note(
                _count(
                    self.dependency_files_skipped,
                    "arquivo em pasta de dependências instaladas (node_modules e similares) não foi analisado",
                    "arquivos em pastas de dependências instaladas (node_modules e similares) não foram analisados",
                ) + "."
            )
        if self.inline_suppressed_findings:
            self._add_note(
                f"{_count(self.inline_suppressed_findings, 'achado foi ocultado', 'achados foram ocultados')} por marcadores "
                "de supressão escritos no próprio código (nosec, gitleaks:allow e similares). "
                "O modo paranoico desconsidera esses marcadores."
            )
        if git_hidden := self._count_git_hidden():
            self._add_note(
                f"{_count(git_hidden, 'arquivo ficou', 'arquivos ficaram')} fora da análise pelas regras de "
                "exclusão do Git (.gitignore). O modo paranoico analisa todos."
            )

    def _hidden_hook_targets(self) -> List[Dict[str, Any]]:
        targets = {candidate.get("hook_target") for candidate in self.candidates_for_ai_validation}
        return [self.default_hidden.pop(target) for target in sorted(t for t in targets if t in self.default_hidden)]

    def _absorb_file(
        self, item: Dict[str, Any], read_content: Callable[[], Optional[str]],
        repo_state: Dict[str, Dict[str, Any]],
    ) -> int:
        path = item['path']
        failed_before = self.failed_files
        try:
            content = read_content()
            if content is None:
                repo_state.pop(path, None)
                if item.get("fetch_error"):
                    self.fetch_failed_paths.append(path)
                return 0
            if not content:
                return 0
            signals_before = len(self.signals)
            review_before = len(self.candidates_for_ai_validation)
            hidden_before = self.repo_hidden_findings
            suppressed_before = self.inline_suppressed_findings
            file_findings, file_iocs, file_deps = self._process_file_content(content, item)
            state = repo_state[path]['data']
            if self.repo_hidden_findings > hidden_before:
                state['hidden'] = self.repo_hidden_findings - hidden_before
            if self.inline_suppressed_findings > suppressed_before:
                state['suppressed'] = self.inline_suppressed_findings - suppressed_before
            state['signals'] = [
                {k: v for k, v in s.items() if k != "match_content"} for s in self.signals[signals_before:]
            ]
            state['review'] = [
                {k: v for k, v in r.items() if k != "match_content"}
                for r in self.candidates_for_ai_validation[review_before:]
            ]
            if file_findings:
                self.results['findings'].extend(file_findings)
                state['findings'] = [dict(f) for f in file_findings]
            if file_iocs:
                self.results['extracted_iocs'].extend(file_iocs)
                state['extracted_iocs'] = [dict(i) for i in file_iocs]
            if file_deps:
                for dep_file, pkgs in file_deps.items():
                    self.results['dependencies'].setdefault(dep_file, []).extend(pkgs)
                state['dependencies'] = file_deps
        except Exception as exc:
            logging.error(f"Erro processando {path}: {exc}")
            self.failed_files += 1
        if self.failed_files > failed_before:
            repo_state.pop(path, None)
            return 0
        return 1

    def run_analysis(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        self._update_status(f"Iniciando: {os.path.basename(self.repo_url.rstrip('/'))}")
        all_repo_files = run_cancellable(self.cancel_check, self._list_files)
        if isinstance(all_repo_files, dict) and 'error' in all_repo_files:
            self.results["error"] = all_repo_files.get('error')
            self._add_finding(f"Erro ao listar o repositório: {all_repo_files.get('error')}", self.repo_url, "Scan Error", severity="INFO")
            return self.results, {}
        if not all_repo_files:
            self.results["error"] = "Repositório vazio ou inacessível."
            self._add_note("Repositório vazio ou inacessível.")
            return self.results, {}
        if getattr(all_repo_files, "truncated", False):
            total = getattr(all_repo_files, "total_files", None)
            listed = _count(len(all_repo_files), "arquivo", "arquivos")
            scope_text = f"{listed} de {total}" if total else f"os primeiros {listed}"
            self._add_note(
                f"Listagem incompleta: só {scope_text} foram listados pelo provedor. O restante ficou fora da análise."
            )

        scope = self._cache_scope()
        current_repo_state: Dict[str, Dict[str, Any]] = {}
        files_to_inspect: List[Dict[str, Any]] = []
        key_candidates: List[Dict[str, Any]] = []
        skipped = 0
        cached_count = 0
        self._update_status(f"Comparando {len(all_repo_files)} arquivos com o cache...")
        for file_info in all_repo_files:
            path = file_info['path']
            name = file_info.get('name', '')
            content_hash = file_info.get('sha')
            empty_state = {
                'engine': ENGINE_VERSION, 'scope': scope, 'findings': [], 'extracted_iocs': [],
                'dependencies': {}, 'signals': [], 'review': [],
            }
            current_repo_state[path] = {'hash': content_hash, 'data': empty_state}
            reason = file_info.get("ignore_reason")
            if reason is None:
                reason = self._builtin_ignore_reason(path, name.lower())
            if reason and (reason != IGNORED_BY_DEFAULT or self.trust_repo_ignores):
                skipped += 1
                if self._is_inspectable(name, path):
                    if reason == IGNORED_BY_DEFAULT:
                        self.default_hidden[path] = file_info
                    elif reason == IGNORED_AS_DEPENDENCY and file_info.get("platform") != "local":
                        self.dependency_files_skipped += 1
                continue
            if self._is_repo_ignored(path):
                skipped += 1
                if self._is_inspectable(name, path):
                    self.repo_hidden_files += 1
                continue
            cached_file = self.cached_data.get(path)
            cached_payload = (cached_file or {}).get('data', {})
            if content_hash and cached_file and cached_file.get('hash') == content_hash and cached_payload.get('scope') == scope:
                cached_count += 1
                self.results['findings'].extend(dict(f) for f in cached_payload.get('findings', []))
                self.results['extracted_iocs'].extend(dict(i) for i in cached_payload.get('extracted_iocs', []))
                self.signals.extend(dict(s) for s in cached_payload.get('signals', []))
                self.candidates_for_ai_validation.extend(dict(r) for r in cached_payload.get('review', []))
                for dep_file, pkgs in cached_payload.get('dependencies', {}).items():
                    self.results['dependencies'].setdefault(dep_file, []).extend(pkgs)
                self.repo_hidden_findings += int(cached_payload.get('hidden', 0) or 0)
                self.inline_suppressed_findings += int(cached_payload.get('suppressed', 0) or 0)
                current_repo_state[path]['data'] = cached_payload
            elif self._is_inspectable(name, path):
                if file_info.get("size", 0) > LOCAL_MAX_FILE_SIZE:
                    self.oversized_paths.append(path)
                else:
                    files_to_inspect.append(file_info)
            elif self._may_hold_private_key(file_info):
                key_candidates.append(dict(file_info, sniff=True))

        self._update_status(f"{cached_count} em cache. Analisando {len(files_to_inspect)} novos/modificados.")

        pending = files_to_inspect + key_candidates
        inspected = 0
        raise_if_cancelled(self.cancel_check)
        with cancellable_executor(max_workers=10) as executor:
            for offset in range(0, len(pending), READ_BATCH_SIZE):
                batch = pending[offset:offset + READ_BATCH_SIZE]
                future_to_file = {executor.submit(self._read_file, item): item for item in batch}
                for future in iter_completed(future_to_file, self.cancel_check):
                    inspected += self._absorb_file(future_to_file[future], future.result, current_repo_state)
        for item in self._hidden_hook_targets():
            raise_if_cancelled(self.cancel_check)
            inspected += self._absorb_file(item, lambda item=item: self._read_file(item), current_repo_state)
        self.candidates_for_ai_validation.sort(key=stable_order)
        self.signals.sort(key=stable_order)

        self.results["stats"] = {
            "files_listed": len(all_repo_files),
            "files_inspected": inspected,
            "files_failed": len(set(self.fetch_failed_paths)) + self.failed_files,
            "listing_truncated": bool(getattr(all_repo_files, "truncated", False)),
            "files_ignored": skipped,
            "files_cached": cached_count,
        }

        phases: List[Callable[[], None]] = [
            self._escalate_install_hooks, self._validate_findings_with_ai, self._correlate_findings,
        ]
        if self.offline:
            self._add_note(OFFLINE_NOTE)
        else:
            phases = [self._analyze_dependencies, self._check_extracted_iocs_reputation, *phases]
        for phase in phases:
            raise_if_cancelled(self.cancel_check)
            phase()
        raise_if_cancelled(self.cancel_check)
        self._add_visibility_notes()

        self._update_status("Finalizando análise...")
        for file, deps_list in self.results["dependencies"].items():
            seen: Set[Any] = set()
            unique_deps: List[Any] = []
            for dep in deps_list:
                key = (dep.get('name', ''), dep.get('version', '')) if isinstance(dep, dict) else dep
                if key not in seen:
                    seen.add(key)
                    unique_deps.append(dep)
            unique_deps.sort(key=lambda d: d.get('name', '') if isinstance(d, dict) else d)
            self.results["dependencies"][file] = unique_deps

        self.results["findings"] = self._deduplicate_findings(self.results["findings"])
        for finding in self.results["findings"]:
            self._finalize(finding)
            finding.pop("value_id", None)
        for item in self.results["review"]:
            item.pop("context_line", None)

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        self.results["findings"].sort(key=lambda x: (severity_order.get(x.get("severity"), 99), *stable_order(x)))
        self.results["review"].sort(key=lambda x: (-(x.get("confidence") or 0.0), *stable_order(x)))
        self.results["risk_score"] = self._calculate_risk_score(self.results["findings"])

        return self.results, current_repo_state
