# ===================================================================
# Módulo de Testes de Utilitários (test_utils.py)
# ===================================================================
# tests/test_utils.py

import os
from pathlib import Path
from typing import Dict, Optional

import pytest
from threatdeflect.utils.utils import (
    classify_targets, defang_ioc, is_file_writable, parse_targets, parse_repo_urls, safe_get, detect_visual_spoofing,
)

# Testes para a função defang_ioc
@pytest.mark.parametrize("input_ioc, expected_output", [
    ("http://google.com", "hxxp://google[.]com"),
    ("https://example.com/path?q=1", "hxxps://example[.]com/path?q=1"),
    ("8.8.8.8", "8[.]8[.]8[.]8"),
    ("ftp://malicious.net", "ftp://malicious[.]net"),
    ("sem_protocolo.com", "sem_protocolo[.]com"),
    ("https://www.xn--80ak6aa92e.com", "hxxps://www.xn--80ak6aa92e.com"),
    ("", ""),
])
def test_defang_ioc(input_ioc, expected_output):
    """Testa a função de 'defang' com vários tipos de IOCs."""
    assert defang_ioc(input_ioc) == expected_output

@pytest.mark.parametrize("input_text, expected_result", [
    ("https://www.xn--80ak6aa92e.com", "Punycode/Cyrillic"),
    ("esto no es cirílico", None),
    ("пример.com", "Punycode/Cyrillic"),
    ("google.com", None),
    ("file_gpj‮exe", "RTLO"), # Exemplo de RTLO
    ("", None),
    (None, None)
])
def test_detect_visual_spoofing(input_text, expected_result):
    """Testa a detecção de Punycode, Cirílico e RTLO."""
    assert detect_visual_spoofing(input_text) == expected_result


class TestParsingFunctions:
    """Grupo de testes para funções de parsing de texto."""

    def test_parse_targets(self):
        """Testa a extração de IPs e URLs de um bloco de texto."""
        input_text = """
        # IPs Válidos
        8.8.8.8
        1.1.1.1
        
        # URLs Válidas
        google.com
        https://sub.domain.co.uk/path
        
        # Inválidos
        isso nao e um ip
        127.0.0.1.1
        """
        ips, urls = parse_targets(input_text)
        
        assert sorted(ips) == ["1.1.1.1", "8.8.8.8"]
        # ===================================================================
        # ALTERAÇÃO: O teste agora espera 'https://' como prefixo padrão
        # ===================================================================
        assert sorted(urls) == ["https://google.com", "https://sub.domain.co.uk/path"]

    def test_parse_repo_urls(self):
        """Testa a extração de URLs de repositório."""
        input_text = """
        https://github.com/owner/repo1
        gitlab.com/owner/repo2.git
        owner/repo3 # Shorthand para GitHub

        # Duplicado
        https://github.com/owner/repo1

        # Inválido
        not-a-repo
        """
        valid, invalid, duplicates = parse_repo_urls(input_text)
        
        assert sorted(valid) == [
            "https://github.com/owner/repo1",
            "https://github.com/owner/repo3",
            "https://gitlab.com/owner/repo2",
        ]
        assert invalid == ["not-a-repo"]
        assert duplicates == ["https://github.com/owner/repo1"]


class TestSafeGetData:
    """Grupo de testes para a função utilitária safe_get."""

    @pytest.fixture
    def nested_dict(self):
        """Fornece um dicionário aninhado como um 'fixture' para os testes."""
        return {
            "data": {
                "attributes": {
                    "stats": {
                        "malicious": 5,
                        "harmless": 60
                    },
                    "tags": ["phishing", "malware"]
                }
            },
            "error": None
        }

    def test_safe_get_success(self, nested_dict):
        """Testa caminhos válidos na extração de dados."""
        assert safe_get(nested_dict, "data.attributes.stats.malicious") == 5
        assert safe_get(nested_dict, "data.attributes.tags") == ["phishing", "malware"]

    def test_safe_get_failure(self, nested_dict):
        """Testa caminhos inválidos e o valor padrão."""
        assert safe_get(nested_dict, "data.attributes.nonexistent.key") is None
        assert safe_get(nested_dict, "data.attributes.nonexistent.key", default="fallback") == "fallback"
        assert safe_get(None, "data.path", default="fallback") == "fallback"

def test_get_secret_prefers_environment(monkeypatch):
    from threatdeflect.utils import utils
    monkeypatch.setenv("THREATDEFLECT_VIRUSTOTAL_API_KEY", "from-env")
    assert utils.get_secret("virustotal_api_key") == "from-env"


def test_get_secret_survives_broken_keyring(monkeypatch):
    from threatdeflect.utils import utils

    def broken(*args, **kwargs):
        raise RuntimeError("secret service not available")

    monkeypatch.delenv("THREATDEFLECT_VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.setattr(utils.keyring, "get_password", broken)
    monkeypatch.setattr(utils.keyring, "set_password", broken)
    assert utils.get_secret("virustotal_api_key") is None
    assert utils.set_secret("virustotal_api_key", "value") is False


@pytest.mark.parametrize("target", ["./does-not-exist", "../does-not-exist", "~/does-not-exist-td", "/does-not-exist/td", ".github/workflows"])
def test_missing_local_path_is_never_sent_to_github(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))

    valid, invalid, _ = parse_repo_urls(target)

    assert valid == []
    assert invalid == [target]


def test_existing_two_segment_directory_is_scanned_locally(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "packages" / "api").mkdir(parents=True)
    monkeypatch.chdir(tmp_path)

    valid, invalid, _ = parse_repo_urls("packages/api")

    assert valid == [os.path.realpath(tmp_path / "packages" / "api")]
    assert invalid == []


def test_two_segments_without_a_directory_remain_a_github_shorthand(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)

    valid, invalid, _ = parse_repo_urls("owner/repo")

    assert valid == ["https://github.com/owner/repo"]
    assert invalid == []


@pytest.mark.parametrize("target, folder", [
    ("./proj#1", "proj#1"),
    ("proj#1", "proj#1"),
    ("code/C#/app", "code/C#/app"),
    ("notes #2", "notes #2"),
])
def test_hash_in_a_local_path_is_part_of_the_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str, folder: str) -> None:
    (tmp_path / "proj").mkdir()
    (tmp_path / "notes").mkdir()
    (tmp_path / folder).mkdir(parents=True)
    monkeypatch.chdir(tmp_path)

    valid, invalid, _ = parse_repo_urls(target)

    assert valid == [os.path.realpath(tmp_path / folder)]
    assert invalid == []


def test_comments_and_url_fragments_are_still_dropped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    text = "# heading\nowner/repo # trailing note\nhttps://github.com/acme/app#readme\n\t# indented\n"

    valid, invalid, _ = parse_repo_urls(text)

    assert valid == ["https://github.com/acme/app", "https://github.com/owner/repo"]
    assert invalid == []


@pytest.mark.parametrize("target", ["owner/..", "owner/.", "../..", "./."])
def test_dot_segments_are_not_a_repository_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str) -> None:
    monkeypatch.chdir(tmp_path)

    valid, _, _ = parse_repo_urls(target)

    assert all(not entry.startswith("https://") for entry in valid)


@pytest.mark.parametrize("line, expected_ips, expected_urls", [
    ("http://185.220.101.1/bins/x86", [], ["http://185.220.101.1/bins/x86"]),
    ("http://185.220.101.1:8080/bins/x86", [], ["http://185.220.101.1:8080/bins/x86"]),
    ("185.220.101.1:8080", ["185.220.101.1"], []),
    ("[2001:db8::1]:8443", ["2001:db8::1"], []),
    ("http://[2001:db8::1]/x", [], ["http://[2001:db8::1]/x"]),
    ("https://xn--e1afmkfd.xn--p1ai/login", [], ["https://xn--e1afmkfd.xn--p1ai/login"]),
    ("hxxp://evil[.]com/a", [], ["http://evil.com/a"]),
    ("hxxps://evil[dot]com/a", [], ["https://evil.com/a"]),
    ("hxxp[://]evil(.)com", [], ["http://evil.com"]),
    ("1.2.3[.]4", ["1.2.3.4"], []),
    ("evil[.]com", [], ["https://evil.com"]),
])
def test_parse_targets_accepts_common_indicator_shapes(line: str, expected_ips: list, expected_urls: list) -> None:
    ips, urls = parse_targets(line)

    assert ips == expected_ips
    assert urls == expected_urls


@pytest.mark.parametrize("line", ["http://999.1.1.1/x", "http://185.220.101.1:99999/x", "http://[2001:db8::zz]/x", "127.0.0.1.1"])
def test_parse_targets_still_refuses_malformed_hosts(line: str) -> None:
    assert parse_targets(line) == ([], [])


def test_classify_targets_returns_the_lines_it_refused() -> None:
    text = "8.8.8.8\nnot_a_target\nhxxp://evil[.]com/a # campaign\nhttp://[broken/x\n"

    ips, urls, rejected = classify_targets(text)

    assert ips == ["8.8.8.8"]
    assert urls == ["http://evil.com/a"]
    assert rejected == ["not_a_target", "http://[broken/x"]


def with_code_points(template: str, *code_points: int) -> str:
    return template.format(*(chr(code_point) for code_point in code_points))


@pytest.mark.parametrize("text, expected", [
    (with_code_points("https://g{0}{0}gle.com/", 0x03BF), "Punycode/Cyrillic"),
    (with_code_points("https://paypa{0}.com", 0x217C), "Punycode/Cyrillic"),
    (with_code_points("https://example.com/{0}gpj.exe", 0x202D), "RTLO"),
    (with_code_points("https://example.com/{0}a{1}", 0x2066, 0x2069), "RTLO"),
    (with_code_points("https://exam{0}ple.com/", 0x200B), "Caractere invisível"),
    (with_code_points("https://ru.wikipedia.org/wiki/{0}{1}{2}", 0x0420, 0x0443, 0x0441), None),
    ("https://example.com/download/xn--file.zip", None),
    ("https://user@example.com:8443/path", None),
    (with_code_points("https://user@{0}xample.com/", 0x0435), "Punycode/Cyrillic"),
    ("sub.xn--80ak6aa92e.com/login", "Punycode/Cyrillic"),
    (with_code_points("m{0}nchen.de", 0x00FC), None),
])
def test_visual_spoofing_looks_at_the_host_and_at_hidden_characters(text: str, expected: Optional[str]) -> None:
    assert detect_visual_spoofing(text) == expected


def test_new_file_in_an_existing_folder_is_writable(tmp_path: Path) -> None:
    assert is_file_writable(str(tmp_path / "report.xlsx")) is True


def test_existing_folder_is_not_a_writable_file(tmp_path: Path) -> None:
    folder = tmp_path / "reports"
    folder.mkdir()

    assert is_file_writable(str(folder)) is False


def test_path_below_a_regular_file_is_not_writable(tmp_path: Path) -> None:
    blocker = tmp_path / "notes.txt"
    blocker.write_text("x", encoding="utf-8")

    assert is_file_writable(str(blocker / "report.xlsx")) is False
    assert is_file_writable(str(blocker / "deeper" / "report.xlsx")) is False


def test_missing_parent_folders_are_created_for_the_report(tmp_path: Path) -> None:
    target = tmp_path / "out" / "2026" / "report.xlsx"

    assert is_file_writable(str(target)) is True
    assert target.parent.is_dir()


@pytest.fixture
def keyring_store(monkeypatch: pytest.MonkeyPatch) -> Dict[str, str]:
    from threatdeflect.utils import utils

    store: Dict[str, str] = {}

    def delete(service: str, name: str) -> None:
        del store[name]

    monkeypatch.setattr(utils.keyring, "get_password", lambda service, name: store.get(name))
    monkeypatch.setattr(utils.keyring, "delete_password", delete)
    return store


def test_stored_secret_ignores_the_environment(keyring_store: Dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    from threatdeflect.utils import utils

    stored_value = "kept-" + "in-keyring"
    monkeypatch.setenv("THREATDEFLECT_VIRUSTOTAL_API_KEY", "from-" + "env")
    keyring_store["virustotal_api_key"] = stored_value

    assert utils.get_stored_secret("virustotal_api_key") == stored_value
    assert utils.get_stored_secret("shodan_api_key") is None


def test_delete_secret_removes_the_stored_value(keyring_store: Dict[str, str]) -> None:
    from threatdeflect.utils import utils

    keyring_store["github_api_key"] = "stored-" + "value"

    assert utils.delete_secret("github_api_key") is True
    assert keyring_store == {}
    assert utils.delete_secret("github_api_key") is True


def test_secret_helpers_survive_a_broken_keyring(keyring_store: Dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    from threatdeflect.utils import utils

    def broken(*args: str) -> None:
        raise RuntimeError("secret service not available")

    keyring_store["github_api_key"] = "stored-" + "value"
    monkeypatch.setattr(utils.keyring, "delete_password", broken)
    assert utils.delete_secret("github_api_key") is False

    monkeypatch.setattr(utils.keyring, "get_password", broken)
    assert utils.get_stored_secret("github_api_key") is None
    assert utils.delete_secret("github_api_key") is True
