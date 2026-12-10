import json
import logging
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import MagicMock, patch

import pytest
import requests
from PySide6.QtCore import Qt, QThread
from PySide6.QtWidgets import QLabel, QPushButton

import threatdeflect
from threatdeflect.api.api_client import ApiClient
from threatdeflect.ui.main_gui import SettingsDialog, format_api_usage
from threatdeflect.ui.translations import T

FAKE_KEY = "f" * 64
VT_USER_URL = f"https://www.virustotal.com/api/v3/users/{FAKE_KEY}"


def build_response(status: int, payload: Optional[Dict[str, Any]], url: str) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response._content = json.dumps(payload).encode() if payload is not None else b""
    response.headers["Content-Type"] = "application/json"
    response.url = url
    return response


@pytest.fixture
def client() -> ApiClient:
    with patch("threatdeflect.api.api_client.get_secret", return_value=None):
        api = ApiClient()
    api.vt_api_key = FAKE_KEY
    return api


def test_vt_usage_reads_daily_quota_of_the_key_owner(client: ApiClient) -> None:
    payload = {"data": {"attributes": {"quotas": {"api_requests_daily": {"allowed": 500, "used": 12}}}}}
    calls: List[Tuple[str, str, Dict[str, str]]] = []

    def fake_request(method: str, url: str, **kwargs: Any) -> requests.Response:
        calls.append((method, url, kwargs.get("headers", {})))
        return build_response(200, payload, url)

    with patch.object(client.session, "request", side_effect=fake_request):
        usage = client._get_vt_usage()

    assert usage == {"daily_used": 12, "daily_allowed": 500}
    assert calls == [("GET", VT_USER_URL, {"x-apikey": FAKE_KEY})]


def test_vt_usage_not_found_is_reported_instead_of_zero(client: ApiClient) -> None:
    not_found = build_response(404, {"error": {"code": "NotFoundError"}}, VT_USER_URL)
    with patch.object(client.session, "request", return_value=not_found):
        usage = client._get_vt_usage()

    assert usage == {"error": "indisponível", "configured": True}


def test_vt_usage_without_quota_block_is_reported(client: ApiClient) -> None:
    empty_user = build_response(200, {"data": {"attributes": {}}}, VT_USER_URL)
    with patch.object(client.session, "request", return_value=empty_user):
        usage = client._get_vt_usage()

    assert usage == {"error": "indisponível", "configured": True}


def test_rejected_key_fails_fast_without_retries(client: ApiClient) -> None:
    rejected = build_response(401, {"error": {"code": "WrongCredentialsError"}}, VT_USER_URL)
    sleeps: List[float] = []
    with patch.object(client.session, "request", return_value=rejected) as request, \
            patch("threatdeflect.api.api_client.time.sleep", side_effect=sleeps.append):
        usage = client._get_vt_usage()

    assert usage == {"error": "chave recusada", "configured": True}
    assert request.call_count == 1
    assert sleeps == []


def test_server_errors_are_still_retried(client: ApiClient) -> None:
    unavailable = build_response(503, None, VT_USER_URL)
    with patch.object(client.session, "request", return_value=unavailable) as request, \
            patch("threatdeflect.api.api_client.time.sleep"):
        result = client._make_request("GET", VT_USER_URL)

    assert result is None
    assert request.call_count == 3


def test_vt_usage_without_key_is_not_configured(client: ApiClient) -> None:
    client.vt_api_key = None
    assert client._get_vt_usage() == {"error": "Chave não configurada"}


def test_vt_usage_never_logs_the_key(client: ApiClient, caplog: pytest.LogCaptureFixture) -> None:
    with patch.object(client.session, "request", side_effect=requests.exceptions.ConnectionError(VT_USER_URL)), \
            patch("threatdeflect.api.api_client.time.sleep"), caplog.at_level(logging.DEBUG):
        usage = client._get_vt_usage()

    assert usage == {"error": "indisponível", "configured": True}
    assert caplog.records
    assert FAKE_KEY not in caplog.text


def test_shodan_and_github_failures_with_key_are_reported(client: ApiClient) -> None:
    client.shodan_api_key = "shodan-test-key"
    client.github_api_key = "github-test-key"
    rejected = build_response(401, {"error": "Unauthorized"}, "https://api.shodan.io/api-info")
    with patch.object(client.session, "request", return_value=rejected):
        assert client._get_shodan_usage() == {"error": "chave recusada", "configured": True}
        assert client._get_github_usage() == {"error": "chave recusada", "configured": True}


def test_gitlab_rejected_token_is_not_reported_as_missing_project(client: ApiClient) -> None:
    client.gitlab_api_key = "glpat-test-token"
    rejected = build_response(401, {"message": "401 Unauthorized"}, "https://gitlab.com/api/v4/projects/acme%2Fapi")
    with patch.object(client.session, "request", return_value=rejected):
        result = client.list_repository_files("https://gitlab.com/acme/api")

    assert result == {"error": "Token do GitLab recusado ou sem acesso ao projeto"}


def test_gitlab_missing_project_keeps_its_message(client: ApiClient) -> None:
    missing = build_response(404, {"message": "404 Project Not Found"}, "https://gitlab.com/api/v4/projects/acme%2Fapi")
    with patch.object(client.session, "request", return_value=missing):
        result = client.list_repository_files("https://gitlab.com/acme/api")

    assert result == {"error": "Projeto GitLab não encontrado"}


def test_format_usage_shows_quota_and_hides_services_without_key() -> None:
    text = format_api_usage({
        "virustotal": {"daily_used": 12, "daily_allowed": 500},
        "shodan": {"error": "Chave não configurada"},
        "github": {"remaining": 4809, "limit": 5000, "resets_at": "16:49:31"},
    })
    assert text == "VT: 12/500 (diário) | GitHub: 4809/5000 (Reseta às 16:49:31)"


def test_format_usage_explains_failures_of_configured_keys() -> None:
    text = format_api_usage({
        "virustotal": {"error": "chave recusada", "configured": True},
        "shodan": {"remaining": 100, "allowed": 100},
        "github": {"error": "indisponível", "configured": True},
    })
    assert text == "VT: chave recusada | Shodan: 100 restantes | GitHub: indisponível"


def test_format_usage_without_data_asks_to_check_keys() -> None:
    assert format_api_usage({}) == "Não foi possível buscar dados de uso. Verifique as chaves de API."


TYPED_KEY = "typed-key-0123456789"

KeyPlacement = Callable[[str, Dict[str, Any]], bool]

SERVICE_CASES: List[Tuple[str, Dict[str, Any], KeyPlacement]] = [
    ("virustotal", {"data": {"attributes": {"quotas": {"api_requests_daily": {"allowed": 500, "used": 12}}}}},
     lambda url, kwargs: url.endswith(f"/users/{TYPED_KEY}") and kwargs["headers"]["x-apikey"] == TYPED_KEY),
    ("abuseipdb", {"data": {"ipAddress": "8.8.8.8"}},
     lambda url, kwargs: "abuseipdb" in url and kwargs["headers"]["Key"] == TYPED_KEY),
    ("urlhaus", {"query_status": "no_results"},
     lambda url, kwargs: "urlhaus" in url and kwargs["headers"]["Auth-Key"] == TYPED_KEY),
    ("malwarebazaar", {"query_status": "hash_not_found"},
     lambda url, kwargs: "mb-api" in url and kwargs["headers"]["Auth-Key"] == TYPED_KEY),
    ("shodan", {"query_credits": 100},
     lambda url, kwargs: "shodan" in url and kwargs["params"]["key"] == TYPED_KEY),
    ("github", {"resources": {"core": {"limit": 5000, "remaining": 4999}}},
     lambda url, kwargs: "api.github.com" in url and kwargs["headers"]["Authorization"] == f"token {TYPED_KEY}"),
    ("gitlab", {"id": 1, "username": "someone"},
     lambda url, kwargs: url.startswith("https://gitlab.com/") and kwargs["headers"]["PRIVATE-TOKEN"] == TYPED_KEY),
]
SERVICES = [case[0] for case in SERVICE_CASES]

KEY_CHECK_STRINGS = [
    "test_key_button", "key_test_running", "key_test_valid", "key_test_valid_quota", "key_test_valid_host",
    "key_test_rejected", "key_test_rejected_host", "key_test_unavailable", "key_test_empty",
]


@pytest.mark.parametrize("service,payload,placement", SERVICE_CASES, ids=SERVICES)
def test_key_check_accepts_a_valid_key_sent_in_the_right_place(
    client: ApiClient, service: str, payload: Dict[str, Any], placement: KeyPlacement
) -> None:
    calls: List[Tuple[str, Dict[str, Any]]] = []

    def fake_request(method: str, url: str, **kwargs: Any) -> requests.Response:
        calls.append((url, kwargs))
        return build_response(200, payload, url)

    with patch.object(client.session, "request", side_effect=fake_request):
        result = client.check_api_key(service, f"  {TYPED_KEY} ")

    assert result["status"] == "valid"
    assert len(calls) == 1
    assert placement(*calls[0])


def test_key_check_reports_virustotal_daily_quota(client: ApiClient) -> None:
    payload = SERVICE_CASES[0][1]
    with patch.object(client.session, "request", return_value=build_response(200, payload, VT_USER_URL)):
        assert client.check_api_key("virustotal", TYPED_KEY) == {"status": "valid", "used": 12, "allowed": 500}


def test_key_check_virustotal_without_quota_block_is_still_valid(client: ApiClient) -> None:
    payload = {"data": {"id": "someone", "type": "user", "attributes": {}}}
    with patch.object(client.session, "request", return_value=build_response(200, payload, VT_USER_URL)):
        assert client.check_api_key("virustotal", TYPED_KEY) == {"status": "valid"}


def test_key_check_gitlab_names_the_host_it_was_checked_against(client: ApiClient) -> None:
    accepted = build_response(200, {"id": 1}, "https://gitlab.com/api/v4/user")
    rejected = build_response(401, {"message": "401 Unauthorized"}, "https://gitlab.com/api/v4/user")
    with patch.object(client.session, "request", side_effect=[accepted, rejected]):
        assert client.check_api_key("gitlab", TYPED_KEY) == {"status": "valid", "host": "gitlab.com"}
        assert client.check_api_key("gitlab", TYPED_KEY) == {"status": "rejected", "host": "gitlab.com"}


@pytest.mark.parametrize("service", SERVICES)
@pytest.mark.parametrize("status_code", [401, 403])
def test_key_check_rejected_key_answers_at_once(client: ApiClient, service: str, status_code: int) -> None:
    rejected = build_response(status_code, {"error": "denied"}, "https://example.invalid/")
    with patch.object(client.session, "request", return_value=rejected) as request, \
            patch("threatdeflect.api.api_client.time.sleep") as sleep:
        assert client.check_api_key(service, TYPED_KEY)["status"] == "rejected"
    assert request.call_count == 1
    sleep.assert_not_called()


@pytest.mark.parametrize("service", ["urlhaus", "malwarebazaar"])
def test_key_check_abuse_ch_unknown_key_answer_is_rejected(client: ApiClient, service: str) -> None:
    answer = build_response(200, {"query_status": "unknown_auth_key"}, "https://abuse.ch/")
    with patch.object(client.session, "request", return_value=answer):
        assert client.check_api_key(service, TYPED_KEY) == {"status": "rejected"}


@pytest.mark.parametrize("failure", [
    requests.exceptions.ConnectionError("down"),
    requests.exceptions.Timeout("slow"),
])
def test_key_check_unreachable_service_is_unavailable(client: ApiClient, failure: Exception) -> None:
    with patch.object(client.session, "request", side_effect=failure) as request, \
            patch("threatdeflect.api.api_client.time.sleep"):
        assert client.check_api_key("shodan", TYPED_KEY) == {"status": "unavailable"}
    assert request.call_count == 1


def test_key_check_quota_exhausted_is_not_reported_as_rejected(client: ApiClient) -> None:
    throttled = build_response(429, {"error": {"code": "QuotaExceededError"}}, VT_USER_URL)
    with patch.object(client.session, "request", return_value=throttled), \
            patch("threatdeflect.api.api_client.time.sleep"):
        assert client.check_api_key("virustotal", TYPED_KEY) == {"status": "unavailable"}


def test_key_check_empty_key_makes_no_request(client: ApiClient) -> None:
    with patch.object(client.session, "request") as request:
        assert client.check_api_key("virustotal", "   ") == {"status": "empty"}
    request.assert_not_called()


def test_key_check_never_logs_the_typed_key(client: ApiClient, caplog: pytest.LogCaptureFixture) -> None:
    rejected = build_response(401, {"error": TYPED_KEY}, f"https://api.shodan.io/api-info?key={TYPED_KEY}")
    with patch("threatdeflect.api.api_client.time.sleep"), caplog.at_level(logging.DEBUG):
        with patch.object(client.session, "request", side_effect=requests.exceptions.ConnectionError(TYPED_KEY)):
            for service in SERVICES:
                client.check_api_key(service, TYPED_KEY)
        with patch.object(client.session, "request", return_value=rejected):
            for service in SERVICES:
                client.check_api_key(service, TYPED_KEY)

    assert caplog.records
    assert TYPED_KEY not in caplog.text


def test_key_check_strings_exist_in_every_language() -> None:
    lang_dir = Path(threatdeflect.__file__).parent / "assets" / "lang"
    lang_files = sorted(lang_dir.glob("*.json"))
    assert len(lang_files) >= 2
    for lang_file in lang_files:
        strings = json.loads(lang_file.read_text(encoding="utf-8"))
        missing = [key for key in KEY_CHECK_STRINGS if not strings.get(key)]
        assert not missing, f"{lang_file.name}: {missing}"
        assert "—" not in "".join(strings[key] for key in KEY_CHECK_STRINGS)


def open_settings_with(qtbot: Any, result: Dict[str, Any]) -> Tuple[SettingsDialog, MagicMock]:
    api_instance = MagicMock()
    api_instance.check_api_key.return_value = result
    with patch("threatdeflect.ui.main_gui.get_secret", return_value=None):
        dialog = SettingsDialog()
    qtbot.addWidget(dialog)
    return dialog, api_instance


def click_check(qtbot: Any, dialog: SettingsDialog, service: str, api_instance: MagicMock) -> QLabel:
    button = dialog.findChild(QPushButton, f"test_key_{service}")
    label = dialog.findChild(QLabel, f"key_result_{service}")
    assert button is not None and label is not None
    with patch("threatdeflect.ui.main_gui.ApiClient", return_value=api_instance):
        qtbot.mouseClick(button, Qt.LeftButton)
        qtbot.waitUntil(button.isEnabled, timeout=3000)
        qtbot.waitUntil(lambda: not any(thread.isRunning() for thread in dialog.findChildren(QThread)), timeout=3000)
    return label


def test_settings_check_button_shows_virustotal_quota(qtbot: Any) -> None:
    dialog, api_instance = open_settings_with(qtbot, {"status": "valid", "used": 12, "allowed": 500})
    dialog.vt_key_entry.setText(TYPED_KEY)

    label = click_check(qtbot, dialog, "virustotal", api_instance)

    api_instance.check_api_key.assert_called_once_with("virustotal", TYPED_KEY)
    assert label.text() == T("key_test_valid_quota", used=12, allowed=500)


def test_settings_check_button_names_the_gitlab_host(qtbot: Any) -> None:
    dialog, api_instance = open_settings_with(qtbot, {"status": "rejected", "host": "gitlab.com"})
    dialog.gitlab_key_entry.setText(TYPED_KEY)

    label = click_check(qtbot, dialog, "gitlab", api_instance)

    assert label.text() == T("key_test_rejected_host", host="gitlab.com")


def test_settings_check_button_reports_unreachable_service(qtbot: Any) -> None:
    dialog, api_instance = open_settings_with(qtbot, {"status": "unavailable"})
    dialog.abuse_key_entry.setText(TYPED_KEY)

    label = click_check(qtbot, dialog, "abuseipdb", api_instance)

    assert label.text() == T("key_test_unavailable")


def test_settings_check_button_survives_a_failing_client(qtbot: Any) -> None:
    dialog, api_instance = open_settings_with(qtbot, {})
    api_instance.check_api_key.side_effect = RuntimeError(TYPED_KEY)
    dialog.mb_key_entry.setText(TYPED_KEY)

    label = click_check(qtbot, dialog, "malwarebazaar", api_instance)

    assert label.text() == T("key_test_unavailable")


def test_settings_check_button_with_empty_field_asks_for_the_key(qtbot: Any) -> None:
    dialog, api_instance = open_settings_with(qtbot, {"status": "valid"})
    dialog.shodan_key_entry.setText("   ")

    label = click_check(qtbot, dialog, "shodan", api_instance)

    api_instance.check_api_key.assert_not_called()
    assert label.text() == T("key_test_empty")


def test_editing_the_key_clears_the_previous_result(qtbot: Any) -> None:
    dialog, api_instance = open_settings_with(qtbot, {"status": "rejected"})
    dialog.github_key_entry.setText(TYPED_KEY)
    label = click_check(qtbot, dialog, "github", api_instance)
    assert label.text() == T("key_test_rejected")

    qtbot.keyClicks(dialog.github_key_entry, "x")

    assert label.text() == ""
