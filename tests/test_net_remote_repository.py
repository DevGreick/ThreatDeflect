import json
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import patch

import pytest
import requests

from threatdeflect.api.api_client import ApiClient
from threatdeflect.core import cache_manager
from threatdeflect.core.cache_manager import CacheManager
from threatdeflect.core.repository_analyzer import RepositoryAnalyzer

Handler = Callable[[str, str, Dict[str, Any]], requests.Response]

REPO_URL = "https://github.com/acme/app"
API_ROOT = "https://api.github.com/repos/acme/app"
BLOB_SHA = "a" * 40
AWS_KEY_LINE = "const accessKeyId = '" + "AKIA" + "Z7QM4KXV2HJD5NPR" + "';"


class FakeSession:
    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.calls: List[Tuple[str, str, Dict[str, Any]]] = []
        self.headers: Dict[str, str] = {}

    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        self.calls.append((method, url, kwargs))
        return self.handler(method, url, kwargs)

    def get(self, url: str, **kwargs: Any) -> requests.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> requests.Response:
        return self.request("POST", url, **kwargs)


def make_response(
    status: int,
    body: bytes = b"",
    headers: Optional[Dict[str, str]] = None,
    payload: Any = None,
    url: str = API_ROOT,
) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response._content = json.dumps(payload).encode() if payload is not None else body
    response._content_consumed = True
    response.url = url
    if payload is not None:
        response.headers["Content-Type"] = "application/json"
    response.headers.update(headers or {})
    return response


def make_client(handler: Handler) -> ApiClient:
    with patch("threatdeflect.api.api_client.get_secret", return_value=None):
        client = ApiClient()
    client.ai_endpoint = None
    client.session = FakeSession(handler)
    return client


def github_file(path: str = "src/config.js") -> Dict[str, Any]:
    return {
        "name": path.rsplit("/", 1)[-1],
        "path": path,
        "sha": BLOB_SHA,
        "type": "file",
        "platform": "github",
        "item_url": f"{API_ROOT}/git/blobs/{BLOB_SHA}",
    }


@pytest.fixture(autouse=True)
def clean_failure_registry() -> Any:
    cache_manager._FAILED_DOWNLOADS.clear()
    yield
    cache_manager._FAILED_DOWNLOADS.clear()


@pytest.fixture
def no_sleep() -> Any:
    with patch("threatdeflect.api.api_client.time.sleep") as sleeper:
        yield sleeper


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def test_refused_download_is_reported_as_failure(no_sleep: Any) -> None:
    client = make_client(lambda method, url, kwargs: make_response(403, b"forbidden"))
    file_info = github_file()

    assert client.get_repository_file_content(file_info) is None
    assert file_info["fetch_error"] == "HTTP 403"


def test_successful_download_carries_no_failure(no_sleep: Any) -> None:
    client = make_client(lambda method, url, kwargs: make_response(200, AWS_KEY_LINE.encode()))
    file_info = github_file()
    file_info["fetch_error"] = "HTTP 503"

    assert client.get_repository_file_content(file_info) == AWS_KEY_LINE
    assert "fetch_error" not in file_info


def test_oversized_file_is_skipped_without_failure(no_sleep: Any) -> None:
    too_large = {"Content-Length": str(ApiClient.MAX_CONTENT_SIZE + 1)}
    client = make_client(lambda method, url, kwargs: make_response(200, b"x", headers=too_large))
    file_info = github_file()

    assert client.get_repository_file_content(file_info) is None
    assert "fetch_error" not in file_info


def test_transient_failures_are_retried(no_sleep: Any) -> None:
    answers = [
        make_response(503),
        requests.exceptions.ConnectionError("reset"),
        make_response(200, AWS_KEY_LINE.encode()),
    ]

    def handler(method: str, url: str, kwargs: Dict[str, Any]) -> requests.Response:
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    client = make_client(handler)
    file_info = github_file()

    assert client.get_repository_file_content(file_info) == AWS_KEY_LINE
    assert "fetch_error" not in file_info
    assert len(client.session.calls) == 3
    assert all(kwargs.get("timeout") for _, _, kwargs in client.session.calls)


def test_persistent_failure_gives_up_after_bounded_attempts(no_sleep: Any) -> None:
    client = make_client(lambda method, url, kwargs: make_response(502))
    file_info = github_file()

    assert client.get_repository_file_content(file_info) is None
    assert file_info["fetch_error"] == "HTTP 502"
    assert len(client.session.calls) == 3
    assert no_sleep.call_count == 2


def test_retry_after_is_honoured(no_sleep: Any) -> None:
    answers = [make_response(429, headers={"Retry-After": "7"}), make_response(200, b"ok")]
    client = make_client(lambda method, url, kwargs: answers.pop(0))

    assert client.get_repository_file_content(github_file()) == "ok"
    no_sleep.assert_called_once_with(7.0)


def test_exhausted_rate_limit_stops_further_requests(no_sleep: Any) -> None:
    exhausted = {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(int(time.time()) + 3600)}
    client = make_client(lambda method, url, kwargs: make_response(403, headers=exhausted))
    first, second = github_file("a.js"), github_file("b.js")

    assert client.get_repository_file_content(first) is None
    assert client.get_repository_file_content(second) is None

    assert first["fetch_error"] == "rate limit"
    assert second["fetch_error"] == "rate limit"
    assert len(client.session.calls) == 1
    no_sleep.assert_not_called()


def test_rate_limit_of_one_host_does_not_block_another(no_sleep: Any) -> None:
    exhausted = {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(int(time.time()) + 3600)}

    def handler(method: str, url: str, kwargs: Dict[str, Any]) -> requests.Response:
        if "api.github.com" in url:
            return make_response(403, headers=exhausted)
        return make_response(200, b"gitlab body")

    client = make_client(handler)
    gitlab_file = {
        "name": "a.py", "path": "a.py", "sha": "b" * 40, "type": "file", "platform": "gitlab",
        "project_id": 7, "default_branch": "main", "gitlab_host": "gitlab.com",
    }

    assert client.get_repository_file_content(github_file()) is None
    assert client.get_repository_file_content(gitlab_file) == "gitlab body"


def test_missing_download_address_is_a_failure(no_sleep: Any) -> None:
    client = make_client(lambda method, url, kwargs: make_response(200, b"never"))
    file_info = {"name": "a.js", "path": "a.js", "sha": BLOB_SHA, "platform": "github"}

    assert client.get_repository_file_content(file_info) is None
    assert file_info["fetch_error"]
    assert client.session.calls == []


def scan_once(client: ApiClient) -> Tuple[Dict[str, Any], List[str]]:
    cache = CacheManager(REPO_URL)
    try:
        analyzer = RepositoryAnalyzer(REPO_URL, client, None, cache.get_cached_results(), offline=True)
        listing = [github_file()]
        with patch.object(client, "list_repository_files", return_value=listing):
            results, state = analyzer.run_analysis()
        cache.update_cache(state)
        return results, sorted(cache.get_cached_results())
    finally:
        cache.close()


def test_file_that_failed_to_download_is_not_cached_as_clean(isolated_home: Path, no_sleep: Any) -> None:
    blocked = make_client(lambda method, url, kwargs: make_response(403, b"rate limited"))
    first_results, first_cache = scan_once(blocked)

    assert first_results["findings"] == []
    assert first_cache == []

    working = make_client(lambda method, url, kwargs: make_response(200, AWS_KEY_LINE.encode()))
    second_results, second_cache = scan_once(working)

    assert [finding["type"] for finding in second_results["findings"]] == ["AWS Key"]
    assert second_results["stats"]["files_cached"] == 0
    assert second_cache == ["src/config.js"]

    third_results, _ = scan_once(working)
    assert [finding["type"] for finding in third_results["findings"]] == ["AWS Key"]
    assert third_results["stats"]["files_cached"] == 1


def github_tree_handler(blobs: Dict[str, str], bodies: Dict[str, bytes], branch: str = "dev") -> Handler:
    tree = [{"path": path, "type": "blob", "sha": sha} for path, sha in blobs.items()]

    def handler(method: str, url: str, kwargs: Dict[str, Any]) -> requests.Response:
        if url == API_ROOT:
            return make_response(200, payload={"default_branch": "main"})
        if url == f"{API_ROOT}/git/ref/heads/{branch}":
            return make_response(200, payload={"object": {"sha": "c" * 40}})
        if url == f"{API_ROOT}/git/trees/{'c' * 40}":
            return make_response(200, payload={"truncated": False, "tree": tree})
        for sha, body in bodies.items():
            if url == f"{API_ROOT}/git/blobs/{sha}":
                return make_response(200, body)
        return make_response(404, payload={"message": "Not Found"})

    return handler


def test_branch_scan_downloads_the_listed_blobs(no_sleep: Any) -> None:
    blobs = {"only_on_dev.py": "1" * 40, "shared.py": "2" * 40}
    bodies = {"1" * 40: b"dev only", "2" * 40: b"dev version"}
    client = make_client(github_tree_handler(blobs, bodies))

    files = client.list_repository_files(f"{REPO_URL}/tree/dev")
    contents = {info["path"]: client.get_repository_file_content(info) for info in files}

    assert contents == {"only_on_dev.py": "dev only", "shared.py": "dev version"}
    assert all("fetch_error" not in info for info in files)


@pytest.mark.parametrize("path", ["conf/prod#1.env", "a?ref=x.txt", "docs/100%41.md", "notes/my file.txt"])
def test_special_characters_in_file_names_do_not_change_the_download(no_sleep: Any, path: str) -> None:
    sha = "3" * 40
    client = make_client(github_tree_handler({path: sha}, {sha: b"payload"}, branch="main"))

    files = client.list_repository_files(REPO_URL)

    assert [info["path"] for info in files] == [path]
    assert client.get_repository_file_content(files[0]) == "payload"
    method, url, kwargs = client.session.calls[-1]
    assert url == f"{API_ROOT}/git/blobs/{sha}"
    assert "raw" in kwargs["headers"]["Accept"]


def test_subdirectory_listing_encodes_directory_names(no_sleep: Any) -> None:
    def entry(kind: str, path: str) -> Dict[str, Any]:
        return {"type": kind, "name": path.rsplit("/", 1)[-1], "path": path, "sha": "4" * 40,
                "url": f"{API_ROOT}/contents/{path}?ref=dev"}

    def handler(method: str, url: str, kwargs: Dict[str, Any]) -> requests.Response:
        if url == f"{API_ROOT}/contents/my%20src":
            return make_response(200, payload=[entry("dir", "my src/a#b"), entry("file", "my src/top.py")])
        if url == f"{API_ROOT}/contents/my%20src/a%23b":
            return make_response(200, payload=[entry("file", "my src/a#b/inner.py")])
        return make_response(404, payload={"message": "Not Found"})

    client = make_client(handler)

    files = client.list_repository_files(f"{REPO_URL}/tree/dev/my%20src")

    assert sorted(info["path"] for info in files) == ["my src/a#b/inner.py", "my src/top.py"]
    assert all(kwargs["params"] == {"ref": "dev"} for _, _, kwargs in client.session.calls)


def padded_tree(count: int) -> Dict[str, str]:
    blobs = {f"aaa/{index:05d}.txt": f"{index:040x}" for index in range(count - 1)}
    blobs["src/install.js"] = "f" * 40
    return blobs


def test_listing_cut_at_the_file_cap_says_so(no_sleep: Any) -> None:
    client = make_client(github_tree_handler(padded_tree(5001), {}, branch="main"))

    files = client.list_repository_files(REPO_URL)

    assert isinstance(files, list)
    assert len(files) == 5000
    assert files.truncated is True
    assert files.total_files == 5001


def test_listing_within_the_file_cap_is_complete(no_sleep: Any) -> None:
    client = make_client(github_tree_handler(padded_tree(5000), {}, branch="main"))

    files = client.list_repository_files(REPO_URL)

    assert len(files) == 5000
    assert files.truncated is False
    assert files[-1]["path"] == "src/install.js"


def contents_entry(kind: str, path: str) -> Dict[str, Any]:
    return {"type": kind, "name": path.rsplit("/", 1)[-1], "path": path, "sha": "5" * 40,
            "url": f"{API_ROOT}/contents/{path}?ref=dev"}


def test_directory_that_cannot_be_listed_is_an_error(no_sleep: Any) -> None:
    def handler(method: str, url: str, kwargs: Dict[str, Any]) -> requests.Response:
        if url == f"{API_ROOT}/contents/app":
            return make_response(200, payload=[contents_entry("file", "app/README.md"), contents_entry("dir", "app/src")])
        return make_response(403, payload={"message": "secondary rate limit"})

    client = make_client(handler)

    result = client.list_repository_files(f"{REPO_URL}/tree/dev/app")

    assert isinstance(result, dict)
    assert "Listagem incompleta" in result["error"]
    assert "app/src" in result["error"]


def test_directory_listing_cut_at_the_file_cap_says_so(no_sleep: Any) -> None:
    def handler(method: str, url: str, kwargs: Dict[str, Any]) -> requests.Response:
        entries = [contents_entry("file", f"app/{index}.py") for index in range(5001)]
        return make_response(200, payload=entries)

    client = make_client(handler)

    files = client.list_repository_files(f"{REPO_URL}/tree/dev/app")

    assert len(files) == 5000
    assert files.truncated is True


GITLAB_PROJECT_URL = "https://gitlab.com/api/v4/projects/acme%2Fapp"
GITLAB_TREE_URL = "https://gitlab.com/api/v4/projects/7/repository/tree"


def gitlab_page(page: int, size: int = 100) -> List[Dict[str, Any]]:
    return [{"id": f"{page:020d}{index:020d}", "name": f"{index}.py", "path": f"p{page}/{index}.py", "type": "blob"}
            for index in range(size)]


def gitlab_handler(tree_page: Callable[[int], requests.Response]) -> Handler:
    def handler(method: str, url: str, kwargs: Dict[str, Any]) -> requests.Response:
        if url == GITLAB_PROJECT_URL:
            return make_response(200, payload={"id": 7, "default_branch": "main"})
        if url == GITLAB_TREE_URL:
            return tree_page(int(kwargs["params"]["page"]))
        return make_response(404, payload={"message": "404 Not Found"})

    return handler


def test_gitlab_page_that_cannot_be_read_is_an_error(no_sleep: Any) -> None:
    def tree_page(page: int) -> requests.Response:
        return make_response(200, payload=gitlab_page(1)) if page == 1 else make_response(503)

    client = make_client(gitlab_handler(tree_page))

    result = client.list_repository_files("https://gitlab.com/acme/app")

    assert isinstance(result, dict)
    assert "Listagem incompleta" in result["error"]


def test_gitlab_listing_cut_at_the_page_cap_says_so(no_sleep: Any) -> None:
    client = make_client(gitlab_handler(lambda page: make_response(200, payload=gitlab_page(page))))

    files = client.list_repository_files("https://gitlab.com/acme/app")

    assert len(files) == 5000
    assert files.truncated is True


def test_gitlab_listing_that_ends_on_a_full_page_is_complete(no_sleep: Any) -> None:
    def tree_page(page: int) -> requests.Response:
        return make_response(200, payload=gitlab_page(page) if page <= 2 else [])

    client = make_client(gitlab_handler(tree_page))

    files = client.list_repository_files("https://gitlab.com/acme/app")

    assert len(files) == 200
    assert files.truncated is False


def test_gitlab_project_without_files_is_an_empty_listing(no_sleep: Any) -> None:
    client = make_client(gitlab_handler(lambda page: make_response(404, payload={"message": "404 Tree Not Found"})))

    assert client.list_repository_files("https://gitlab.com/acme/app") == []


@pytest.mark.parametrize("status", [401, 403])
def test_gitlab_tree_refused_is_an_error(no_sleep: Any, status: int) -> None:
    client = make_client(gitlab_handler(lambda page: make_response(status, payload={"message": "forbidden"})))

    result = client.list_repository_files("https://gitlab.com/acme/app")

    assert isinstance(result, dict)
    assert "GitLab" in result["error"]


def test_gitlab_tree_with_unexpected_shape_is_not_iterated(no_sleep: Any) -> None:
    client = make_client(gitlab_handler(lambda page: make_response(200, payload={"message": "maintenance"})))

    assert client.list_repository_files("https://gitlab.com/acme/app") == []


def gitlab_project_handler(project_api_path: str, seen: List[Dict[str, Any]]) -> Handler:
    def handler(method: str, url: str, kwargs: Dict[str, Any]) -> requests.Response:
        if url == f"https://gitlab.com/api/v4/projects/{project_api_path}":
            return make_response(200, payload={"id": 7, "default_branch": "main"})
        if url == GITLAB_TREE_URL:
            seen.append(dict(kwargs["params"]))
            return make_response(200, payload=gitlab_page(1, size=2))
        if url.startswith("https://gitlab.com/api/v4/projects/7/repository/files/"):
            seen.append({"download": url, **dict(kwargs.get("params") or {})})
            return make_response(200, b"body")
        return make_response(404, payload={"message": "404 Not Found"})

    return handler


def test_gitlab_project_inside_a_subgroup_is_listed(no_sleep: Any) -> None:
    seen: List[Dict[str, Any]] = []
    client = make_client(gitlab_project_handler("group%2Fsubgroup%2Fproject", seen))

    files = client.list_repository_files("https://gitlab.com/group/subgroup/project")

    assert isinstance(files, list)
    assert len(files) == 2
    assert "ref" not in seen[0]


@pytest.mark.parametrize("url", ["https://gitlab.com/acme/app/-/tree/dev", "https://gitlab.com/acme/app/tree/dev"])
def test_gitlab_branch_url_lists_and_downloads_that_branch(no_sleep: Any, url: str) -> None:
    seen: List[Dict[str, Any]] = []
    client = make_client(gitlab_project_handler("acme%2Fapp", seen))

    files = client.list_repository_files(url)
    content = client.get_repository_file_content(files[0])

    assert seen[0]["ref"] == "dev"
    assert content == "body"
    assert seen[-1].get("ref") == "dev" or seen[-1]["download"].endswith("?ref=dev")


def test_gitlab_subdirectory_url_lists_only_that_directory(no_sleep: Any) -> None:
    seen: List[Dict[str, Any]] = []
    client = make_client(gitlab_project_handler("group%2Fsubgroup%2Fproject", seen))

    client.list_repository_files("https://gitlab.com/group/subgroup/project/-/tree/release-1.0/src/lib")

    assert seen[0]["ref"] == "release-1.0"
    assert seen[0]["path"] == "src/lib"


def test_gitlab_download_encodes_path_and_ref(no_sleep: Any) -> None:
    client = make_client(lambda method, url, kwargs: make_response(200, b"body"))
    file_info = {
        "name": "prod env.sh", "path": "deploy scripts/prod env+v2.sh", "sha": "6" * 40, "type": "file",
        "platform": "gitlab", "project_id": 7, "default_branch": "main", "ref": "release#1&x", "gitlab_host": "gitlab.com",
    }

    assert client.get_repository_file_content(file_info) == "body"

    _, url, _ = client.session.calls[-1]
    assert url == (
        "https://gitlab.com/api/v4/projects/7/repository/files/"
        "deploy%20scripts%2Fprod%20env%2Bv2.sh/raw?ref=release%231%26x"
    )
