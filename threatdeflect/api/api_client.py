import configparser
import ipaddress
import logging
import math
import base64
import socket
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import urlparse, quote, quote_plus, unquote
from typing import Optional, Dict, Any, List, Tuple

import requests

from threatdeflect.core.cache_manager import clear_download_failure, mark_download_failure
from threatdeflect.utils.utils import get_config_path, safe_get, get_secret

# SSL warning suppression removed: verify=True is the default (and desired),
# so there should be no InsecureRequestWarning in normal operation.

RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}
RATE_LIMIT_STATUS_CODES = {403, 429}
NON_RETRYABLE_ERRORS = (
    requests.exceptions.SSLError, requests.exceptions.InvalidURL, requests.exceptions.InvalidSchema,
    requests.exceptions.MissingSchema, requests.exceptions.InvalidHeader, requests.exceptions.InvalidJSONError,
    requests.exceptions.TooManyRedirects,
)
DOWNLOAD_ATTEMPTS = 3
MAX_DOWNLOAD_WAIT_SECONDS = 30.0
FETCH_ERROR_KEY = "fetch_error"
AI_CONTEXT_TOKENS = 8192
AI_REFUSAL_PREFIX = "Erro da IA:"
RATE_LIMIT_FAILURE = "rate limit"
REJECTED_KEY_ERRORS = ("Client Error 401", "Client Error 403")
ABUSE_CH_UNKNOWN_KEY = "unknown_auth_key"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

StopCheck = Optional[Callable[[], bool]]


def _stop_requested(should_stop: StopCheck) -> bool:
    return should_stop is not None and should_stop()


def _header_seconds(value: Optional[str]) -> Optional[float]:
    try:
        seconds = float(str(value).strip())
    except ValueError:
        return None
    return seconds if math.isfinite(seconds) and seconds >= 0 else None

class AiServiceError(Exception):
    pass


class RepositoryFileList(List[Dict[str, Any]]):
    truncated: bool = False
    total_files: Optional[int] = None


class ApiClient:
    def __init__(self) -> None:
        self.vt_api_key: Optional[str] = get_secret("virustotal_api_key")
        self.abuseipdb_api_key: Optional[str] = get_secret("abuseipdb_api_key")
        self.urlhaus_api_key: Optional[str] = get_secret("urlhaus_api_key")
        self.shodan_api_key: Optional[str] = get_secret("shodan_api_key")
        self.mb_api_key: Optional[str] = get_secret("malwarebazaar_api_key")
        self.github_api_key: Optional[str] = get_secret("github_api_key")
        self.gitlab_api_key: Optional[str] = get_secret("gitlab_api_key")
        self.ai_endpoint: Optional[str] = self._read_config('AI', 'endpoint')

        self.session = requests.Session()
        self.session.headers.update({"User-Agent": f"ThreatDeflect/{self._get_version()}"})
        self.ai_session = requests.Session()
        self.ai_session.trust_env = False
        self.ai_session.headers.update(self.session.headers)

    @staticmethod
    def _get_version() -> str:
        try:
            from importlib.metadata import version, PackageNotFoundError
            return version("threatdeflect")
        except PackageNotFoundError:
            return "3.0.0"

    def _read_config(self, section: str, key: str) -> Optional[str]:
        try:
            config = configparser.ConfigParser()
            config_path = get_config_path()
            config.read(config_path)
            return config.get(section, key, fallback=None)
        except (configparser.Error, UnicodeDecodeError, OSError) as e:
            logging.error(f"Erro ao ler config: {e}")
            return None

    @staticmethod
    def _redact_url(url: str) -> str:
        return urlparse(url)._replace(query="", fragment="").geturl()

    def _make_request(self, method: str, url: str, max_retries: int = 3, log_label: Optional[str] = None, **kwargs: Any) -> Optional[Dict[str, Any]]:
        retries = 0
        backoff_factor = 2
        safe_url = log_label or self._redact_url(url)
        while retries < max_retries:
            try:
                response = self.session.request(method, url, timeout=20, **kwargs)
                if response.status_code == 404:
                    return {"error": "Not Found", "data": {"attributes": {"stats": {"malicious": 0}}}}
                response.raise_for_status()
                if not response.content:
                    return {}
                content_type = response.headers.get('Content-Type', '')
                if 'json' not in content_type and 'javascript' not in content_type:
                    logging.warning("Unexpected Content-Type from %s: %s", safe_url, content_type)
                return response.json()
            except requests.exceptions.HTTPError as e:
                status_code = e.response.status_code if e.response is not None else 500
                if status_code in RETRYABLE_STATUS_CODES:
                    advertised = _header_seconds(e.response.headers.get("Retry-After")) if e.response is not None else None
                    wait_time = (backoff_factor ** retries) if advertised is None else advertised
                    retries += 1
                    if wait_time > MAX_DOWNLOAD_WAIT_SECONDS:
                        break
                    if retries < max_retries:
                        time.sleep(wait_time)
                else:
                    logging.warning("Client error %s from %s", status_code, safe_url)
                    return {"error": f"Client Error {status_code}"}
            except NON_RETRYABLE_ERRORS as e:
                logging.warning("Request to %s failed: %s", safe_url, type(e).__name__)
                return None
            except requests.exceptions.RequestException as e:
                logging.debug("Request error on %s (attempt %d): %s", safe_url, retries + 1, type(e).__name__)
                retries += 1
                if retries < max_retries:
                    time.sleep((backoff_factor ** (retries - 1)))
        logging.warning("Request to %s failed after %d retries.", safe_url, max_retries)
        return None

    def check_package_vulnerability(self, package_name: str, ecosystem: str, version: str = "") -> Optional[List[Dict[str, Any]]]:
        try:
            api_url = "https://api.osv.dev/v1/query"
            payload: Dict[str, Any] = {"package": {"name": package_name, "ecosystem": ecosystem}}
            if version:
                payload["version"] = version
            response = self.session.post(api_url, json=payload, timeout=10)
            if response.status_code == 200 and response.content:
                return response.json().get('vulns')
            return None
        except (requests.exceptions.RequestException, ValueError, KeyError):
            return None

    def check_ip(self, ip: str) -> Optional[Dict[str, Any]]:
        if not self.vt_api_key: return None
        return self._make_request('GET', f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", headers={"x-apikey": self.vt_api_key})

    def check_url(self, url_to_check: str) -> Optional[Dict[str, Any]]:
        if not self.vt_api_key: return None
        
        try:
            url_id = base64.urlsafe_b64encode(url_to_check.encode()).decode().strip("=")
            api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
            
            headers = {"x-apikey": self.vt_api_key}
            report = self._make_request('GET', api_url, headers=headers)
            
            if report and report.get('error') == 'Not Found':
                return {"error": "Not Found"}
                
            return report
        except (requests.exceptions.RequestException, ValueError, KeyError) as e:
            logging.error(f"Erro URL ID: {e}")
            return None

    def check_file(self, file_hash: str) -> Optional[Dict[str, Any]]:
        if not self.vt_api_key: return None
        return self._make_request('GET', f"https://www.virustotal.com/api/v3/files/{file_hash}", headers={"x-apikey": self.vt_api_key})

    def check_url_urlhaus(self, url_to_check: str) -> Optional[Dict[str, Any]]:
        if not self.urlhaus_api_key: return None
        headers = {'Auth-Key': self.urlhaus_api_key}
        data = {'url': url_to_check}
        return self._make_request('POST', 'https://urlhaus-api.abuse.ch/v1/url/', headers=headers, data=data)

    def check_hash_malwarebazaar(self, file_hash: str) -> Optional[Dict[str, Any]]:
        if not self.mb_api_key: return None
        headers = {'Auth-Key': self.mb_api_key}
        data = {'query': 'get_info', 'hash': file_hash}
        return self._make_request('POST', "https://mb-api.abuse.ch/api/v1/", headers=headers, data=data)

    def check_ip_abuseipdb(self, ip: str) -> Optional[Dict[str, Any]]:
        if not self.abuseipdb_api_key: return None
        return self._make_request('GET', 'https://api.abuseipdb.com/api/v2/check', headers={'Accept': 'application/json', 'Key': self.abuseipdb_api_key}, params={'ipAddress': ip, 'maxAgeInDays': '90'})

    def check_ip_shodan(self, ip: str) -> Optional[Dict[str, Any]]:
        if not self.shodan_api_key: return None
        # NOTE: Shodan API only supports key-based auth via query string parameter.
        # Ensure logging does not capture full request URLs to avoid leaking the API key.
        return self._make_request('GET', f"https://api.shodan.io/shodan/host/{ip}", params={'key': self.shodan_api_key})

    def check_ip_multi(self, ip: str) -> Dict[str, Any]:
        return {'virustotal': self.check_ip(ip), 'abuseipdb': self.check_ip_abuseipdb(ip), 'shodan': self.check_ip_shodan(ip)}

    def check_url_multi(self, url: str) -> Dict[str, Any]:
        return {'virustotal': self.check_url(url), 'urlhaus': self.check_url_urlhaus(url)}

    def check_file_multi(self, file_hash: str) -> Dict[str, Any]:
        return {'virustotal': self.check_file(file_hash), 'malwarebazaar': self.check_hash_malwarebazaar(file_hash)}

    def get_api_usage_stats(self) -> Dict[str, Any]:
        stats = {}
        with ThreadPoolExecutor(max_workers=3) as executor:
            future_vt = executor.submit(self._get_vt_usage)
            future_shodan = executor.submit(self._get_shodan_usage)
            future_github = executor.submit(self._get_github_usage)
            
            stats['virustotal'] = future_vt.result()
            stats['shodan'] = future_shodan.result()
            stats['github'] = future_github.result()
        return stats

    def check_api_key(self, service: str, key: str) -> Dict[str, Any]:
        key = key.strip()
        if not key:
            return {"status": "empty"}
        data: Optional[Dict[str, Any]] = None
        details: Dict[str, Any] = {}
        if service == "virustotal":
            data = self._make_request('GET', f"https://www.virustotal.com/api/v3/users/{quote(key, safe='')}", max_retries=1,
                                      log_label="https://www.virustotal.com/api/v3/users/***", headers={"x-apikey": key})
            valid = bool(data) and not data.get('error') and isinstance(data.get('data'), dict)
            daily = safe_get(data, 'data.attributes.quotas.api_requests_daily') if valid else None
            if isinstance(daily, dict) and isinstance(daily.get('used'), int) and isinstance(daily.get('allowed'), int):
                details = {"used": daily['used'], "allowed": daily['allowed']}
        elif service == "abuseipdb":
            data = self._make_request('GET', 'https://api.abuseipdb.com/api/v2/check', max_retries=1,
                                      headers={'Accept': 'application/json', 'Key': key}, params={'ipAddress': '8.8.8.8', 'maxAgeInDays': '1'})
            valid = bool(safe_get(data, 'data.ipAddress'))
        elif service == "urlhaus":
            data = self._make_request('POST', 'https://urlhaus-api.abuse.ch/v1/url/', max_retries=1,
                                      headers={'Auth-Key': key}, data={'url': 'https://example.com/'})
            valid = bool(data) and data.get('query_status') not in (None, ABUSE_CH_UNKNOWN_KEY)
        elif service == "malwarebazaar":
            data = self._make_request('POST', 'https://mb-api.abuse.ch/api/v1/', max_retries=1,
                                      headers={'Auth-Key': key}, data={'query': 'get_info', 'hash': EMPTY_SHA256})
            valid = bool(data) and data.get('query_status') not in (None, ABUSE_CH_UNKNOWN_KEY)
        elif service == "shodan":
            data = self._make_request('GET', 'https://api.shodan.io/api-info', max_retries=1, params={'key': key})
            valid = bool(data) and 'query_credits' in data
        elif service == "github":
            data = self._make_request('GET', 'https://api.github.com/rate_limit', max_retries=1, headers={"Authorization": f"token {key}"})
            valid = bool(safe_get(data, 'resources.core'))
        elif service == "gitlab":
            data = self._make_request('GET', 'https://gitlab.com/api/v4/user', max_retries=1, headers={"PRIVATE-TOKEN": key})
            valid = bool(data) and 'id' in data
            details = {"host": "gitlab.com"}
        else:
            return {"status": "unavailable"}
        if valid:
            return {"status": "valid", **details}
        answer = data or {}
        if answer.get('error') in REJECTED_KEY_ERRORS or answer.get('query_status') == ABUSE_CH_UNKNOWN_KEY:
            return {"status": "rejected", **{k: v for k, v in details.items() if k == "host"}}
        return {"status": "unavailable"}

    @staticmethod
    def _usage_failure(data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        error = str((data or {}).get("error", ""))
        rejected = error in REJECTED_KEY_ERRORS
        return {"error": "chave recusada" if rejected else "indisponível", "configured": True}

    def _get_vt_usage(self) -> Dict[str, Any]:
        if not self.vt_api_key: return {"error": "Chave não configurada"}
        url = f"https://www.virustotal.com/api/v3/users/{quote(self.vt_api_key, safe='')}"
        headers = {"x-apikey": self.vt_api_key}
        data = self._make_request('GET', url, log_label="https://www.virustotal.com/api/v3/users/***", headers=headers)
        daily = None if not data or data.get('error') else safe_get(data, 'data.attributes.quotas.api_requests_daily')
        if isinstance(daily, dict) and isinstance(daily.get('used'), int) and isinstance(daily.get('allowed'), int):
            return {"daily_used": daily['used'], "daily_allowed": daily['allowed']}
        return self._usage_failure(data)

    def _get_shodan_usage(self) -> Dict[str, Any]:
        if not self.shodan_api_key: return {"error": "Chave não configurada"}
        url = "https://api.shodan.io/api-info"
        data = self._make_request('GET', url, params={'key': self.shodan_api_key})
        if data and 'query_credits' in data:
            return {"remaining": data.get('query_credits', 0), "allowed": data.get('usage_limits', {}).get('query_credits', 0)}
        return self._usage_failure(data)

    def _get_github_usage(self) -> Dict[str, Any]:
        if not self.github_api_key: return {"error": "Chave não configurada"}
        url = "https://api.github.com/rate_limit"
        headers = {"Authorization": f"token {self.github_api_key}"}
        data = self._make_request('GET', url, headers=headers)
        if core_limit := safe_get(data, 'resources.core'):
            resets_at_str = "N/A"
            if reset_timestamp := core_limit.get('reset'):
                resets_at_str = datetime.fromtimestamp(reset_timestamp).strftime('%H:%M:%S')
            return {
                "limit": core_limit.get('limit', 0),
                "remaining": core_limit.get('remaining', 0),
                "resets_at": resets_at_str
            }
        return self._usage_failure(data)

    def check_github_rate_limit(self) -> Dict[str, Any]:
        headers = {}
        if self.github_api_key:
            headers["Authorization"] = f"token {self.github_api_key}"
        data = self._make_request('GET', "https://api.github.com/rate_limit", headers=headers)
        if data and 'resources' in data:
            core = data['resources'].get('core', {})
            return {
                "remaining": core.get('remaining', 0),
                "limit": core.get('limit', 0),
                "reset": core.get('reset', 0),
            }
        return {"remaining": 0, "limit": 0, "reset": 0}

    def _list_github_files_via_trees(self, owner: str, repo: str, ref: str, headers: Dict[str, str]) -> Optional[List[Dict[str, Any]]]:
        repo_info = self._make_request('GET', f"https://api.github.com/repos/{owner}/{repo}", headers=headers)
        if not repo_info or isinstance(repo_info, dict) and 'error' in repo_info:
            return None

        if not ref:
            ref = repo_info.get('default_branch', 'main')

        ref_data = self._make_request('GET', f"https://api.github.com/repos/{owner}/{repo}/git/ref/heads/{quote(ref, safe='/')}", headers=headers)
        if not ref_data or isinstance(ref_data, dict) and 'error' in ref_data:
            return None

        tree_sha = safe_get(ref_data, 'object.sha')
        if not tree_sha:
            return None

        tree_data = self._make_request('GET', f"https://api.github.com/repos/{owner}/{repo}/git/trees/{tree_sha}", headers=headers, params={"recursive": "1"})
        if not tree_data or isinstance(tree_data, dict) and 'error' in tree_data:
            return None

        if tree_data.get('truncated', False):
            logging.warning("Git Trees API retornou resultado truncado para %s/%s. Usando fallback.", owner, repo)
            return None

        MAX_FILES = 5000
        all_files = RepositoryFileList()
        blobs = [item for item in tree_data.get('tree', []) if item.get('type') == 'blob']
        if len(blobs) > MAX_FILES:
            all_files.truncated = True
            all_files.total_files = len(blobs)
            logging.warning("Listing of %s/%s cut at %d of %d files.", owner, repo, MAX_FILES, len(blobs))
        for item in blobs[:MAX_FILES]:
            path = item.get('path', '')
            name = path.rsplit('/', 1)[-1] if '/' in path else path
            all_files.append({
                'name': name,
                'path': path,
                'sha': item.get('sha'),
                'type': 'file',
                'platform': 'github',
                'item_url': f"https://api.github.com/repos/{owner}/{repo}/git/blobs/{item.get('sha')}",
            })
        return all_files

    def _list_github_files_via_contents(
        self, owner: str, repo: str, ref: str, subdirectory: str, headers: Dict[str, str], should_stop: StopCheck = None,
    ) -> List[Dict[str, Any]] | Dict[str, str]:
        MAX_FILES = 5000
        MAX_DEPTH = 20
        all_files = RepositoryFileList()
        failed_paths: List[str] = []
        params: Dict[str, str] = {}
        if ref:
            params["ref"] = ref

        def get_content_recursively(path: str, depth: int = 0) -> None:
            if _stop_requested(should_stop):
                return
            if depth > MAX_DEPTH or len(all_files) >= MAX_FILES:
                all_files.truncated = True
                return
            api_url = f"https://api.github.com/repos/{owner}/{repo}/contents/{quote(path, safe='/')}"
            contents = self._make_request('GET', api_url, headers=headers, params=params)

            if not contents or isinstance(contents, dict) and 'error' in contents:
                if depth > 0:
                    failed_paths.append(path)
                return
            if isinstance(contents, dict):
                contents = [contents]

            for item in contents:
                if len(all_files) >= MAX_FILES:
                    all_files.truncated = True
                    return
                if item.get('type') == 'file':
                    all_files.append({
                        'name': item.get('name'),
                        'path': item.get('path'),
                        'sha': item.get('sha'),
                        'type': 'file',
                        'platform': 'github',
                        'item_url': item.get('url')
                    })
                elif item.get('type') == 'dir':
                    get_content_recursively(item.get('path'), depth + 1)

        get_content_recursively(subdirectory)
        if failed_paths:
            logging.warning("Listing of %s/%s failed for %d directories.", owner, repo, len(failed_paths))
            shown = ", ".join(failed_paths[:3]) + (" e outros" if len(failed_paths) > 3 else "")
            return {"error": f"Listagem incompleta: não foi possível ler {shown}"}
        if all_files.truncated:
            logging.warning("Listing of %s/%s cut at %d files or %d levels.", owner, repo, MAX_FILES, MAX_DEPTH)
        return all_files

    def list_repository_files(self, repo_url: str, should_stop: StopCheck = None) -> List[Dict[str, Any]] | Dict[str, str]:
        platform = self._get_platform_from_url(repo_url)
        parsed_url = urlparse(repo_url)
        path_parts = parsed_url.path.strip('/').split('/')
        headers = {}

        if platform == 'github':
            if len(path_parts) < 2: return {"error": "URL do GitHub inválida"}
            owner, repo = path_parts[0], path_parts[1]
            if self.github_api_key: headers["Authorization"] = f"token {self.github_api_key}"

            ref = ""
            subdirectory_path = ""
            if len(path_parts) > 3 and path_parts[2] == 'tree':
                ref = unquote(path_parts[3])
                subdirectory_path = unquote("/".join(path_parts[4:]))

            if not subdirectory_path:
                tree_result = self._list_github_files_via_trees(owner, repo, ref, headers)
                if tree_result is not None:
                    return tree_result

            return self._list_github_files_via_contents(owner, repo, ref, subdirectory_path, headers, should_stop)
            
        elif platform == 'gitlab':
            base_repo_path, ref, subdirectory_path = self._split_gitlab_path(path_parts)
            if self.gitlab_api_key: headers["PRIVATE-TOKEN"] = self.gitlab_api_key
            
            project_details = self._get_gitlab_project_details(base_repo_path, parsed_url.hostname)
            if not project_details: return {"error": "Projeto GitLab não encontrado"}
            if 'error' in project_details: return {"error": str(project_details['error'])}

            project_id = project_details.get('id')
            default_branch = project_details.get('default_branch')
            if not default_branch: return {"error": "Branch principal não encontrada"}

            api_url = f"https://{parsed_url.hostname}/api/v4/projects/{project_id}/repository/tree"
            MAX_PAGES = 50
            MAX_FILES_GL = 5000
            all_files, page = RepositoryFileList(), 1
            while not _stop_requested(should_stop):
                if page > MAX_PAGES or len(all_files) >= MAX_FILES_GL:
                    all_files.truncated = True
                    logging.warning("Listing of GitLab project %s cut at %d files.", project_id, len(all_files))
                    break
                params = {'recursive': True, 'per_page': 100, 'page': page}
                if ref: params['ref'] = ref
                if subdirectory_path: params['path'] = subdirectory_path
                files = self._make_request('GET', api_url, headers=headers, params=params)
                if files is None and page > 1:
                    return {"error": f"Listagem incompleta: não foi possível ler a página {page} da lista de arquivos"}
                if isinstance(files, dict) and files.get('error') in REJECTED_KEY_ERRORS:
                    return {"error": "Token do GitLab recusado ou sem acesso aos arquivos do projeto"}
                if isinstance(files, dict) and 'error' in files and (files['error'] != "Not Found" or page > 1):
                    return {"error": f"Não foi possível listar os arquivos do projeto GitLab ({files['error']})"}
                if not files or not isinstance(files, list): break

                all_files.extend([{
                    'name': f.get('name'),
                    'path': f.get('path'),
                    'sha': f.get('id'),
                    'type': 'file',
                    'platform': 'gitlab',
                    'project_id': project_id,
                    'default_branch': default_branch,
                    'ref': ref or default_branch,
                    'gitlab_host': parsed_url.hostname,
                } for f in files if isinstance(f, dict) and f.get('type') == 'blob'])
                if len(files) < 100: break
                page += 1
            return all_files
            
        return {"error": "Plataforma não suportada"}

    @staticmethod
    def _split_gitlab_path(path_parts: List[str]) -> Tuple[str, str, str]:
        if '-' in path_parts:
            marker = path_parts.index('-')
            project_parts, rest = path_parts[:marker], path_parts[marker + 1:]
        elif 'tree' in path_parts[2:]:
            marker = path_parts.index('tree', 2)
            project_parts, rest = path_parts[:marker], path_parts[marker:]
        else:
            project_parts, rest = path_parts, []
        project_path = unquote("/".join(project_parts)).removesuffix('.git')
        if len(rest) > 1 and rest[0] == 'tree':
            return project_path, unquote(rest[1]), unquote("/".join(rest[2:]))
        return project_path, "", ""

    def _get_platform_from_url(self, repo_url: str) -> Optional[str]:
        if hostname := urlparse(repo_url).hostname:
            hostname = hostname.lower()
            if hostname == 'github.com' or hostname.endswith('.github.com'):
                return 'github'
            if hostname == 'gitlab.com' or hostname.endswith('.gitlab.com'):
                return 'gitlab'
        return None

    def _get_gitlab_project_details(self, project_path: str, gitlab_host: str) -> Optional[Dict[str, Any]]:
        url = f"https://{gitlab_host}/api/v4/projects/{quote_plus(project_path)}"
        headers = {"PRIVATE-TOKEN": self.gitlab_api_key} if self.gitlab_api_key else {}
        project_data = self._make_request('GET', url, headers=headers)
        if project_data and project_data.get('error') in REJECTED_KEY_ERRORS:
            return {"error": "Token do GitLab recusado ou sem acesso ao projeto"}
        if not project_data or 'id' not in project_data:
            return None
        return project_data

    MAX_CONTENT_SIZE: int = 1_048_576

    def _rate_limit_resets(self) -> Dict[str, float]:
        return self.__dict__.setdefault("_download_blocked_until", {})

    def _download_request(self, file_info: Dict[str, Any]) -> Optional[Tuple[str, Dict[str, str]]]:
        platform = file_info.get('platform')
        if platform == 'github':
            headers = {"Accept": "application/vnd.github.v3.raw"}
            if self.github_api_key: headers["Authorization"] = f"token {self.github_api_key}"
            return file_info['item_url'], headers
        if platform == 'gitlab':
            gitlab_host = file_info.get('gitlab_host', 'gitlab.com')
            branch = file_info.get('ref') or file_info.get('default_branch', 'main')
            api_url = f"https://{gitlab_host}/api/v4/projects/{file_info['project_id']}/repository/files/{quote(file_info['path'], safe='')}/raw?ref={quote(branch, safe='')}"
            headers = {"PRIVATE-TOKEN": self.gitlab_api_key} if self.gitlab_api_key else {}
            return api_url, headers
        return None

    def _download_text(self, url: str, headers: Dict[str, str]) -> Optional[str]:
        response = self.session.get(url, headers=headers, timeout=20, stream=True)
        try:
            response.raise_for_status()
            content_length = str(response.headers.get('Content-Length') or '')
            if content_length.isdigit() and int(content_length) > self.MAX_CONTENT_SIZE:
                return None

            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_content(chunk_size=8192):
                total += len(chunk)
                if total > self.MAX_CONTENT_SIZE:
                    return None
                chunks.append(chunk)
        finally:
            response.close()
        return b"".join(chunks).decode("utf-8", errors="replace")

    def _http_failure(self, response: Optional[requests.Response], host: str, attempt: int) -> Tuple[str, Optional[float]]:
        if response is None:
            return "HTTP error", None
        status = response.status_code
        reply_headers = response.headers
        remaining = reply_headers.get("X-RateLimit-Remaining", reply_headers.get("RateLimit-Remaining"))
        wait = _header_seconds(reply_headers.get("Retry-After"))
        if wait is None and status in RATE_LIMIT_STATUS_CODES and str(remaining) == "0":
            reset_at = _header_seconds(reply_headers.get("X-RateLimit-Reset", reply_headers.get("RateLimit-Reset")))
            if reset_at is not None:
                wait = max(reset_at - time.time(), 1.0)
        if wait is None and status in RETRYABLE_STATUS_CODES:
            wait = float(2 ** (attempt - 1))
        if wait is not None and wait > MAX_DOWNLOAD_WAIT_SECONDS:
            self._rate_limit_resets()[host] = time.time() + wait
            return RATE_LIMIT_FAILURE, None
        return f"HTTP {status}", wait

    def get_repository_file_content(self, file_info: Dict[str, Any]) -> Optional[str]:
        file_info.pop(FETCH_ERROR_KEY, None)
        path, content_hash = str(file_info.get('path') or ''), str(file_info.get('sha') or '')
        try:
            request = self._download_request(file_info)
        except KeyError as exc:
            return self._download_failed(file_info, f"missing {exc.args[0]}")
        if request is None:
            return None
        url, headers = request
        host = urlparse(url).hostname or ''
        failure: Optional[str] = RATE_LIMIT_FAILURE if self._rate_limit_resets().get(host, 0.0) > time.time() else None
        attempt = 0
        while failure is None:
            attempt += 1
            wait: Optional[float]
            try:
                content = self._download_text(url, headers)
                clear_download_failure(path, content_hash)
                return content
            except requests.exceptions.HTTPError as exc:
                failure, wait = self._http_failure(exc.response, host, attempt)
            except requests.exceptions.RequestException as exc:
                failure, wait = type(exc).__name__, float(2 ** (attempt - 1))
            if wait is not None and attempt < DOWNLOAD_ATTEMPTS:
                time.sleep(wait)
                failure = None
        return self._download_failed(file_info, failure)

    def _download_failed(self, file_info: Dict[str, Any], reason: str) -> None:
        file_info[FETCH_ERROR_KEY] = reason
        mark_download_failure(str(file_info.get('path') or ''), str(file_info.get('sha') or ''))
        logging.warning("Download failed for %s: %s", file_info.get('path'), reason)
        return None

    _ALLOWED_AI_HOSTS = {"localhost", "127.0.0.1", "::1"}
    _ALLOWED_SCHEMES = {"http", "https"}

    def _is_safe_ai_endpoint(self) -> bool:
        if not self.ai_endpoint:
            return False
        parsed = urlparse(self.ai_endpoint)
        if parsed.scheme not in self._ALLOWED_SCHEMES:
            return False
        hostname = parsed.hostname
        if not hostname:
            return False
        if hostname not in self._ALLOWED_AI_HOSTS:
            return False
        try:
            resolved = socket.getaddrinfo(hostname, parsed.port or 443, proto=socket.IPPROTO_TCP)
            for _, _, _, _, sockaddr in resolved:
                addr = ipaddress.ip_address(sockaddr[0])
                if not addr.is_loopback:
                    logging.warning(f"Endpoint de IA resolveu para endereço fora do loopback: {addr}")
                    return False
        except (socket.gaierror, ValueError, OSError) as e:
            logging.error(f"Falha ao resolver endpoint AI: {e}")
            return False
        return True

    def get_local_models(self) -> List[str]:
        if not self.ai_endpoint: return ["Erro: Endpoint não configurado"]
        if not self._is_safe_ai_endpoint(): return ["Erro: Endpoint deve ser localhost"]
        try:
            base_url = "/".join(self.ai_endpoint.split('/')[:3])
            response = self.ai_session.get(f"{base_url}/api/tags", timeout=5, allow_redirects=False)
            data = response.json()
            models = data.get("models") if isinstance(data, dict) else None
            if response.status_code != 200 or not isinstance(models, list):
                return ["Ollama não encontrado"]
            return [model['name'] for model in models if isinstance(model, dict) and isinstance(model.get('name'), str)]
        except (requests.exceptions.RequestException, ValueError, KeyError):
            return ["Ollama não encontrado"]

    def _ai_generate(self, model: str, prompt: str, timeout: int) -> str:
        payload = {"model": model, "prompt": prompt, "stream": False, "options": {"num_ctx": AI_CONTEXT_TOKENS}}
        response = self.ai_session.post(self.ai_endpoint, json=payload, timeout=timeout, allow_redirects=False)
        try:
            data = response.json()
        except ValueError:
            data = None
        reported = data.get("error") if isinstance(data, dict) else None
        if isinstance(reported, str) and reported.strip():
            raise AiServiceError(reported.strip()[:200])
        response.raise_for_status()
        answer = data.get("response") if isinstance(data, dict) else None
        if response.status_code != 200 or not isinstance(answer, str):
            raise AiServiceError(f"resposta inesperada (HTTP {response.status_code})")
        return answer.strip()

    def get_ai_summary(self, model: str, prompt: str) -> str:
        if not self.ai_endpoint or not model: return "Erro configuração IA"
        if not self._is_safe_ai_endpoint(): return "Erro: Endpoint deve ser localhost"
        try:
            return self._ai_generate(model, prompt, 300)
        except AiServiceError as e:
            logging.warning("IA recusou o pedido de summary: %s", e)
            return f"{AI_REFUSAL_PREFIX} {e}"
        except requests.exceptions.Timeout:
            logging.warning("Timeout ao contatar IA para summary")
            return "Erro: Timeout na IA"
        except (requests.exceptions.RequestException, ValueError, KeyError) as e:
            logging.error(f"Falha ao contatar IA: {e}")
            return "Erro ao contatar IA"

    def get_ai_judge_response(self, model: str, prompt: str) -> str:
        if not self.ai_endpoint or not model: return "FALHA"
        if not self._is_safe_ai_endpoint(): return "FALHA"
        try:
            return self._ai_generate(model, prompt, 60)
        except AiServiceError as e:
            logging.warning("IA recusou o pedido de judge: %s", e)
            return "FALHA"
        except requests.exceptions.Timeout:
            logging.warning("Timeout ao contatar IA para judge")
            return "FALHA"
        except (requests.exceptions.RequestException, ValueError, KeyError) as e:
            logging.error(f"Falha no AI judge: {e}")
            return "FALHA"

    def get_latest_release_info(self) -> Dict[str, Any]:
        url = "https://api.github.com/repos/DevGreick/ThreatDeflect/releases/latest"
        release_data = self._make_request('GET', url)
        if release_data and 'name' in release_data and 'body' in release_data:
            return {
                "name": release_data.get("name", "N/A"),
                "tag_name": release_data.get("tag_name", "0.0.0"),
                "body": release_data.get("body", "Não foi possível carregar as notas da versão."),
                "assets": release_data.get("assets", []),
                "url": release_data.get("html_url", "#")
            }
        return {"error": "Falha ao buscar informações de release."}