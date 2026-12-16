import hashlib
import ipaddress
import logging
import os
import re
import shlex
import sys
import tempfile
import unicodedata
import configparser
from pathlib import Path
from typing import List, Set, Tuple, Any, Dict, Optional
from urllib.parse import urlparse

import keyring

KEYRING_SERVICE = "vtotalscan"
ENV_KEY_PREFIX = "THREATDEFLECT_"
_KEYRING_WARNED: Set[str] = set()


def secret_env_name(key_name: str) -> str:
    return f"{ENV_KEY_PREFIX}{key_name.upper()}"


def get_secret(key_name: str) -> Optional[str]:
    env_value = os.environ.get(secret_env_name(key_name), "").strip()
    if env_value:
        return env_value
    try:
        return keyring.get_password(KEYRING_SERVICE, key_name)
    except Exception as exc:
        if not _KEYRING_WARNED:
            _KEYRING_WARNED.add(type(exc).__name__)
            logging.warning(
                "Keyring do sistema indisponível (%s). Configure as chaves por variáveis de ambiente %s*.",
                type(exc).__name__, ENV_KEY_PREFIX,
            )
        return None


def set_secret(key_name: str, value: str) -> bool:
    try:
        keyring.set_password(KEYRING_SERVICE, key_name, value)
        return True
    except Exception as exc:
        logging.error("Não foi possível salvar '%s' no keyring do sistema (%s).", key_name, type(exc).__name__)
        return False


def get_stored_secret(key_name: str) -> Optional[str]:
    try:
        return keyring.get_password(KEYRING_SERVICE, key_name)
    except Exception as exc:
        logging.debug("Keyring do sistema indisponível (%s).", type(exc).__name__)
        return None


def delete_secret(key_name: str) -> bool:
    if get_stored_secret(key_name) is None:
        return True
    try:
        keyring.delete_password(KEYRING_SERVICE, key_name)
        return True
    except Exception as exc:
        logging.error("Não foi possível remover '%s' do keyring do sistema (%s).", key_name, type(exc).__name__)
        return False

def get_config_dir(create: bool = True) -> Path:
    app_name = "ThreatDeflect"
    config_dir: Path

    if sys.platform == "win32":
        appdata = Path(os.getenv('APPDATA', ''))
        config_dir = appdata.joinpath(app_name)
    elif sys.platform == "darwin":
        home = Path.home()
        config_dir = home.joinpath("Library", "Application Support", app_name)
    else:
        home = Path.home()
        config_dir = home.joinpath(".config", app_name)

    if create:
        try:
            config_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            logging.debug("Não foi possível criar a pasta de configuração (%s).", type(exc).__name__)
    return config_dir


def get_config_path() -> Path:
    return get_config_dir().joinpath("settings.ini")

def get_log_path() -> Path:
    config_path = get_config_path()
    default_log_path = Path.home() / 'threatdeflect.log'

    if config_path.exists():
        config = configparser.ConfigParser()
        try:
            config.read(config_path)
            log_path_str = config.get('General', 'log_path', fallback=None)
        except (configparser.Error, UnicodeDecodeError, OSError) as exc:
            logging.warning("settings.ini ilegível (%s). Usando o caminho de log padrão.", type(exc).__name__)
            return default_log_path
        if log_path_str:
            log_path = Path(log_path_str).resolve()
            home = Path.home().resolve()
            if log_path.is_relative_to(home):
                log_path.parent.mkdir(parents=True, exist_ok=True)
                return log_path
            logging.warning("log_path rejeitado: fora da pasta pessoal do usuário.")

    return default_log_path

def resource_path(relative_path: str) -> str:
    """
    Localiza recursos (imagens, configs) tanto em DEV quanto no EXE (PyInstaller).
    Busca automaticamente nas pastas 'assets' e 'core'.
    """
    try:
        base_path = Path(sys._MEIPASS)
    except AttributeError:
        base_path = Path(__file__).resolve().parent.parent

    target_path = base_path.joinpath("assets", relative_path)
    if target_path.exists():
        return str(target_path)

    fallback_path = base_path.joinpath("core", relative_path)
    if fallback_path.exists():
        return str(fallback_path)
    
    return str(target_path)

def is_file_writable(filepath: str) -> bool:
    path = Path(filepath)
    try:
        if not path.parent.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
        if not path.parent.is_dir() or path.is_dir():
            return False
        if path.exists():
            return os.access(path, os.W_OK)
        return os.access(path.parent, os.W_OK)
    except (IOError, OSError):
        return False

_CMD_METACHAR_PATTERN = re.compile(r'[%^&|!<>()"]')
_CMD_QUOTED_UNSAFE_PATTERN = re.compile(r'[%"]')
WINDOWS_REPLACE_ATTEMPTS = 30

def _validate_updater_paths(new_asset_path: str, current_executable_path: str, app_pid: int) -> Tuple[Path, Path]:
    if not isinstance(app_pid, int) or app_pid <= 0:
        raise ValueError(f"PID inválido: {app_pid}")

    raw_new = Path(new_asset_path)
    raw_current = Path(current_executable_path)

    if raw_new.is_symlink() or raw_current.is_symlink():
        raise ValueError("Symlinks não são permitidos nos caminhos do atualizador")

    resolved_new = raw_new.resolve(strict=True)
    resolved_current = raw_current.resolve()

    temp_dir = Path(tempfile.gettempdir()).resolve()
    if not resolved_new.is_relative_to(temp_dir):
        raise ValueError(f"Arquivo baixado fora do diretório temporário: {resolved_new}")

    if sys.platform == "win32":
        for p, unsafe in ((str(resolved_new), _CMD_METACHAR_PATTERN), (str(resolved_current), _CMD_QUOTED_UNSAFE_PATTERN)):
            if unsafe.search(p):
                raise ValueError(f"Caminho contém metacaracteres do cmd.exe: {p}")
    else:
        forbidden_dirs = {Path("/etc"), Path("/usr"), Path("/bin"), Path("/sbin"), Path("/var")}
        for forbidden in forbidden_dirs:
            if resolved_current.is_relative_to(forbidden.resolve()):
                raise ValueError(f"Caminho do executável em diretório protegido: {resolved_current}")

    return resolved_new, resolved_current


def create_updater_script(new_asset_path: str, current_executable_path: str, app_pid: int) -> Optional[str]:
    try:
        resolved_new, resolved_current = _validate_updater_paths(new_asset_path, current_executable_path, app_pid)
    except (ValueError, OSError) as e:
        logging.error(f"Validação do atualizador falhou: {e}")
        return None

    script_content = ""
    script_extension = ""
    temp_dir = tempfile.gettempdir()

    if sys.platform == "win32":
        script_extension = ".bat"
        safe_new_win = str(resolved_new).replace('"', '')
        safe_current_win = str(resolved_current).replace('"', '')
        script_content = f"""@echo off
echo Aguardando o ThreatDeflect (PID: {app_pid}) fechar...
:wait_exit
tasklist /FI "PID eq {app_pid}" /NH 2>nul | find " {app_pid} " >nul
if errorlevel 1 goto replace
timeout /t 1 /nobreak >nul
goto wait_exit
:replace
echo Atualizando o executavel...
set /a ATTEMPTS=0
:try_move
move /Y "{safe_new_win}" "{safe_current_win}" >nul 2>&1
if not errorlevel 1 goto launch
set /a ATTEMPTS+=1
if %ATTEMPTS% GEQ {WINDOWS_REPLACE_ATTEMPTS} goto failed
timeout /t 1 /nobreak >nul
goto try_move
:launch
echo Lancando nova versao...
set "PYINSTALLER_RESET_ENVIRONMENT=1"
start "" "{safe_current_win}"
goto cleanup
:failed
echo A troca do arquivo falhou. O ThreatDeflect atual foi mantido.
timeout /t 10 /nobreak >nul
:cleanup
echo Limpando...
(goto) 2>nul & del "%~f0"
"""
    else:
        script_extension = ".sh"
        safe_new = shlex.quote(str(resolved_new))
        safe_current = shlex.quote(str(resolved_current))
        script_content = f"""#!/bin/sh
echo "Aguardando o ThreatDeflect (PID: {app_pid}) fechar..."
while kill -0 {app_pid} 2>/dev/null; do
    sleep 1
done
echo "Atualizando o executavel..."
mv -f {safe_new} {safe_current}
chmod +x {safe_current}
echo "Lancando nova versao..."
export PYINSTALLER_RESET_ENVIRONMENT=1
if [ -n "${{LD_LIBRARY_PATH_ORIG+set}}" ]; then
    LD_LIBRARY_PATH="$LD_LIBRARY_PATH_ORIG"
    export LD_LIBRARY_PATH
else
    unset LD_LIBRARY_PATH
fi
unset LD_LIBRARY_PATH_ORIG
nohup {safe_current} &
echo "Limpando..."
rm -- "$0"
"""
    try:
        fd, updater_path = tempfile.mkstemp(suffix=script_extension, prefix="td_updater_", dir=temp_dir)
        with os.fdopen(fd, "w", encoding='utf-8') as f:
            f.write(script_content)

        if sys.platform != "win32":
            os.chmod(updater_path, 0o700)

        return updater_path
    except (OSError, PermissionError) as e:
        logging.error(f"Falha ao criar o script de atualização: {e}")
        return None

def parse_repo_urls(text: str) -> Tuple[List[str], List[str], List[str]]:
    seen_urls: Set[str] = set()
    valid_urls: List[str] = []
    invalid_lines: List[str] = []
    duplicate_lines: List[str] = []
    
    full_url_pattern = re.compile(r'^(?:https?:\/\/)?(?:www\.)?(github\.com|gitlab\.com)\/([\w.-]+\/[\w.-]+(?:[\/\w.-])*)', re.IGNORECASE)
    shorthand_pattern = re.compile(r'^([\w.-]+\/[\w.-]+)$')
    comment_pattern = re.compile(r'(?:^|\s)#.*$')

    for line in text.splitlines():
        processed_line = line.strip()
        if processed_line.startswith('#') or not os.path.isdir(os.path.expanduser(processed_line)):
            processed_line = comment_pattern.sub('', line).strip()
        if not processed_line:
            continue
        
        normalized_url = ""
        expanded = os.path.expanduser(processed_line)
        explicit_local = processed_line.startswith((".", "/", "~")) or os.path.isabs(expanded)
        shorthand_match = None if explicit_local else shorthand_pattern.match(processed_line)
        if shorthand_match and shorthand_match.group(1).rsplit('/', 1)[-1] in (".", ".."):
            shorthand_match = None
        if os.path.isdir(expanded):
            normalized_url = os.path.realpath(expanded)
        elif explicit_local:
            invalid_lines.append(processed_line)
            continue
        elif full_match := full_url_pattern.match(processed_line):
            domain = full_match.group(1).lower()
            repo_path = full_match.group(2).removesuffix('.git')
            normalized_url = f"https://{domain}/{repo_path}"
        elif shorthand_match:
            normalized_url = f"https://github.com/{shorthand_match.group(1)}"
        else:
            invalid_lines.append(processed_line)
            continue
        
        if normalized_url.lower() in seen_urls:
            duplicate_lines.append(processed_line)
        else:
            valid_urls.append(normalized_url)
            seen_urls.add(normalized_url.lower())
            
    return sorted(valid_urls), invalid_lines, sorted(list(set(duplicate_lines)))

_REFANG_RULES: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r'^hxxp', re.IGNORECASE), 'http'),
    (re.compile(r'\[://\]'), '://'),
    (re.compile(r'\[:\]'), ':'),
    (re.compile(r'\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)', re.IGNORECASE), '.'),
)
_HOSTNAME_PATTERN = re.compile(
    r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,}|xn--[a-zA-Z0-9-]{1,59})$'
)


def refang_ioc(value: str) -> str:
    for pattern, replacement in _REFANG_RULES:
        value = pattern.sub(replacement, value)
    return value


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def classify_targets(text: str) -> Tuple[List[str], List[str], List[str]]:
    valid_ips: Set[str] = set()
    valid_urls: Set[str] = set()
    rejected: List[str] = []

    for line in text.splitlines():
        original_line = line.split('#')[0].strip()
        if not original_line:
            continue
        processed_line = refang_ioc(original_line)

        if _is_ip_literal(processed_line):
            valid_ips.add(processed_line)
            continue

        has_scheme = '://' in processed_line
        url_to_parse = processed_line if has_scheme else 'https://' + processed_line

        try:
            parsed = urlparse(url_to_parse)
            host = parsed.hostname or ''
            host_is_ip = _is_ip_literal(host)
            has_port = parsed.port is not None
            bare_endpoint = (
                not has_scheme and has_port and parsed.path in ('', '/')
                and not parsed.query and not parsed.username
            )
        except ValueError:
            host, host_is_ip, bare_endpoint = '', False, False

        if host_is_ip and bare_endpoint:
            valid_ips.add(host)
        elif host and (host_is_ip or _HOSTNAME_PATTERN.fullmatch(host)):
            valid_urls.add(url_to_parse)
        else:
            rejected.append(original_line)
            logging.warning("Entrada ignorada (formato de URL inválido): '%s'", original_line)

    return sorted(valid_ips), sorted(valid_urls), rejected


def parse_targets(text: str) -> Tuple[List[str], List[str]]:
    ips, urls, _ = classify_targets(text)
    return ips, urls

def calculate_sha256(filepath: str) -> Optional[str]:
    sha256_hash = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except IOError as e:
        logging.error(f"Erro ao ler o arquivo {filepath}: {e}")
        return None

def defang_ioc(ioc_string: str) -> str:
    if not ioc_string:
        return ""
    if "xn--" in ioc_string or '\u202e' in ioc_string:
        return ioc_string.replace('http://', 'hxxp://').replace('https://', 'hxxps://')
    return ioc_string.replace('http://', 'hxxp://').replace('https://', 'hxxps://').replace('.', '[.]')

def safe_get(data: Dict[str, Any], path: str, default: Any = None) -> Any:
    if not isinstance(data, dict):
        return default
    keys = path.split('.')
    current = data
    for key in keys:
        if isinstance(current, dict):
            current = current.get(key)
        elif isinstance(current, list):
            try:
                current = current[int(key)]
            except (ValueError, IndexError):
                return default
        else:
            return default
        if current is None:
            return default
    return current

_BIDI_CONTROLS = frozenset(map(chr, (0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069)))
_INVISIBLE_CHARACTERS = frozenset(map(chr, (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF)))


def _host_of(text: str) -> str:
    without_scheme = text.split('://', 1)[1] if '://' in text else text
    authority = re.split(r'[/?#]', without_scheme, maxsplit=1)[0]
    return authority.rsplit('@', 1)[-1].lower()


def _is_foreign_script(char: str) -> bool:
    if ord(char) < 128 or unicodedata.category(char)[0] not in "LN":
        return False
    return not unicodedata.name(char, "").startswith("LATIN ")


def detect_visual_spoofing(text: str) -> Optional[str]:
    if not isinstance(text, str):
        return None

    if _BIDI_CONTROLS.intersection(text):
        return "RTLO"

    if _INVISIBLE_CHARACTERS.intersection(text):
        return "Caractere invisível"

    host = _host_of(text)
    if any(label.startswith("xn--") for label in host.split('.')):
        return "Punycode/Cyrillic"

    if any(_is_foreign_script(char) for char in host):
        return "Punycode/Cyrillic"

    return None
