import logging
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

import keyring
from keyring.backends import fail
from keyring.errors import PasswordDeleteError

from threatdeflect.utils.utils import KEYRING_SERVICE, get_config_dir, get_log_path, secret_env_name

API_KEY_NAMES = (
    "virustotal_api_key", "abuseipdb_api_key", "urlhaus_api_key", "shodan_api_key",
    "malwarebazaar_api_key", "github_api_key", "gitlab_api_key",
)
CONFIG_ENTRIES = ("settings.ini", ".threatdeflect_cache")
DEFAULT_LOG_NAME = "threatdeflect.log"


@dataclass
class ResetReport:
    keyring_available: bool = True
    keys_removed: List[str] = field(default_factory=list)
    keys_failed: List[str] = field(default_factory=list)
    paths_removed: List[Path] = field(default_factory=list)
    paths_failed: List[Path] = field(default_factory=list)
    paths_kept: List[Path] = field(default_factory=list)
    env_keys: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.keys_failed and not self.paths_failed


def _remove_keys(report: ResetReport) -> None:
    if isinstance(keyring.get_keyring(), fail.Keyring):
        report.keyring_available = False
        return
    for index, key_name in enumerate(API_KEY_NAMES):
        try:
            stored = keyring.get_password(KEYRING_SERVICE, key_name)
        except Exception as exc:
            logging.error("Keyring do sistema indisponível ao remover as chaves (%s).", type(exc).__name__)
            report.keys_failed.extend(API_KEY_NAMES[index:])
            return
        if stored is None:
            continue
        try:
            keyring.delete_password(KEYRING_SERVICE, key_name)
        except PasswordDeleteError:
            continue
        except Exception as exc:
            logging.error("Não foi possível remover '%s' do keyring do sistema (%s).", key_name, type(exc).__name__)
            report.keys_failed.append(key_name)
            continue
        report.keys_removed.append(key_name)


def _log_candidates(config_exists: bool) -> List[Path]:
    configured: Optional[Path] = get_log_path() if config_exists else None
    candidates: List[Path] = []
    for candidate in (configured, Path.home() / DEFAULT_LOG_NAME):
        if candidate is None:
            continue
        absolute = Path(os.path.abspath(candidate.expanduser()))
        if absolute not in candidates and (absolute.is_file() or absolute.is_symlink()):
            candidates.append(absolute)
    return candidates


def _detach_log_handlers(path: Path) -> None:
    loggers = [logging.getLogger()] + [
        item for item in logging.Logger.manager.loggerDict.values() if isinstance(item, logging.Logger)
    ]
    for logger in loggers:
        for handler in list(logger.handlers):
            if isinstance(handler, logging.FileHandler) and os.path.abspath(handler.baseFilename) == str(path):
                logger.removeHandler(handler)
                handler.close()


def _remove_path(path: Path, report: ResetReport) -> None:
    try:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink()
    except FileNotFoundError:
        return
    except OSError as exc:
        logging.error("Não foi possível remover '%s' (%s).", path, type(exc).__name__)
        report.paths_failed.append(path)
        return
    report.paths_removed.append(path)


def reset_local_data() -> ResetReport:
    report = ResetReport()
    _remove_keys(report)

    config_dir = get_config_dir(create=False)
    config_exists = config_dir.is_dir()

    for log_file in _log_candidates(config_exists):
        if log_file.suffix.lower() != ".log":
            report.paths_kept.append(log_file)
            continue
        _detach_log_handlers(log_file)
        _remove_path(log_file, report)

    if config_exists:
        for entry in CONFIG_ENTRIES:
            target = config_dir / entry
            if target.exists() or target.is_symlink():
                _remove_path(target, report)
        try:
            config_dir.rmdir()
        except FileNotFoundError:
            pass
        except OSError:
            report.paths_kept.append(config_dir)
        else:
            report.paths_removed.append(config_dir)

    report.env_keys = [
        secret_env_name(key_name) for key_name in API_KEY_NAMES
        if os.environ.get(secret_env_name(key_name), "").strip()
    ]
    return report
