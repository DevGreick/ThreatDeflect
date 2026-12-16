import atexit
import os
import shutil
import tempfile
from pathlib import Path

SESSION_HOME = Path(tempfile.mkdtemp(prefix="threatdeflect-tests-"))
atexit.register(shutil.rmtree, SESSION_HOME, ignore_errors=True)

ISOLATED_DIRECTORIES = {
    "HOME": SESSION_HOME,
    "USERPROFILE": SESSION_HOME,
    "APPDATA": SESSION_HOME / "AppData" / "Roaming",
    "LOCALAPPDATA": SESSION_HOME / "AppData" / "Local",
    "XDG_CONFIG_HOME": SESSION_HOME / ".config",
    "XDG_DATA_HOME": SESSION_HOME / ".local" / "share",
    "XDG_CACHE_HOME": SESSION_HOME / ".cache",
    "XDG_STATE_HOME": SESSION_HOME / ".local" / "state",
}

for variable, directory in ISOLATED_DIRECTORIES.items():
    directory.mkdir(parents=True, exist_ok=True)
    os.environ[variable] = str(directory)

os.environ["PYTHON_KEYRING_BACKEND"] = "keyring.backends.null.Keyring"
os.environ["QT_QPA_PLATFORM"] = "offscreen"
