import os
import re
import sys
import hmac
import json
import base64
import time
import uuid
import shutil
import hashlib
import logging
import zipfile
import fnmatch
import tempfile
import threading
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import requests
import psutil
from flask import Flask, request, jsonify, send_file
from dash import Dash, html

# ==============================================================================
# LOGGING & CONFIGURATION
# ==============================================================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("hosty_worker")

MASTER_SECRET = os.getenv("MASTER_SECRET", "").strip()
if not MASTER_SECRET:
    logger.warning(
        "SECURITY WARNING: MASTER_SECRET is unset or empty. "
        "All protected /api/* requests will be rejected until MASTER_SECRET is configured."
    )

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "").strip()
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
AI_PRIMARY_URL = os.getenv("AI_PRIMARY_URL", "").strip()
AI_PRIMARY_KEY = os.getenv("AI_PRIMARY_KEY", "").strip()
AI_PRIMARY_MODELS = os.getenv("AI_PRIMARY_MODELS", "").strip()
AI_SECONDARY_URL = os.getenv("AI_SECONDARY_URL", "").strip()
AI_SECONDARY_KEY = os.getenv("AI_SECONDARY_KEY", "").strip()
AI_SECONDARY_MODELS = os.getenv("AI_SECONDARY_MODELS", "").strip()
CF_ACCOUNT_ID = os.getenv("CF_ACCOUNT_ID", "").strip()
CF_API_TOKEN = os.getenv("CF_API_TOKEN", "").strip()
try:
    AI_DAILY_TOKEN_LIMIT = int((os.getenv("AI_DAILY_TOKEN_LIMIT", "50000") or "50000").strip())
except ValueError:
    AI_DAILY_TOKEN_LIMIT = 50000
try:
    AI_DAILY_IMAGE_LIMIT = int((os.getenv("AI_DAILY_IMAGE_LIMIT", "10") or "10").strip())
except ValueError:
    AI_DAILY_IMAGE_LIMIT = 10
ALLOW_AUTO_INSTALL = os.getenv("ALLOW_AUTO_INSTALL", "false").lower() == "true"
ENABLE_DISCORD_PROXY = os.getenv("ENABLE_DISCORD_PROXY", "false").lower() == "true"
PROXY_HOST = os.getenv("PROXY_HOST", "proxy.hosty.qzz.io")
HOSTY_WEB_URL = os.getenv("HOSTY_WEB_URL", "https://hosty.qzz.io").rstrip("/")

MAX_UPLOAD_BYTES = 25 * 1024 * 1024           # 25 MB upload limit
MAX_ZIP_FILES = 500                           # Zip bomb file count limit
MAX_ZIP_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB uncompressed limit
MAX_LOG_BYTES = 2 * 1024 * 1024               # 2 MB cap per bot_log.txt
LOG_TAIL_BYTES = 20000                        # 20 KB tail read for /api/logs
BACKUP_FILENAME = ".hosty_last_backup.json"


def _is_dir_writable(path: str) -> bool:
    try:
        os.makedirs(path, exist_ok=True)
        probe = os.path.join(path, f".hosty_probe_{os.getpid()}")
        with open(probe, "w", encoding="utf-8") as f:
            f.write("ok")
        os.remove(probe)
        return True
    except OSError:
        return False


def _resolve_bots_dir() -> str:
    configured = os.getenv("BOTS_DIR", "").strip()
    if configured:
        candidate = os.path.abspath(configured)
        if _is_dir_writable(candidate):
            return os.path.realpath(candidate)
        logger.warning("Configured BOTS_DIR (%s) is not writable; falling back to temp storage.", candidate)
    else:
        cwd = os.getcwd()
        local_candidate = os.path.abspath(os.path.join(cwd, "bots_storage"))
        if os.access(cwd, os.W_OK) and _is_dir_writable(local_candidate):
            return os.path.realpath(local_candidate)

    fallback = (
        "/tmp/hosty_bots_storage"
        if os.name != "nt"
        else os.path.join(tempfile.gettempdir(), "hosty_bots_storage")
    )
    fallback_abs = os.path.abspath(fallback)
    os.makedirs(fallback_abs, exist_ok=True)
    return os.path.realpath(fallback_abs)


BOTS_DIR = _resolve_bots_dir()

# ==============================================================================
# RUNTIME STATE & SYNCHRONIZATION
# ==============================================================================
RUNNING_PROCS: dict[str, subprocess.Popen] = {}     # bot_key -> active Popen
BOT_SECRETS: dict[str, dict[str, str]] = {}         # bot_key -> secrets dict
BOT_GENERATIONS: dict[str, int] = {}                # bot_key -> launch generation token
BOT_CANCEL_EVENTS: dict[str, threading.Event] = {}  # bot_key -> active launch cancel Event
BOT_THREADS: dict[str, threading.Thread] = {}       # bot_key -> runner Thread
BOT_LAST_EXIT_CODES: dict[str, int | None] = {}     # bot_key -> latest process return code
PROCS_LOCK = threading.Lock()

SAFE_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
SAFE_PY_PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$")
SAFE_NPM_PKG_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._\-]{0,31}/)?[a-z0-9][a-z0-9._\-]{0,63}$")

BLOCKED_ENV_KEYS = frozenset({
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "NODE_OPTIONS",
    "NODE_REPL_EXTERNAL_MODULE",
    "MASTER_SECRET",
    "GEMINI_API_KEY",
    "GROQ_API_KEY",
    "OPENAI_API_KEY",
    "CF_ACCOUNT_ID",
    "CF_API_TOKEN",
    "ALLOW_AUTO_INSTALL",
    "BOTS_DIR",
    "BASH_ENV",
    "ENV",
})

PROTECTED_RUNTIME_KEYS = frozenset({
    "PATH",
    "HOME",
    "LANG",
    "NODE_PATH",
    "PYTHONUNBUFFERED",
    "NO_COLOR",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
})


class _LaunchCancelledError(Exception):
    """Raised internally when a bot launch is cancelled during dependency setup."""


# ==============================================================================
# FLASK SERVER + PLOTLY DASH WRAPPER
# ==============================================================================
server = Flask(__name__)
server.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES


@server.errorhandler(413)
def handle_payload_too_large(_err):
    return jsonify({"error": "Uploaded file exceeds maximum allowed size (25 MB)"}), 413


def is_node_supported() -> bool:
    return bool(shutil.which("node") and shutil.which("npm"))


def get_active_bots_count() -> int:
    with PROCS_LOCK:
        return sum(1 for proc in RUNNING_PROCS.values() if proc.poll() is None)


# ==============================================================================
# SECURITY & PATH HELPERS
# ==============================================================================
def _get_effective_master_secret() -> str:
    if MASTER_SECRET:
        return MASTER_SECRET.strip()
    return os.getenv("MASTER_SECRET", "").strip()


def is_authorized() -> bool:
    secret = _get_effective_master_secret()
    if not secret:
        return False
    if "X-Hosty-Secret" in request.headers:
        provided = request.headers.get("X-Hosty-Secret", "")
    else:
        provided = request.headers.get("Authorization", "")
    if not provided or not isinstance(provided, str):
        return False
    return hmac.compare_digest(provided.encode("utf-8"), secret.encode("utf-8"))


def get_bot_dir(bot_name: str) -> str:
    if not isinstance(bot_name, str):
        raise ValueError("Invalid bot_name")
    raw = bot_name.strip()
    if not raw or raw in {".", ".."} or "/" in raw or "\\" in raw or "\x00" in raw:
        raise ValueError("Invalid bot_name")

    base = os.path.basename(raw)
    safe_name = re.sub(r"[^a-zA-Z0-9_\-\.]", "_", base)
    if not safe_name or not safe_name.strip("."):
        raise ValueError("Invalid bot_name")
    if len(safe_name) > 128:
        raise ValueError("bot_name is too long")

    bots_root = os.path.realpath(BOTS_DIR)
    target = os.path.realpath(os.path.join(bots_root, safe_name))
    try:
        if os.path.commonpath([bots_root, target]) != bots_root or target == bots_root:
            raise ValueError("Invalid bot_name")
    except ValueError as exc:
        raise ValueError("Invalid bot_name") from exc
    return target


def is_safe_path(base_dir: str, rel_path: str) -> bool:
    if not isinstance(rel_path, str):
        return False
    cleaned = rel_path.strip()
    if not cleaned or "\x00" in cleaned:
        return False
    if os.path.isabs(cleaned) or os.path.splitdrive(cleaned)[0]:
        return False

    base_real = os.path.realpath(base_dir)
    target_real = os.path.realpath(os.path.join(base_real, cleaned))
    try:
        return (
            os.path.commonpath([base_real, target_real]) == base_real
            and target_real != base_real
        )
    except ValueError:
        return False


def build_bot_env(folder: str, secrets_dict: dict | None = None) -> dict[str, str]:
    """Build a strict allowlisted environment dict for untrusted bot subprocesses."""
    env: dict[str, str] = {}

    allowlisted_host_keys = ["PATH", "HOME", "LANG"]
    if os.name == "nt":
        # Required by Windows Winsock/CRT so Python subprocesses can initialize sockets cleanly
        allowlisted_host_keys.extend(["SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP"])

    for key in allowlisted_host_keys:
        val = os.environ.get(key)
        if val and "\x00" not in val:
            env[key] = val

    env["PYTHONUNBUFFERED"] = "1"
    env["NO_COLOR"] = "1"

    if shutil.which("node"):
        node_path = os.environ.get("NODE_PATH", "/usr/local/lib/node_modules:/app/node_modules")
        if node_path and "\x00" not in node_path:
            env["NODE_PATH"] = node_path

    if isinstance(secrets_dict, dict):
        for raw_k, raw_v in secrets_dict.items():
            if raw_k is None or raw_v is None:
                continue
            k = str(raw_k).strip()
            v = str(raw_v)
            if not SAFE_ENV_KEY_RE.match(k) or "\x00" in v:
                continue
            k_upper = k.upper()
            if k_upper in BLOCKED_ENV_KEYS or k_upper in PROTECTED_RUNTIME_KEYS:
                continue
            env[k] = v

    # Final safety sweep to guarantee blocked keys never leak
    for existing_k in list(env.keys()):
        if existing_k.upper() in BLOCKED_ENV_KEYS:
            env.pop(existing_k, None)

    # Inject worker-controlled per-bot isolated library directory into PYTHONPATH
    libs_dir = os.path.join(folder, ".hosty_libs")
    if os.path.isdir(libs_dir):
        env["PYTHONPATH"] = libs_dir

    return env


# ==============================================================================
# BOUNDED LOG WRITER & TAIL READER
# ==============================================================================
class BoundedLogWriter:
    """Thread-safe log writer that strictly caps bot_log.txt at max_bytes (2 MB)."""

    TRUNCATE_HEADER = b"[Hosty V2] --- Log rotated (2 MB cap reached) ---\n"

    def __init__(self, log_path: str, max_bytes: int = MAX_LOG_BYTES):
        self.log_path = log_path
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        self._fh = open(log_path, "w+b")
        self._size = 0
        self._closed = False

    def write_text(self, text: str) -> None:
        self.write_bytes(text.encode("utf-8", errors="replace"))

    def write_bytes(self, data: bytes) -> None:
        if not data:
            return
        with self._lock:
            if self._closed:
                return
            header = self.TRUNCATE_HEADER
            if len(data) >= self.max_bytes:
                keep_len = max(0, self.max_bytes - len(header))
                payload = (header + data[-keep_len:])[: self.max_bytes]
                self._fh.seek(0)
                self._fh.write(payload)
                self._fh.truncate()
                self._fh.flush()
                self._size = len(payload)
                return

            if self._size + len(data) > self.max_bytes:
                budget = max(0, self.max_bytes - len(header) - len(data))
                keep_existing = min(self._size, min(self.max_bytes // 2, budget))
                tail = b""
                if keep_existing > 0:
                    self._fh.seek(self._size - keep_existing)
                    tail = self._fh.read(keep_existing)
                    nl = tail.find(b"\n")
                    if 0 <= nl < 512:
                        tail = tail[nl + 1 :]
                payload = header + tail + data
                self._fh.seek(0)
                self._fh.write(payload)
                self._fh.truncate()
                self._fh.flush()
                self._size = len(payload)
                return

            self._fh.seek(self._size)
            self._fh.write(data)
            self._fh.flush()
            self._size += len(data)

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                try:
                    self._fh.flush()
                    self._fh.close()
                except Exception:
                    pass


def read_log_tail(log_path: str, max_bytes: int = LOG_TAIL_BYTES) -> str:
    with open(log_path, "rb") as f:
        f.seek(0, os.SEEK_END)
        file_size = f.tell()
        offset = max(0, file_size - max_bytes)
        f.seek(offset, os.SEEK_SET)
        raw = f.read(max_bytes)

    if offset > 0 and raw:
        # Skip leading UTF-8 continuation bytes if seek landed mid-codepoint
        idx = 0
        while idx < min(3, len(raw)) and (raw[idx] & 0xC0) == 0x80:
            idx += 1
        raw = raw[idx:]

    return raw.decode("utf-8", errors="replace")


# ==============================================================================
# BOT RUNTIME & LIFECYCLE MANAGEMENT
# ==============================================================================
def get_folder_size_mb(folder: str) -> float:
    total = 0
    if not os.path.exists(folder):
        return 0.0
    for root, dirs, files in os.walk(folder, followlinks=False):
        dirs[:] = [d for d in dirs if d not in {"node_modules", "__pycache__"}]
        for fname in files:
            fp = os.path.join(root, fname)
            try:
                if not os.path.islink(fp):
                    total += os.path.getsize(fp)
            except OSError:
                pass
    return round(total / (1024 * 1024), 2)


def detect_main_file(folder: str) -> str | None:
    if not os.path.isdir(folder):
        return None

    # 1. Check package.json "main" field first (validated via is_safe_path)
    pkg_json_path = os.path.join(folder, "package.json")
    if is_safe_path(folder, "package.json") and os.path.isfile(pkg_json_path):
        try:
            with open(pkg_json_path, "r", encoding="utf-8", errors="replace") as f:
                pkg_data = json.load(f)
            if isinstance(pkg_data, dict):
                pkg_main = pkg_data.get("main")
                if isinstance(pkg_main, str) and pkg_main.strip():
                    candidate = pkg_main.strip()
                    candidates_to_try = [candidate]
                    if not candidate.endswith((".js", ".mjs", ".cjs", ".py")):
                        candidates_to_try.append(f"{candidate}.js")
                    for cand in candidates_to_try:
                        if (
                            cand.endswith((".js", ".mjs", ".cjs", ".py"))
                            and is_safe_path(folder, cand)
                            and os.path.isfile(os.path.join(folder, cand))
                        ):
                            rel = os.path.relpath(
                                os.path.realpath(os.path.join(folder, cand)),
                                os.path.realpath(folder),
                            )
                            return rel.replace("\\", "/")
        except Exception:
            pass

    # 2. Check standard root candidates
    root_candidates = [
        "main.py", "bot.py", "app.py",
        "index.js", "bot.js", "main.js", "server.js", "app.js",
    ]
    for name in root_candidates:
        if is_safe_path(folder, name) and os.path.isfile(os.path.join(folder, name)):
            return name

    # 3. Check common subfolder paths
    subfolder_candidates = [
        "src/index.js",
        "src/main.py",
        "src/bot.py",
        "src/bot.js",
        "src/main.js",
        "src/app.py",
        "src/app.js",
    ]
    for rel in subfolder_candidates:
        if is_safe_path(folder, rel) and os.path.isfile(os.path.join(folder, rel)):
            return rel

    # 4. Fallback: first top-level .py or .js file
    try:
        for fname in sorted(os.listdir(folder)):
            if (
                fname.endswith((".py", ".js"))
                and not fname.startswith((".", "hosty_", "sitecustomize"))
                and is_safe_path(folder, fname)
                and os.path.isfile(os.path.join(folder, fname))
            ):
                return fname
    except OSError:
        pass
    return None


def _terminate_proc_tree(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    if proc.poll() is not None:
        try:
            proc.wait(timeout=1)
        except Exception:
            pass
        return

    try:
        parent = psutil.Process(proc.pid)
        children = parent.children(recursive=True)
        for child in children:
            try:
                child.terminate()
            except psutil.Error:
                pass
        try:
            parent.terminate()
        except psutil.Error:
            pass

        _, alive = psutil.wait_procs([parent, *children], timeout=3)
        for p in alive:
            try:
                p.kill()
            except psutil.Error:
                pass
        if alive:
            psutil.wait_procs(alive, timeout=2)
    except psutil.NoSuchProcess:
        pass
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    finally:
        try:
            proc.wait(timeout=2)
        except Exception:
            pass


def stop_bot_process(bot_name: str) -> None:
    folder = get_bot_dir(bot_name)
    bot_key = os.path.basename(folder)

    with PROCS_LOCK:
        BOT_GENERATIONS[bot_key] = BOT_GENERATIONS.get(bot_key, 0) + 1
        cancel_ev = BOT_CANCEL_EVENTS.pop(bot_key, None)
        if cancel_ev is not None:
            cancel_ev.set()
        proc = RUNNING_PROCS.pop(bot_key, None)
        runner_thread = BOT_THREADS.get(bot_key)

    _terminate_proc_tree(proc)

    if (
        runner_thread is not None
        and runner_thread.is_alive()
        and runner_thread is not threading.current_thread()
    ):
        runner_thread.join(timeout=3)


def _stream_subprocess_to_log(
    proc: subprocess.Popen,
    log_writer: BoundedLogWriter,
    cancel_event: threading.Event | None = None,
    timeout: float | None = None,
) -> int:
    start_ts = time.monotonic()
    stream = proc.stdout
    if stream is not None:
        read_fn = getattr(stream, "read1", stream.read)
        while True:
            if cancel_event is not None and cancel_event.is_set():
                _terminate_proc_tree(proc)
                raise _LaunchCancelledError("Cancelled")
            if timeout is not None and (time.monotonic() - start_ts) > timeout:
                _terminate_proc_tree(proc)
                raise subprocess.TimeoutExpired(proc.args, timeout)

            chunk = read_fn(4096)
            if not chunk:
                break
            log_writer.write_bytes(chunk)

    return proc.wait(timeout=5)


def _run_cancellable_install_cmd(
    cmd: list[str],
    cwd: str,
    env: dict[str, str],
    log_writer: BoundedLogWriter,
    cancel_event: threading.Event,
    timeout: float = 180.0,
) -> int:
    if cancel_event.is_set():
        raise _LaunchCancelledError("Cancelled before command start")

    dep_proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
    )
    watcher_stop = threading.Event()

    def _watch_cancel_and_timeout():
        start = time.monotonic()
        while not watcher_stop.wait(0.1):
            if cancel_event.is_set() or (time.monotonic() - start) > timeout:
                _terminate_proc_tree(dep_proc)
                break

    watcher = threading.Thread(target=_watch_cancel_and_timeout, daemon=True)
    watcher.start()
    try:
        rc = _stream_subprocess_to_log(dep_proc, log_writer, cancel_event=cancel_event, timeout=timeout + 2)
        if cancel_event.is_set():
            raise _LaunchCancelledError("Cancelled during dependency install")
        return rc
    finally:
        watcher_stop.set()
        _terminate_proc_tree(dep_proc)


def _validate_requirements_file(req_path: str) -> None:
    with open(req_path, "r", encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("-") or ".." in line or "\x00" in line:
                raise ValueError(f"Disallowed pip option or path in requirements.txt: {line[:48]}")


def install_extra_dependencies(
    folder: str,
    log_writer: BoundedLogWriter,
    cancel_event: threading.Event | None = None,
) -> None:
    ev = cancel_event or threading.Event()
    if ev.is_set():
        raise _LaunchCancelledError("Launch cancelled")

    safe_env = build_bot_env(folder)
    req_txt = os.path.join(folder, "requirements.txt")
    pkg_json = os.path.join(folder, "package.json")

    if is_safe_path(folder, "requirements.txt") and os.path.isfile(req_txt) and os.path.getsize(req_txt) > 0:
        _validate_requirements_file(req_txt)
        libs_dir = os.path.join(folder, ".hosty_libs")
        os.makedirs(libs_dir, exist_ok=True)
        stamp_file = os.path.join(libs_dir, ".hosty_req_sha256")

        with open(req_txt, "rb") as rf:
            req_hash = hashlib.sha256(rf.read()).hexdigest()

        prev_hash = ""
        if os.path.isfile(stamp_file):
            try:
                with open(stamp_file, "r", encoding="utf-8") as sf:
                    prev_hash = sf.read().strip()
            except OSError:
                prev_hash = ""

        if req_hash != prev_hash:
            log_writer.write_text("[Hosty V2] Installing Python requirements.txt into .hosty_libs...\n")
            rc = _run_cancellable_install_cmd(
                [
                    sys.executable, "-m", "pip", "install",
                    "--no-cache-dir", "--upgrade", "-q",
                    "--target", libs_dir,
                    "-r", "requirements.txt",
                ],
                cwd=folder,
                env=safe_env,
                log_writer=log_writer,
                cancel_event=ev,
                timeout=180.0,
            )
            if rc == 0:
                try:
                    with open(stamp_file, "w", encoding="utf-8") as sf:
                        sf.write(req_hash)
                except OSError:
                    pass

    if ev.is_set():
        raise _LaunchCancelledError("Launch cancelled")

    if is_safe_path(folder, "package.json") and os.path.isfile(pkg_json):
        node_modules = os.path.join(folder, "node_modules")
        need_npm = not os.path.isdir(node_modules)
        if not need_npm:
            try:
                need_npm = os.path.getmtime(pkg_json) > os.path.getmtime(node_modules)
            except OSError:
                need_npm = True

        if need_npm:
            node_bin = shutil.which("node")
            npm_bin = shutil.which("npm")
            if not (node_bin and npm_bin):
                log_writer.write_text(
                    "[Hosty V2] Skipping npm install: Node.js/npm is unavailable on this worker.\n"
                )
            else:
                log_writer.write_text("[Hosty V2] Installing Node.js dependencies from package.json...\n")
                rc = _run_cancellable_install_cmd(
                    [npm_bin, "install", "--omit=dev", "--no-audit", "--no-fund"],
                    cwd=folder,
                    env=safe_env,
                    log_writer=log_writer,
                    cancel_event=ev,
                    timeout=180.0,
                )
                if rc == 0 and os.path.isdir(node_modules):
                    try:
                        os.utime(node_modules, None)
                    except OSError:
                        pass


def _ai_diagnose_crash_ar(bot_key: str, tail: str, exit_code: int) -> tuple[str | None, str | None, int]:
    """Use fast Workers AI / LLM to produce a sharp, exact Egyptian Arabic cause & fix and return neurons_used."""
    try:
        if not _has_ai_keys():
            return None, None, 0
        sys_msg = (
            "أنت مهندس دعم ذكي في منصة هوستي (Hosty) لاستضافة بوتات ديسكورد. "
            "حلّل سجل الخطأ التالي واكتب تشخيصاً دقيقاً ومباشراً باللهجة المصرية البسيطة بدون أي إيموجي. "
            "أرجع JSON فقط بالشكل ده بدون أي نص إضافي: "
            '{"cause_ar": "سبب التوقف الدقيق في جملة واحدة قصيرة (بحد أقصى 110 حرف) مع ذكر السطر أو الكلمة الغلط أو المكتبة الناقصة", '
            '"fix_ar": "الحل العملي المباشر في جملة واحدة قصيرة (بحد أقصى 115 حرف) يقول للمستخدم يعدّل إيه بالظبط"}'
        )
        user_msg = f"اسم البوت: {bot_key}\nExit Code: {exit_code}\nسجل الخطأ:\n{tail[-1600:]}"
        diag: dict = {}
        res = _call_llm_json(
            messages=[
                {"role": "system", "content": sys_msg},
                {"role": "user", "content": user_msg},
            ],
            remaining_budget=8.5,
            max_completion_tokens=260,
            cf_models=_CHAT_CF_MODELS,
            cf_timeout_cap=7.0,
            fallback_timeout_cap=6.0,
            diag=diag,
        )
        neurons_used = max(0, int(diag.get("neurons_used", 0) or 0))
        if isinstance(res, dict):
            cause = str(res.get("cause_ar") or "").strip()
            fix = str(res.get("fix_ar") or "").strip()
            if len(cause) >= 8 and len(fix) >= 8:
                return cause[:150], fix[:155], neurons_used
        return None, None, neurons_used
    except Exception as exc:
        logger.warning("[CrashAlert] AI diagnosis skipped for %s: %s", bot_key, exc)
    return None, None, 0


def _notify_web_crash(bot_key: str, log_path: str, exit_code: int) -> None:
    """Report unexpected bot crash (rc != 0) to Hosty Web dashboard in background (AI is gated by user quota on web)."""
    secret = _get_effective_master_secret()
    if not HOSTY_WEB_URL or not secret:
        logger.warning(
            "[CrashAlert] Skipped for %s: HOSTY_WEB_URL=%s, has_secret=%s",
            bot_key, bool(HOSTY_WEB_URL), bool(secret),
        )
        return
    url = f"{HOSTY_WEB_URL}/api/bot/{bot_key}/crash-alert"
    try:
        tail = read_log_tail(log_path, 2500) if os.path.isfile(log_path) else f"Process exited with code {exit_code}"
        resp = requests.post(
            url,
            headers={
                "Authorization": f"Bearer {secret}",
                "X-Hosty-Secret": secret,
                "Content-Type": "application/json",
            },
            json={"stderr": tail, "exit_code": exit_code},
            timeout=25,
        )
        logger.info(
            "[CrashAlert] Sent for %s (rc=%s) -> HTTP %s: %s",
            bot_key, exit_code, resp.status_code, (resp.text or "")[:240],
        )
    except Exception as exc:
        logger.warning("[CrashAlert] Report failed for %s (%s): %s", bot_key, url, exc)


def launch_bot(
    bot_name: str,
    secrets_dict: dict | None = None,
    startup_note: str | None = None,
) -> tuple[bool, str]:
    folder = get_bot_dir(bot_name)
    bot_key = os.path.basename(folder)
    if not os.path.isdir(folder):
        return False, "Bot folder not found"

    main_file = detect_main_file(folder)
    if not main_file:
        return False, "No main .py or .js file found"

    is_js_bot = main_file.endswith((".js", ".mjs", ".cjs"))
    if is_js_bot and not is_node_supported():
        return (
            False,
            "Node.js runtime is unavailable; this worker node supports Python bots only.",
        )

    stop_bot_process(bot_name)

    with PROCS_LOCK:
        if secrets_dict is not None:
            clean_secrets = (
                {str(k): str(v) for k, v in secrets_dict.items() if k is not None and v is not None}
                if isinstance(secrets_dict, dict)
                else {}
            )
            BOT_SECRETS[bot_key] = clean_secrets
        else:
            clean_secrets = dict(BOT_SECRETS.get(bot_key, {}))

        my_gen = BOT_GENERATIONS.get(bot_key, 0) + 1
        BOT_GENERATIONS[bot_key] = my_gen
        BOT_LAST_EXIT_CODES[bot_key] = None
        cancel_event = threading.Event()
        BOT_CANCEL_EVENTS[bot_key] = cancel_event

    log_path = os.path.join(folder, "bot_log.txt")
    log_writer = BoundedLogWriter(log_path, max_bytes=MAX_LOG_BYTES)
    if startup_note:
        log_writer.write_text(startup_note.rstrip("\n") + "\n")
    log_writer.write_text(f"[Hosty V2] Starting {bot_key} ({main_file})...\n")

    def runner():
        proc: subprocess.Popen | None = None
        try:
            try:
                install_extra_dependencies(folder, log_writer, cancel_event=cancel_event)
            except _LaunchCancelledError:
                log_writer.write_text("[Hosty V2] Launch cancelled before startup.\n")
                return
            except Exception as exc:
                log_writer.write_text(f"[Hosty V2] Dependency warning: {exc}\n")

            with PROCS_LOCK:
                if cancel_event.is_set() or BOT_GENERATIONS.get(bot_key) != my_gen:
                    log_writer.write_text("[Hosty V2] Launch aborted (superseded or stopped).\n")
                    return

            if is_js_bot:
                node_bin = shutil.which("node")
                if not node_bin:
                    log_writer.write_text("[Hosty V2] Error: Node.js binary not found.\n")
                    return
                cmd = [node_bin, main_file]
            else:
                cmd = [sys.executable, "-u", main_file]

            env = build_bot_env(folder, clean_secrets)

            proc = subprocess.Popen(
                cmd,
                cwd=folder,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
            )

            abort_immediately = False
            with PROCS_LOCK:
                if cancel_event.is_set() or BOT_GENERATIONS.get(bot_key) != my_gen:
                    abort_immediately = True
                else:
                    RUNNING_PROCS[bot_key] = proc

            if abort_immediately:
                _terminate_proc_tree(proc)
                log_writer.write_text("[Hosty V2] Launch aborted immediately after spawn.\n")
                return

            try:
                _stream_subprocess_to_log(proc, log_writer)
            except Exception:
                pass
            rc = proc.wait()
            should_alert = False
            with PROCS_LOCK:
                if BOT_GENERATIONS.get(bot_key) == my_gen:
                    BOT_LAST_EXIT_CODES[bot_key] = rc
                    if rc not in (0, None) and not cancel_event.is_set():
                        should_alert = True
            log_writer.write_text(f"\n[Hosty V2] Process exited with code {rc}\n")
            logger.info(
                "[CrashAlert] Bot %s exited with rc=%s (cancel=%s, should_alert=%s)",
                bot_key, rc, cancel_event.is_set(), should_alert,
            )
            if should_alert:
                threading.Thread(
                    target=_notify_web_crash,
                    args=(bot_key, log_path, rc),
                    name=f"hosty-crash-alert-{bot_key}",
                    daemon=True,
                ).start()
        except Exception as exc:
            with PROCS_LOCK:
                if BOT_GENERATIONS.get(bot_key) == my_gen:
                    BOT_LAST_EXIT_CODES[bot_key] = 1
            log_writer.write_text(f"\n[Hosty V2] Failed to start: {exc}\n")
        finally:
            with PROCS_LOCK:
                if proc is not None and RUNNING_PROCS.get(bot_key) is proc:
                    RUNNING_PROCS.pop(bot_key, None)
                if BOT_CANCEL_EVENTS.get(bot_key) is cancel_event:
                    BOT_CANCEL_EVENTS.pop(bot_key, None)
                if BOT_THREADS.get(bot_key) is threading.current_thread():
                    BOT_THREADS.pop(bot_key, None)
            log_writer.close()

    t = threading.Thread(target=runner, name=f"hosty-bot-{bot_key}", daemon=True)
    with PROCS_LOCK:
        BOT_THREADS[bot_key] = t
    t.start()
    return True, main_file


# ==============================================================================
# CORE WORKER API ENDPOINTS (REGISTERED ON FLASK `server`)
# ==============================================================================
@server.route("/ping", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "active_bots": get_active_bots_count(),
        "node_supported": is_node_supported(),
    }), 200


@server.route("/api/upload", methods=["POST"])
def api_upload():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    bot_name = request.form.get("bot_name", "")
    uploaded = request.files.get("file")
    if not uploaded:
        return jsonify({"error": "Missing bot_name or file"}), 400

    try:
        folder = get_bot_dir(bot_name)
    except ValueError:
        return jsonify({"error": "Invalid or missing bot_name"}), 400

    staging_root = tempfile.mkdtemp(prefix=".hosty_upload_", dir=BOTS_DIR)
    zip_path = os.path.join(staging_root, "_upload.zip")
    extract_dir = os.path.join(staging_root, "extracted")
    os.makedirs(extract_dir, exist_ok=True)

    try:
        uploaded.save(zip_path)
        if not zipfile.is_zipfile(zip_path):
            return jsonify({"error": "Uploaded file is not a valid ZIP archive"}), 400

        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            eligible_infos: list[tuple[zipfile.ZipInfo, str]] = []
            file_count = 0
            declared_uncompressed = 0

            for info in infos:
                # Reject Unix symlinks inside ZIP archives
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    return jsonify({"error": "ZIP archive contains symbolic links, which are forbidden"}), 400

                raw_member = info.filename.replace("\\", "/")
                if not raw_member or "\x00" in raw_member:
                    continue
                if raw_member.startswith("/") or os.path.splitdrive(raw_member)[0]:
                    return jsonify({"error": "ZIP archive contains unsafe absolute paths"}), 400

                parts = [p for p in raw_member.split("/") if p and p != "."]
                if ".." in parts:
                    return jsonify({"error": "ZIP archive contains path traversal entries"}), 400
                if not parts:
                    continue
                if any(seg in {"node_modules", "__MACOSX", "__pycache__"} for seg in parts):
                    continue

                rel_member = "/".join(parts)
                if not is_safe_path(extract_dir, rel_member):
                    return jsonify({"error": "ZIP archive contains invalid entry path"}), 400

                if info.is_dir() or raw_member.endswith("/"):
                    eligible_infos.append((info, rel_member))
                    continue

                if info.file_size < 0:
                    return jsonify({"error": "Invalid file size in ZIP header"}), 400

                file_count += 1
                if file_count > MAX_ZIP_FILES:
                    return jsonify({
                        "error": f"ZIP archive exceeds maximum file count ({MAX_ZIP_FILES} files)"
                    }), 400

                declared_uncompressed += info.file_size
                if declared_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                    return jsonify({
                        "error": "ZIP archive exceeds maximum uncompressed size (100 MB)"
                    }), 400

                eligible_infos.append((info, rel_member))

            # Stream-extract while enforcing real decompressed byte limit against spoofed headers
            actual_uncompressed = 0
            for info, rel_member in eligible_infos:
                dest_path = os.path.join(extract_dir, rel_member)
                if not is_safe_path(extract_dir, rel_member):
                    return jsonify({"error": "Unsafe extraction target"}), 400

                if info.is_dir() or info.filename.endswith("/"):
                    os.makedirs(dest_path, exist_ok=True)
                    continue

                os.makedirs(os.path.dirname(dest_path), exist_ok=True)
                with zf.open(info, "r") as src, open(dest_path, "wb") as dst:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        actual_uncompressed += len(chunk)
                        if actual_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                            return jsonify({
                                "error": "ZIP archive decompression exceeded 100 MB limit"
                            }), 400
                        dst.write(chunk)

        # Flatten single top-level wrapper directory inside staging_root to avoid name collisions
        # (Preserve 'src/' if the archive was zipped directly from project root with only a src/ folder)
        extracted_items = os.listdir(extract_dir)
        content_root = extract_dir
        if len(extracted_items) == 1 and extracted_items[0].lower() != "src":
            single_candidate = os.path.join(extract_dir, extracted_items[0])
            if os.path.isdir(single_candidate) and not os.path.islink(single_candidate):
                content_root = single_candidate

        stop_bot_process(bot_name)
        if os.path.exists(folder):
            shutil.rmtree(folder)
        os.makedirs(folder, exist_ok=True)

        for item in os.listdir(content_root):
            shutil.move(os.path.join(content_root, item), os.path.join(folder, item))

        return jsonify({"success": True}), 200
    except zipfile.BadZipFile as exc:
        return jsonify({"error": f"Zip extract error: {exc}"}), 400
    except Exception as exc:
        return jsonify({"error": f"Zip extract error: {exc}"}), 400
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)


@server.route("/api/start", methods=["POST"])
def api_start():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    bot_name = request.form.get("bot_name", "")
    raw_secrets = request.form.get("secrets")
    try:
        get_bot_dir(bot_name)
    except ValueError:
        return jsonify({"error": "Invalid or missing bot_name"}), 400

    parsed_secrets = None
    if raw_secrets is not None:
        try:
            loaded = json.loads(raw_secrets)
            parsed_secrets = loaded if isinstance(loaded, dict) else {}
        except Exception:
            parsed_secrets = {}

    ok, info = launch_bot(bot_name, parsed_secrets)
    if not ok:
        return jsonify({"error": info}), 400
    return jsonify({"success": True, "main_file": info}), 200


@server.route("/api/stop", methods=["POST"])
def api_stop():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    bot_name = request.form.get("bot_name", "")
    try:
        get_bot_dir(bot_name)
    except ValueError:
        return jsonify({"error": "Invalid or missing bot_name"}), 400

    stop_bot_process(bot_name)
    return jsonify({"success": True}), 200


@server.route("/api/delete", methods=["POST"])
def api_delete():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    bot_name = request.form.get("bot_name", "")
    try:
        folder = get_bot_dir(bot_name)
    except ValueError:
        return jsonify({"error": "Invalid or missing bot_name"}), 400

    bot_key = os.path.basename(folder)
    stop_bot_process(bot_name)
    with PROCS_LOCK:
        BOT_SECRETS.pop(bot_key, None)
        BOT_LAST_EXIT_CODES.pop(bot_key, None)
    if os.path.exists(folder):
        shutil.rmtree(folder, ignore_errors=True)
    return jsonify({"success": True}), 200


@server.route("/api/file_action", methods=["POST"])
def api_file_action():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    if request.is_json:
        data = request.get_json(silent=True) or {}
        if not isinstance(data, dict):
            return jsonify({"error": "Invalid JSON body"}), 400

        bot_name = data.get("bot_name", "")
        try:
            folder = get_bot_dir(bot_name)
        except ValueError:
            return jsonify({"error": "Invalid or missing bot_name"}), 400

        action = data.get("action", "")
        filename = data.get("filename", "")
        os.makedirs(folder, exist_ok=True)

        if action == "save":
            if not is_safe_path(folder, filename):
                return jsonify({"error": "Invalid path"}), 403
            fpath = os.path.join(folder, filename)
            os.makedirs(os.path.dirname(fpath), exist_ok=True)
            if not is_safe_path(folder, filename) or os.path.isdir(fpath):
                return jsonify({"error": "Invalid path"}), 403
            content = data.get("content", "")
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(content if isinstance(content, str) else str(content))

        elif action == "create":
            if not is_safe_path(folder, filename):
                return jsonify({"error": "Invalid path"}), 403
            fpath = os.path.join(folder, filename)
            os.makedirs(os.path.dirname(fpath), exist_ok=True)
            if not is_safe_path(folder, filename) or os.path.isdir(fpath):
                return jsonify({"error": "Invalid path"}), 403
            open(fpath, "a", encoding="utf-8").close()

        elif action == "delete":
            if not is_safe_path(folder, filename):
                return jsonify({"error": "Invalid path"}), 403
            fpath = os.path.join(folder, filename)
            if os.path.islink(fpath):
                os.unlink(fpath)
            elif os.path.isdir(fpath):
                shutil.rmtree(fpath)
            elif os.path.exists(fpath):
                os.remove(fpath)

        elif action == "rename":
            old_n = data.get("old_name", "")
            new_n = data.get("new_name", "")
            if not is_safe_path(folder, old_n) or not is_safe_path(folder, new_n):
                return jsonify({"error": "Invalid path"}), 403
            src = os.path.join(folder, old_n)
            dst = os.path.join(folder, new_n)
            if os.path.exists(src):
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                if not is_safe_path(folder, new_n):
                    return jsonify({"error": "Invalid path"}), 403
                os.replace(src, dst)

        return jsonify({"success": True}), 200

    bot_name = request.form.get("bot_name", "")
    try:
        folder = get_bot_dir(bot_name)
    except ValueError:
        return jsonify({"error": "Invalid or missing bot_name"}), 400

    filename = request.form.get("filename", "").strip()
    uploaded = request.files.get("file")
    if not uploaded or not is_safe_path(folder, filename):
        return jsonify({"error": "Invalid upload"}), 400

    os.makedirs(folder, exist_ok=True)
    target = os.path.join(folder, filename)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if not is_safe_path(folder, filename) or os.path.isdir(target):
        return jsonify({"error": "Invalid upload target"}), 400

    uploaded.save(target)
    return jsonify({"success": True}), 200


@server.route("/api/stats", methods=["GET"])
def api_stats():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    bot_name = request.args.get("bot_name", "")
    try:
        folder = get_bot_dir(bot_name)
    except ValueError:
        return jsonify({"error": "Invalid or missing bot_name"}), 400

    bot_key = os.path.basename(folder)
    disk_mb = get_folder_size_mb(folder)

    ram_mb = 0.0
    cpu_pct = 0.0
    with PROCS_LOCK:
        proc = RUNNING_PROCS.get(bot_key)

    if proc and proc.poll() is None:
        try:
            p = psutil.Process(proc.pid)
            rss = p.memory_info().rss
            cpu = p.cpu_percent(interval=0.05)
            for child in p.children(recursive=True):
                try:
                    rss += child.memory_info().rss
                    cpu += child.cpu_percent(interval=0.05)
                except psutil.Error:
                    pass
            ram_mb = round(rss / (1024 * 1024), 1)
            cpu_pct = round(cpu, 1)
        except psutil.Error:
            pass

    return jsonify({"ram": ram_mb, "cpu": cpu_pct, "disk": disk_mb}), 200


@server.route("/api/logs", methods=["GET"])
def api_logs():
    if not is_authorized():
        return "Unauthorized", 401

    bot_name = request.args.get("bot_name", "")
    try:
        folder = get_bot_dir(bot_name)
    except ValueError:
        return "Invalid or missing bot_name", 400

    log_path = os.path.join(folder, "bot_log.txt")
    if not os.path.exists(log_path):
        return "Waiting for bot logs...", 200
    try:
        return read_log_tail(log_path, LOG_TAIL_BYTES), 200
    except Exception:
        return "Unable to read logs.", 200


@server.route("/api/export", methods=["GET"])
def api_export():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    bot_name = request.args.get("bot_name", "")
    try:
        folder = get_bot_dir(bot_name)
    except ValueError:
        return jsonify({"error": "Invalid or missing bot_name"}), 400

    if not os.path.isdir(folder):
        return jsonify({"error": "Bot folder not found"}), 404

    bot_key = os.path.basename(folder)
    excluded_dirs = {"node_modules", ".hosty_libs", "__pycache__", ".git"}
    archive_buf = tempfile.SpooledTemporaryFile(max_size=10 * 1024 * 1024, mode="w+b")

    try:
        with zipfile.ZipFile(archive_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for root, dirs, files in os.walk(folder, followlinks=False):
                dirs[:] = [
                    d
                    for d in sorted(dirs)
                    if d not in excluded_dirs and not os.path.islink(os.path.join(root, d))
                ]
                for fname in sorted(files):
                    fp = os.path.join(root, fname)
                    if os.path.islink(fp):
                        continue
                    rel_path = os.path.relpath(fp, folder).replace("\\", "/")
                    if rel_path in {"bot_log.txt", BACKUP_FILENAME} or not is_safe_path(folder, rel_path):
                        continue
                    zf.write(fp, arcname=rel_path)

        archive_buf.seek(0)
        return send_file(
            archive_buf,
            mimetype="application/zip",
            as_attachment=True,
            download_name=f"{bot_key}.zip",
        )
    except Exception as exc:
        try:
            archive_buf.close()
        except Exception:
            pass
        return jsonify({"error": f"Export error: {exc}"}), 500


# ==============================================================================
# AI AUTOFIX ENGINE (/api/autofix & /api/autofix_apply)
# ==============================================================================
_EXCLUDED_PROJECT_DIRS = frozenset({"node_modules", ".hosty_libs", "__pycache__", ".git"})
_BINARY_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp",
    ".sqlite", ".sqlite3", ".sqlite-wal", ".sqlite-shm", ".db",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".pyc", ".pyo",
    ".so", ".dll", ".dylib", ".exe", ".bin", ".pdf", ".mp3", ".mp4", ".ogg", ".wav",
})
_TRACE_IGNORE_MARKERS = (
    "node_modules",
    ".hosty_libs",
    "site-packages",
    "dist-packages",
    "node:internal",
    "internal/modules",
    "<frozen",
    "<stdin>",
    "<string>",
)


def _is_sensitive_env_file(rel_path: str) -> bool:
    base = os.path.basename(rel_path.replace("\\", "/")).lower()
    return base == ".env" or base.startswith(".env.")


def _extract_env_key_names(env_path: str) -> list[str]:
    keys: list[str] = []
    try:
        with open(env_path, "r", encoding="utf-8", errors="replace") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[len("export "):].strip()
                key = line.split("=", 1)[0].strip()
                if SAFE_ENV_KEY_RE.match(key):
                    keys.append(key)
    except OSError:
        pass
    return sorted(set(keys))


def _resolve_trace_path(folder: str, raw_path: str, bot_key: str) -> str | None:
    if not raw_path or not isinstance(raw_path, str):
        return None
    cleaned = raw_path.strip().strip("\"'")
    if not cleaned:
        return None

    low = cleaned.lower().replace("\\", "/")
    if any(marker in low for marker in _TRACE_IGNORE_MARKERS):
        return None

    if low.startswith("file:///"):
        rest = cleaned[8:]
        if os.name == "nt" and len(rest) >= 2 and rest[1] == ":":
            cleaned = rest
        elif os.name != "nt":
            cleaned = "/" + rest.lstrip("/")
        else:
            cleaned = rest

    folder_real = os.path.realpath(folder)
    folder_abs = os.path.abspath(folder)
    candidates: list[str] = []

    for base in (folder_real, folder_abs):
        try:
            if os.path.normcase(os.path.abspath(cleaned)).startswith(os.path.normcase(base) + os.sep):
                candidates.append(os.path.relpath(os.path.abspath(cleaned), base))
        except Exception:
            pass

    norm_slash = cleaned.replace("\\", "/")
    marker = f"/{bot_key}/"
    if marker in norm_slash:
        candidates.append(norm_slash.split(marker, 1)[1])

    if not os.path.isabs(cleaned) and not os.path.splitdrive(cleaned)[0]:
        candidates.append(norm_slash.lstrip("./"))

    for cand in candidates:
        cand_norm = cand.replace("\\", "/")
        if (
            cand_norm
            and not _is_sensitive_env_file(cand_norm)
            and is_safe_path(folder, cand_norm)
            and os.path.isfile(os.path.join(folder, cand_norm))
        ):
            rel = os.path.relpath(
                os.path.realpath(os.path.join(folder, cand_norm)),
                folder_real,
            ).replace("\\", "/")
            if not any(part in _EXCLUDED_PROJECT_DIRS for part in rel.split("/")):
                return rel
    return None


def _read_numbered_window(fpath: str, start_line: int, end_line: int) -> tuple[int, int, str]:
    start = max(1, int(start_line))
    end = max(start, int(end_line))
    lines_out: list[str] = []
    actual_end = start - 1
    with open(fpath, "r", encoding="utf-8", errors="replace") as f:
        for idx, line in enumerate(f, 1):
            if idx < start:
                continue
            if idx > end:
                break
            lines_out.append(f"{idx:4d} | {line.rstrip()}")
            actual_end = idx
    return start, max(start, actual_end), "\n".join(lines_out)


def read_file_lines(folder: str, rel_path: str, start_line: int = 1, end_line: int = 200) -> str:
    if not isinstance(rel_path, str) or not rel_path.strip():
        return "Error: path is required."
    cleaned = rel_path.strip().replace("\\", "/")
    if _is_sensitive_env_file(cleaned) or os.path.basename(cleaned) == BACKUP_FILENAME:
        return "Access denied: protected internal or .env file."
    if any(part in _EXCLUDED_PROJECT_DIRS for part in cleaned.split("/")):
        return "Access denied: excluded dependency/internal directory."
    if not is_safe_path(folder, cleaned):
        return "Error: path escapes project directory."

    fpath = os.path.join(folder, cleaned)
    if os.path.islink(fpath) or not os.path.isfile(fpath):
        return f"Error: file not found: {cleaned}"

    try:
        s_line = max(1, int(start_line))
    except (TypeError, ValueError):
        s_line = 1
    try:
        e_line = int(end_line)
    except (TypeError, ValueError):
        e_line = s_line + 199
    if e_line < s_line:
        e_line = s_line
    # Clamp strictly to max 200 lines per call
    e_line = min(e_line, s_line + 199)

    try:
        actual_s, actual_e, body = _read_numbered_window(fpath, s_line, e_line)
        if not body:
            return f"[{cleaned}] No lines in range {s_line}-{e_line}."
        return f"[{cleaned} lines {actual_s}-{actual_e}]\n{body}"
    except OSError as exc:
        return f"Error reading {cleaned}: {exc}"


def search_in_project(folder: str, query: str) -> str:
    if not isinstance(query, str) or not query.strip():
        return "Error: empty search query."
    needle = query.strip().lower()
    hits: list[str] = []
    max_hits = 25

    for root, dirs, files in os.walk(folder, followlinks=False):
        dirs[:] = [
            d
            for d in sorted(dirs)
            if d not in _EXCLUDED_PROJECT_DIRS and not os.path.islink(os.path.join(root, d))
        ]
        for fname in sorted(files):
            fp = os.path.join(root, fname)
            if os.path.islink(fp):
                continue
            rel = os.path.relpath(fp, folder).replace("\\", "/")
            if rel in {"bot_log.txt", BACKUP_FILENAME} or _is_sensitive_env_file(rel):
                continue
            if not is_safe_path(folder, rel):
                continue
            _, ext = os.path.splitext(fname.lower())
            if ext in _BINARY_EXTENSIONS:
                continue
            try:
                if os.path.getsize(fp) > 3 * 1024 * 1024:
                    continue
                with open(fp, "rb") as bf:
                    head = bf.read(1024)
                if b"\x00" in head:
                    continue
                with open(fp, "r", encoding="utf-8", errors="replace") as tf:
                    for line_no, raw_line in enumerate(tf, 1):
                        if needle in raw_line.lower():
                            hits.append(f"{rel}:{line_no}: {raw_line.rstrip()[:200]}")
                            if len(hits) >= max_hits:
                                return "\n".join(hits)
            except OSError:
                continue

    return "\n".join(hits) if hits else f"No matches found for: {query}"


def build_debug_context(folder: str, bot_key: str, error_log: str) -> dict:
    # 1. Runtime state & recent exit code
    with PROCS_LOCK:
        proc = RUNNING_PROCS.get(bot_key)
        secret_keys = sorted(str(k) for k in BOT_SECRETS.get(bot_key, {}).keys())
        last_rc = BOT_LAST_EXIT_CODES.get(bot_key)

    if proc is not None:
        poll_rc = proc.poll()
        if poll_rc is None:
            is_running = True
            exit_code = None
        else:
            is_running = False
            exit_code = poll_rc
    else:
        is_running = False
        exit_code = last_rc

    if exit_code is None and not is_running and error_log:
        m_exit = re.findall(r"\[Hosty V2\] Process exited with code (-?\d+)", error_log)
        if m_exit:
            try:
                exit_code = int(m_exit[-1])
            except ValueError:
                pass

    # 2. .env key names only (NEVER values)
    env_file_keys: list[str] = []
    env_path = os.path.join(folder, ".env")
    if is_safe_path(folder, ".env") and os.path.isfile(env_path) and not os.path.islink(env_path):
        env_file_keys = _extract_env_key_names(env_path)

    # 3. Compact project file tree (max 50 files)
    all_files: list[str] = []
    for root, dirs, files in os.walk(folder, followlinks=False):
        dirs[:] = [
            d
            for d in sorted(dirs)
            if d not in _EXCLUDED_PROJECT_DIRS and not os.path.islink(os.path.join(root, d))
        ]
        for fname in sorted(files):
            fp = os.path.join(root, fname)
            if os.path.islink(fp):
                continue
            rel = os.path.relpath(fp, folder).replace("\\", "/")
            if rel in {"bot_log.txt", BACKUP_FILENAME} or not is_safe_path(folder, rel):
                continue
            all_files.append(rel)

    file_tree = all_files[:50]

    # 4. Dependency manifests (package.json / requirements.txt)
    manifests: dict[str, str] = {}
    for manifest_name in ("package.json", "requirements.txt"):
        m_path = os.path.join(folder, manifest_name)
        if is_safe_path(folder, manifest_name) and os.path.isfile(m_path) and not os.path.islink(m_path):
            try:
                with open(m_path, "r", encoding="utf-8", errors="replace") as mf:
                    manifests[manifest_name] = mf.read(2000)
            except OSError:
                pass

    # 5. Parse stack-trace file:line references from Python and Node.js logs
    trace_refs: list[tuple[str, int]] = []
    seen_refs: set[tuple[str, int]] = set()

    def _add_trace_ref(raw_file: str, raw_line: str) -> None:
        rel = _resolve_trace_path(folder, raw_file, bot_key)
        if not rel:
            return
        try:
            ln = max(1, int(raw_line))
        except ValueError:
            return
        # Deduplicate references within 30 lines in the same file
        for prev_file, prev_ln in seen_refs:
            if prev_file == rel and abs(prev_ln - ln) <= 30:
                return
        seen_refs.add((rel, ln))
        trace_refs.append((rel, ln))

    # Python tracebacks: File "path/to/file.py", line 123
    for m in re.finditer(r'File\s+["\']([^"\'\r\n]+)["\'],\s*line\s+(\d+)', error_log):
        _add_trace_ref(m.group(1), m.group(2))

    # Node.js stack frames: at fn (path/to/file.js:12:34) or at path/to/file.js:12:34
    for m in re.finditer(r'\bat\s+(?:[^\s(\r\n]+\s+\()?([^()\r\n]+?):(\d+):(\d+)\)?', error_log):
        _add_trace_ref(m.group(1), m.group(2))

    # Node.js top-of-error path lines: /app/.../index.js:42 or src/bot.js:42:10
    for m in re.finditer(
        r'(?m)^\s*([^\s():\r\n][^:\r\n]*\.(?:js|mjs|cjs|ts)):(\d+)(?::(\d+))?',
        error_log,
    ):
        _add_trace_ref(m.group(1), m.group(2))

    traceback_windows: list[dict] = []
    for rel, ln in trace_refs[:3]:
        fpath = os.path.join(folder, rel)
        try:
            s_ln, e_ln, snippet = _read_numbered_window(fpath, max(1, ln - 75), ln + 75)
            traceback_windows.append({
                "file": rel,
                "target_line": ln,
                "start_line": s_ln,
                "end_line": e_ln,
                "snippet": snippet,
            })
        except OSError:
            continue

    # Fallback: include first 120 lines (~4,500 chars) of main_file if no stack trace matched
    if not traceback_windows:
        main_file = detect_main_file(folder)
        if main_file and is_safe_path(folder, main_file) and not _is_sensitive_env_file(main_file):
            fpath = os.path.join(folder, main_file)
            if os.path.isfile(fpath):
                try:
                    s_ln, e_ln, snippet = _read_numbered_window(fpath, 1, 120)
                    if len(snippet) > 4500:
                        cut = snippet[:4500].rsplit("\n", 1)[0]
                        snippet = (
                            f"{cut}\n... (truncated at 4500 chars; use read_file_lines to inspect further)"
                        )
                    traceback_windows.append({
                        "file": main_file,
                        "target_line": 1,
                        "start_line": s_ln,
                        "end_line": e_ln,
                        "snippet": snippet,
                    })
                except OSError:
                    pass

    tree_str = "\n".join(f"- {p}" for p in file_tree) if file_tree else "(empty project)"
    if len(all_files) > 50:
        tree_str += f"\n... ({len(all_files) - 50} more files)"

    manifests_str = ""
    for m_name, m_body in manifests.items():
        manifests_str += f"\n[{m_name}]\n{m_body.strip()}\n"

    windows_str = ""
    for win in traceback_windows:
        windows_str += (
            f"\n[CODE WINDOW: {win['file']} (focus line {win['target_line']}, "
            f"lines {win['start_line']}-{win['end_line']})]\n{win['snippet']}\n"
        )

    trimmed_error_log = error_log[-3000:] if error_log else ""
    summary_text = (
        f"RUNTIME STATE:\n"
        f"- is_running: {is_running}\n"
        f"- exit_code: {exit_code}\n"
        f"- configured_secret_keys: {secret_keys}\n"
        f"- env_file_key_names: {env_file_keys}\n\n"
        f"PROJECT FILE TREE ({len(all_files)} files total):\n{tree_str}\n"
        f"{manifests_str}\n"
        f"ERROR LOG (last 3000 chars):\n{trimmed_error_log}\n"
        f"{windows_str}"
    )

    return {
        "runtime": {"is_running": is_running, "exit_code": exit_code},
        "secret_keys": secret_keys,
        "env_file_keys": env_file_keys,
        "file_tree": file_tree,
        "total_files": len(all_files),
        "manifests": manifests,
        "traceback_windows": traceback_windows,
        "error_log": trimmed_error_log,
        "summary_text": summary_text,
    }


def _expand_unique_span_around_line(
    content: str,
    old_code: str,
    new_code: str,
    focus_line: int,
) -> tuple[str, str] | None:
    offsets: list[int] = []
    pos = 0
    while True:
        idx = content.find(old_code, pos)
        if idx == -1:
            break
        offsets.append(idx)
        pos = idx + 1
    if not offsets:
        return None

    best_off = offsets[0]
    best_dist: int | None = None
    for off in offsets:
        start_ln = content.count("\n", 0, off) + 1
        end_ln = content.count("\n", 0, off + len(old_code)) + 1
        dist = 0 if start_ln <= focus_line <= end_ln else min(abs(focus_line - start_ln), abs(focus_line - end_ln))
        if best_dist is None or dist < best_dist:
            best_dist = dist
            best_off = off

    start_off = best_off
    end_off = best_off + len(old_code)
    left = start_off
    right = end_off

    for _ in range(15):
        if left > 0:
            prev_nl = content.rfind("\n", 0, left)
            if prev_nl == left - 1 and left > 1:
                prev_nl = content.rfind("\n", 0, left - 1)
            left = prev_nl + 1 if prev_nl >= 0 else 0
        if right < len(content):
            next_nl = content.find("\n", right)
            right = next_nl + 1 if next_nl >= 0 else len(content)

        prefix = content[left:start_off]
        suffix = content[end_off:right]
        cand_old = prefix + old_code + suffix
        if content.count(cand_old) == 1:
            return cand_old, prefix + new_code + suffix
        if left == 0 and right == len(content):
            break
    return None


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _extract_syntax_error_line(err_msg: str) -> int | None:
    for pat in (r"\bline\s+(\d+)\b", r":(\d+)(?::\d+)?\b"):
        m = re.search(pat, err_msg, flags=re.IGNORECASE)
        if m:
            try:
                return int(m.group(1))
            except ValueError:
                pass
    return None


def _check_code_syntax(folder: str, cleaned: str, updated: str) -> tuple[bool, str]:
    """Run live syntax verification (.json / .py via py_compile / .js/.mjs/.cjs via node --check)."""
    _, ext = os.path.splitext(cleaned.lower())

    if ext == ".json":
        try:
            json.loads(updated)
        except json.JSONDecodeError as exc:
            return False, f"JSON syntax error after patch: {exc}"
        return True, ""

    if ext == ".py":
        tmp_dir = tempfile.mkdtemp(prefix="hosty_pycheck_")
        tmp_file = os.path.join(tmp_dir, os.path.basename(cleaned))
        try:
            with open(tmp_file, "w", encoding="utf-8") as tf:
                tf.write(updated)
            res = subprocess.run(
                [sys.executable, "-m", "py_compile", tmp_file],
                capture_output=True,
                text=True,
                env=build_bot_env(folder),
                timeout=15,
            )
            if res.returncode != 0:
                err_msg = (res.stderr or res.stdout or "py_compile failed").strip()
                err_msg = err_msg.replace(tmp_file, cleaned)
                return False, f"Python syntax check failed: {err_msg[:600]}"
        except Exception as exc:
            return False, f"Python syntax check error: {exc}"
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
        return True, ""

    if ext in {".js", ".mjs", ".cjs"}:
        node_bin = shutil.which("node")
        if not node_bin:
            return True, ""
        tmp_dir = tempfile.mkdtemp(prefix="hosty_jscheck_")
        tmp_file = os.path.join(tmp_dir, os.path.basename(cleaned))
        try:
            pkg_src = os.path.join(folder, "package.json")
            if is_safe_path(folder, "package.json") and os.path.isfile(pkg_src):
                try:
                    shutil.copy2(pkg_src, os.path.join(tmp_dir, "package.json"))
                except OSError:
                    pass
            with open(tmp_file, "w", encoding="utf-8") as tf:
                tf.write(updated)
            res = subprocess.run(
                [node_bin, "--check", tmp_file],
                capture_output=True,
                text=True,
                env=build_bot_env(folder),
                timeout=15,
            )
            if res.returncode != 0:
                err_msg = (res.stderr or res.stdout or "node --check failed").strip()
                err_msg = err_msg.replace(tmp_file, cleaned)
                return False, f"JavaScript syntax check failed: {err_msg[:600]}"
        except Exception as exc:
            return False, f"JavaScript syntax check error: {exc}"
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
        return True, ""

    return True, ""


def verify_proposed_patch(
    folder: str,
    rel_path: str,
    old_code: str,
    new_code: str,
    focus_line: int | None = None,
    resolved_out: dict[str, str] | None = None,
) -> tuple[bool, str]:
    if not isinstance(rel_path, str) or not rel_path.strip():
        return False, "Missing target file path."
    cleaned = rel_path.strip().replace("\\", "/")
    if _is_sensitive_env_file(cleaned) or os.path.basename(cleaned) == BACKUP_FILENAME:
        return False, "Refusing to patch protected file."
    if not is_safe_path(folder, cleaned):
        return False, f"Invalid or unsafe file path: {cleaned}"

    fpath = os.path.join(folder, cleaned)
    if os.path.islink(fpath) or not os.path.isfile(fpath):
        return False, f"Target file does not exist: {cleaned}"
    if not isinstance(old_code, str) or not old_code or not isinstance(new_code, str):
        return False, "old_code and new_code must be non-empty/valid strings."

    norm_old = _normalize_newlines(old_code)
    norm_new = _normalize_newlines(new_code)
    if norm_old == norm_new:
        return False, "new_code is identical to old_code; no changes proposed."

    try:
        with open(fpath, "r", encoding="utf-8", errors="replace") as f:
            content = _normalize_newlines(f.read())
    except OSError as exc:
        return False, f"Failed to read {cleaned}: {exc}"

    effective_old = norm_old
    effective_new = norm_new
    match_count = content.count(effective_old)
    if match_count == 0:
        return False, f"old_code was not found verbatim in {cleaned}. Provide exact raw source lines without line numbers."
    if match_count > 1:
        parsed_focus: int | None = None
        if focus_line is not None:
            try:
                parsed_focus = max(1, int(focus_line))
            except (TypeError, ValueError):
                parsed_focus = None
        if parsed_focus is not None:
            expanded = _expand_unique_span_around_line(content, effective_old, effective_new, parsed_focus)
            if expanded is not None:
                effective_old, effective_new = expanded
                match_count = content.count(effective_old)
        if match_count > 1:
            return False, f"old_code matched {match_count} times in {cleaned}; include more surrounding context so it is unique."

    if resolved_out is not None:
        resolved_out["old_code"] = effective_old
        resolved_out["new_code"] = effective_new

    updated = content.replace(effective_old, effective_new, 1)
    return _check_code_syntax(folder, cleaned, updated)


def _extract_llm_json(raw_text: str) -> dict | None:
    if not raw_text or not isinstance(raw_text, str):
        return None

    # Strip reasoning blocks (<think>...</think>) before any JSON extraction
    raw_text = re.sub(r"<think>.*?</think>", "", raw_text, flags=re.IGNORECASE | re.DOTALL)
    if re.search(r"</think>", raw_text, flags=re.IGNORECASE):
        raw_text = re.split(r"</think>", raw_text, flags=re.IGNORECASE)[-1]
    if not raw_text.strip():
        return None

    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text.strip(), flags=re.MULTILINE).strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass

    fenced = re.search(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", raw_text)
    if fenced:
        try:
            parsed = json.loads(fenced.group(1))
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass

    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", raw_text):
        try:
            parsed, _ = decoder.raw_decode(raw_text, match.start())
            if isinstance(parsed, dict) and (
                "action" in parsed or "explanation_ar" in parsed or "can_patch" in parsed
            ):
                return parsed
        except Exception:
            continue

    brace_match = re.search(r"\{[\s\S]*\}", raw_text)
    if brace_match:
        try:
            parsed = json.loads(brace_match.group(0))
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass

    return None


def _compact_context_text(text: str, limit: int) -> str:
    """Shrink the debug-context message while NEVER truncating ERROR LOG or the primary stack-trace window."""
    if len(text) <= limit:
        return text
    marker = "\n... [compacted] ..."

    tree_i = text.find("PROJECT FILE TREE")
    err_i = text.find("ERROR LOG (last")
    if err_i < 0:
        return text[: max(0, limit - len(marker))] + marker

    # 1. Drop project file tree + package.json/requirements.txt block
    if 0 <= tree_i < err_i:
        text = text[:tree_i] + "PROJECT FILE TREE / manifests: [omitted to fit token limit]\n\n" + text[err_i:]
        if len(text) <= limit:
            return text

    # 2. Drop secondary code windows (keep the primary failing frame window)
    err_i = text.find("ERROR LOG (last")
    win_i = text.find("\n[CODE WINDOW:", err_i)
    if win_i >= 0:
        second = text.find("\n[CODE WINDOW:", win_i + 1)
        if second > 0:
            text = text[:second] + "\n... [additional code windows omitted] ..."
            if len(text) <= limit:
                return text
        # 3. Trim only the tail of the primary window, preserving ERROR LOG intact
        keep = limit - len(marker)
        if keep > win_i:
            return text[:keep] + marker
    return text


def _compact_messages_for_groq(messages: list[dict[str, str]], max_chars: int = 14500) -> list[dict[str, str]]:
    msgs = [{"role": str(m.get("role", "user")), "content": str(m.get("content", ""))} for m in messages]
    if not msgs:
        return msgs

    def _total() -> int:
        return sum(len(m["content"]) for m in msgs)

    # 1. Trim project file tree + manifests from the initial context first
    if _total() > max_chars and len(msgs) >= 2:
        t_i = msgs[1]["content"].find("PROJECT FILE TREE")
        e_i = msgs[1]["content"].find("ERROR LOG (last")
        if 0 <= t_i < e_i:
            msgs[1]["content"] = (
                msgs[1]["content"][:t_i]
                + "PROJECT FILE TREE / manifests: [omitted to fit token limit]\n\n"
                + msgs[1]["content"][e_i:]
            )

    # 2. Drop oldest middle turns while preserving system (0), initial context (1), and latest turn (-1)
    while _total() > max_chars and len(msgs) > 3:
        msgs.pop(2)

    if _total() <= max_chars:
        return msgs

    # 3. Compact initial context (index 1) without ever truncating ERROR LOG / primary stack-trace window
    if len(msgs) >= 3:
        reserved = len(msgs[0]["content"]) + len(msgs[-1]["content"])
        if reserved < max_chars:
            msgs[1]["content"] = _compact_context_text(msgs[1]["content"], max_chars - reserved)
        else:
            msgs.pop(1)
    elif len(msgs) == 2:
        # [system, user-context] only
        reserved = len(msgs[0]["content"])
        if reserved < max_chars:
            msgs[1]["content"] = _compact_context_text(msgs[1]["content"], max_chars - reserved)

    # 4. Last resort: trim the oldest part of the most recent inspection result
    if _total() > max_chars and len(msgs) >= 3:
        other_len = sum(len(m["content"]) for m in msgs[:-1])
        avail_last = max(200, max_chars - other_len)
        if len(msgs[-1]["content"]) > avail_last:
            msgs[-1]["content"] = msgs[-1]["content"][-avail_last:]

    return msgs


def _parse_groq_tool_use_failed(res_obj) -> dict | None:
    try:
        err_body = res_obj.json()
    except Exception:
        return None
    if not isinstance(err_body, dict):
        return None
    err_info = err_body.get("error")
    if not isinstance(err_info, dict) or err_info.get("code") != "tool_use_failed":
        return None

    fg_raw = err_info.get("failed_generation")
    if not fg_raw:
        return None

    fg_parsed = fg_raw if isinstance(fg_raw, dict) else _extract_llm_json(str(fg_raw))
    if not isinstance(fg_parsed, dict):
        return None

    if fg_parsed.get("action") in ("inspect", "final"):
        return fg_parsed

    fn_name = str(fg_parsed.get("name", "")).split(".")[-1].strip()
    raw_args = fg_parsed.get("arguments", {})
    if isinstance(raw_args, str):
        parsed_args = _extract_llm_json(raw_args) or {}
    elif isinstance(raw_args, dict):
        parsed_args = raw_args
    else:
        parsed_args = {}

    if fn_name in ("read_file_lines", "search_in_project"):
        return {"action": "inspect", "op": fn_name, **parsed_args}
    return None


def _plain_text_candidate(text: str) -> dict | None:
    """Wrap a natural-language (non-JSON) provider reply as a chat reply instead of failing."""
    if not isinstance(text, str):
        return None
    t = re.sub(r"<think>.*?</think>", "", text, flags=re.IGNORECASE | re.DOTALL)
    if re.search(r"</think>", t, flags=re.IGNORECASE):
        t = re.split(r"</think>", t, flags=re.IGNORECASE)[-1]
    t = re.sub(r"^```[A-Za-z]*\s*|\s*```$", "", t.strip()).strip()
    if len(t) < 2:
        return None
    if t.startswith("{") or '"reply"' in t[:200]:
        # Truncated / malformed JSON: salvage only the reply string, never leak raw JSON to the user
        m = re.search(r'"(?:reply|explanation_ar|answer|message)"\s*:\s*"((?:[^"\\]|\\.)*)', t)
        if not m:
            return None
        try:
            salvaged = json.loads('"' + m.group(1) + '"')
        except Exception:
            salvaged = m.group(1)
        salvaged = str(salvaged).strip()
        return {"reply": salvaged, "mode": "chat", "patch": None} if len(salvaged) >= 2 else None
    return {"reply": t, "mode": "chat", "patch": None}


def _extract_usage_tokens(
    body: object,
    fallback_prompt_text: str,
    fallback_completion_text: str,
) -> tuple[int, int]:
    """Extract (prompt_tokens, completion_tokens) from provider response JSON, or estimate via len // 4."""
    prompt_toks: int | None = None
    completion_toks: int | None = None
    if isinstance(body, dict):
        usage = body.get("usage")
        if isinstance(usage, dict):
            pt = usage.get("prompt_tokens")
            ct = usage.get("completion_tokens")
            if isinstance(pt, (int, float)) and not isinstance(pt, bool) and pt >= 0:
                prompt_toks = int(pt)
            if isinstance(ct, (int, float)) and not isinstance(ct, bool) and ct >= 0:
                completion_toks = int(ct)
        if prompt_toks is None or completion_toks is None:
            meta_usage = body.get("usageMetadata")
            if isinstance(meta_usage, dict):
                pt = meta_usage.get("promptTokenCount")
                ct = meta_usage.get("candidatesTokenCount")
                if prompt_toks is None and isinstance(pt, (int, float)) and not isinstance(pt, bool) and pt >= 0:
                    prompt_toks = int(pt)
                if completion_toks is None and isinstance(ct, (int, float)) and not isinstance(ct, bool) and ct >= 0:
                    completion_toks = int(ct)
    if prompt_toks is None:
        prompt_toks = len(fallback_prompt_text) // 4
    if completion_toks is None:
        completion_toks = len(fallback_completion_text) // 4
    return max(0, prompt_toks), max(0, completion_toks)


def _compute_call_neurons_float(provider_name: str, prompt_tokens: int, completion_tokens: int) -> float:
    """Compute estimated Cloudflare Neurons (or nominal fallback points) for a single LLM call."""
    base_provider = provider_name.split(":plain_text", 1)[0]
    if base_provider == "cloudflare:@cf/qwen/qwen3-30b-a3b-fp8":
        return prompt_tokens * 4.63 / 1000.0 + completion_tokens * 30.45 / 1000.0
    if base_provider == "cloudflare:@cf/zai-org/glm-4.7-flash":
        return prompt_tokens * 5.5 / 1000.0 + completion_tokens * 36.4 / 1000.0
    if base_provider.startswith("cloudflare:"):
        return prompt_tokens * 10.0 / 1000.0 + completion_tokens * 40.0 / 1000.0
    # Gemini / Groq / OpenAI fallback: nominal 5 points for light fair-use metering
    return 5.0


def _call_llm_json(
    prompt: str | None = None,
    remaining_budget: float = 55.0,
    messages: list[dict[str, str]] | None = None,
    max_completion_tokens: int = 4096,
    cf_models: list[str] | None = None,
    allow_plain_text_fallback: bool = False,
    cf_timeout_cap: float = 45.0,
    fallback_timeout_cap: float | None = None,
    diag: dict | None = None,
) -> dict | None:
    if messages is None:
        messages = [{"role": "user", "content": prompt or ""}]
    if prompt is None:
        prompt = "\n\n".join(str(m.get("content", "")) for m in messages)

    tok_cap = max(1, int(max_completion_tokens))
    call_started = time.monotonic()
    total_budget = max(5.0, float(remaining_budget))
    errors: list[str] = []
    if diag is not None:
        diag.setdefault("errors", errors)
        errors = diag["errors"]

    def _record_usage(provider_name: str, body: object, prompt_text: str, completion_text: str) -> None:
        if diag is None:
            return
        pt, ct = _extract_usage_tokens(body, prompt_text, completion_text)
        neurons_f = _compute_call_neurons_float(provider_name, pt, ct)
        diag["provider"] = provider_name
        diag["prompt_tokens"] = pt
        diag["completion_tokens"] = ct
        diag["neurons_raw"] = neurons_f
        diag["neurons_used"] = int(round(neurons_f))

    def _err(msg: str) -> None:
        errors.append(msg[:160])

    cf_reserve = 6.0 if ((GEMINI_API_KEY or GROQ_API_KEY) and total_budget >= 15.0) else 0.0
    groq_reserve = 6.0 if (GROQ_API_KEY and total_budget >= 15.0) else 0.0

    def _timeout_for(cap: float, reserve: float = 0.0) -> float | None:
        left = total_budget - (time.monotonic() - call_started) - reserve
        if left < 3.0:
            return None
        return max(3.0, min(cap, left))

    def _fb_cap(default_cap: float) -> float:
        return min(default_cap, fallback_timeout_cap) if fallback_timeout_cap else default_cap

    def _accept(text: str, provider_name: str, body: object = None, prompt_text: str = "") -> dict | None:
        parsed = _extract_llm_json(text)
        if parsed:
            _record_usage(provider_name, body, prompt_text, text)
            return parsed
        if allow_plain_text_fallback:
            plain = _plain_text_candidate(text)
            if plain:
                _record_usage(provider_name + ":plain_text", body, prompt_text, text)
                return plain
        return None

    # 1. Primary: Cloudflare Workers AI (full uncompacted messages)
    if CF_ACCOUNT_ID and CF_API_TOKEN:
        cf_url = f"https://api.cloudflare.com/client/v4/accounts/{CF_ACCOUNT_ID}/ai/v1/chat/completions"
        active_cf_models = (
            tuple(cf_models)
            if cf_models is not None
            else (
                "@cf/zai-org/glm-4.7-flash",
                "@cf/openai/gpt-oss-120b",
                "@cf/qwen/qwen2.5-coder-32b-instruct",
            )
        )
        for cf_model in active_cf_models:
            cf_timeout = _timeout_for(cf_timeout_cap, reserve=cf_reserve)
            if cf_timeout is None:
                _err("cloudflare: out of time budget")
                break
            try:
                cf_payload: dict[str, object] = {
                    "model": cf_model,
                    "messages": messages,
                    "max_tokens": tok_cap,
                    "max_completion_tokens": tok_cap,
                    "temperature": 0.1,
                }
                if cf_model == "@cf/zai-org/glm-4.7-flash":
                    cf_payload["chat_template_kwargs"] = {"enable_thinking": False}
                elif cf_model == "@cf/openai/gpt-oss-120b":
                    cf_payload["reasoning_effort"] = "low"

                res = requests.post(
                    cf_url,
                    headers={"Authorization": f"Bearer {CF_API_TOKEN}", "Content-Type": "application/json"},
                    json=cf_payload,
                    timeout=cf_timeout,
                )
                if res.status_code == 200:
                    body = res.json()
                    text = (body["choices"][0]["message"].get("content") or "")
                    accepted = _accept(text, f"cloudflare:{cf_model}", body=body, prompt_text=prompt)
                    if accepted:
                        return accepted
                    _err(f"cloudflare {cf_model}: empty/unparseable reply")
                    logger.warning(
                        "Cloudflare model %s returned empty/unparseable JSON: %s",
                        cf_model,
                        res.text[:300],
                    )
                else:
                    _err(f"cloudflare {cf_model}: HTTP {res.status_code}")
                    logger.warning("Cloudflare model %s failed (%s): %s", cf_model, res.status_code, res.text[:200])
            except Exception as exc:
                _err(f"cloudflare {cf_model}: {type(exc).__name__}")
                logger.warning("Cloudflare model %s exception: %s", cf_model, exc)

    # 2. Secondary: Gemini
    if GEMINI_API_KEY:
        for model_id in ("gemini-3.8-flash", "gemini-4-hydrogen", "gemini-3.5-flash-lite"):
            gem_timeout = _timeout_for(_fb_cap(45.0), reserve=groq_reserve)
            if gem_timeout is None:
                _err("gemini: out of time budget")
                break
            try:
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_id}:generateContent"
                gen_config: dict[str, object] = {
                    "responseMimeType": "application/json",
                    "temperature": 0.1,
                    "maxOutputTokens": tok_cap,
                }
                if model_id == "gemini-4-hydrogen":
                    gen_config["thinkingConfig"] = {"thinkingLevel": "low"}

                res = requests.post(
                    url,
                    headers={"x-goog-api-key": GEMINI_API_KEY, "Content-Type": "application/json"},
                    json={
                        "contents": [{"parts": [{"text": prompt}]}],
                        "generationConfig": gen_config,
                    },
                    timeout=gem_timeout,
                )
                if res.ok:
                    body = res.json()
                    parts = body["candidates"][0]["content"]["parts"]
                    text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
                    accepted = _accept(text, f"gemini:{model_id}", body=body, prompt_text=prompt)
                    if accepted:
                        return accepted
                    _err(f"gemini {model_id}: unparseable reply")
                    logger.warning("Gemini model %s returned unparseable JSON: %s", model_id, text[:200])
                else:
                    _err(f"gemini {model_id}: HTTP {res.status_code}")
                    logger.warning("Gemini model %s failed (%s): %s", model_id, res.status_code, res.text[:200])
            except Exception as exc:
                _err(f"gemini {model_id}: {type(exc).__name__}")
                logger.warning("Gemini model %s exception: %s", model_id, exc)

    # 3. Fallback: Groq (openai/gpt-oss-120b, compacted <= 14,500 chars; ERROR LOG / stack trace preserved)
    groq_timeout = _timeout_for(_fb_cap(20.0)) if GROQ_API_KEY else None
    if GROQ_API_KEY and groq_timeout is None:
        _err("groq: out of time budget")
    if GROQ_API_KEY and groq_timeout is not None:
        groq_messages = _compact_messages_for_groq(messages, max_chars=14500)
        groq_prompt = "\n\n".join(str(m.get("content", "")) for m in groq_messages)
        try:
            res = requests.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers={"Authorization": f"Bearer {GROQ_API_KEY}", "Content-Type": "application/json"},
                json={
                    "model": "openai/gpt-oss-120b",
                    "messages": groq_messages,
                    "response_format": {"type": "json_object"},
                    "max_tokens": tok_cap,
                    "max_completion_tokens": tok_cap,
                    "temperature": 0.1,
                },
                timeout=groq_timeout,
            )
            if res.ok:
                body = res.json()
                text = body["choices"][0]["message"]["content"] or ""
                accepted = _accept(text, "groq:openai/gpt-oss-120b", body=body, prompt_text=groq_prompt)
                if accepted:
                    return accepted
                _err("groq: unparseable reply")
                logger.warning("Groq returned unparseable JSON: %s", text[:200])
            else:
                if res.status_code == 400:
                    recovered = _parse_groq_tool_use_failed(res)
                    if recovered:
                        logger.warning("Recovered Groq 400 tool_use_failed into inspect op: %s", recovered.get("op"))
                        _record_usage("groq:tool_use_failed_recovered", None, groq_prompt, res.text or "")
                        return recovered
                _err(f"groq: HTTP {res.status_code}")
                logger.warning("Groq failed (%s): %s", res.status_code, res.text[:200])
        except Exception as exc:
            _err(f"groq: {type(exc).__name__}")
            logger.warning("Groq exception: %s", exc)

    # 4. Final fallback: OpenAI (gpt-4o-mini)
    if OPENAI_API_KEY:
        openai_timeout = _timeout_for(_fb_cap(30.0))
        if openai_timeout is None:
            _err("openai: out of time budget")
        else:
            try:
                res = requests.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {OPENAI_API_KEY}", "Content-Type": "application/json"},
                    json={
                        "model": "gpt-4o-mini",
                        "messages": messages,
                        "response_format": {"type": "json_object"},
                        "max_tokens": tok_cap,
                        "temperature": 0.1,
                    },
                    timeout=openai_timeout,
                )
                if res.ok:
                    body = res.json()
                    text = body["choices"][0]["message"]["content"] or ""
                    accepted = _accept(text, "openai:gpt-4o-mini", body=body, prompt_text=prompt)
                    if accepted:
                        return accepted
                    _err("openai: unparseable reply")
                    logger.warning("OpenAI returned unparseable JSON: %s", text[:200])
                else:
                    _err(f"openai: HTTP {res.status_code}")
                    logger.warning("OpenAI failed (%s): %s", res.status_code, res.text[:200])
            except Exception as exc:
                _err(f"openai: {type(exc).__name__}")
                logger.warning("OpenAI exception: %s", exc)

    return None


def _build_debugger_system_prompt() -> str:
    return (
        "You are an expert multi-file Discord bot debugger (Python & Node.js) running in a read-only diagnostic loop.\n"
        "Return ONLY a plain JSON object. Never emit native function/tool calls.\n"
        "STRICT RULES:\n"
        "1. Base diagnosis strictly on real evidence from ERROR LOG, RUNTIME STATE, and inspected project files.\n"
        "2. NEVER claim a variable, module, or function is undefined without verifying via `search_in_project` or `read_file_lines`.\n"
        "3. If RUNTIME STATE shows `is_running: true` and ERROR LOG shows no real errors/crashes, return `action: \"final\"` with `can_patch: false` and a clear Arabic confirmation that the bot is running normally.\n"
        "4. Never fabricate patches for unrelated lines. If the issue is missing Secrets/tokens/external services or Discord intents, set `can_patch: false` and explain the exact fix steps in Arabic.\n"
        "5. In `final`, `old_code` MUST be exact raw source code WITHOUT line numbers (never include `123 | ` prefixes) and MUST match uniquely inside `file`.\n\n"
        "RESPONSE PROTOCOL (Return STRICT JSON ONLY, matching one of):\n"
        '- Inspect file lines (max 200 lines): {"action": "inspect", "op": "read_file_lines", "path": "relative/path", "start_line": 1, "end_line": 120}\n'
        '- Search project text: {"action": "inspect", "op": "search_in_project", "query": "symbol_or_text"}\n'
        '- Final diagnosis: {"action": "final", "explanation_ar": "شرح واضح ومختصر للسبب والحل بالعربي", "can_patch": true, "file": "relative/path", "old_code": "exact raw code", "new_code": "fixed raw code"}\n'
    )


def run_agentic_debugger(
    folder: str,
    bot_key: str,
    error_log: str,
    context: dict | None = None,
) -> dict | None:
    if context is None:
        context = build_debug_context(folder, bot_key, error_log)

    deadline = time.monotonic() + 100.0
    messages: list[dict[str, str]] = [
        {"role": "system", "content": _build_debugger_system_prompt()},
        {"role": "user", "content": context["summary_text"]},
    ]
    default_file = detect_main_file(folder) or ""
    inspect_count = 0
    max_inspections = 3
    final_response: dict | None = None

    for _turn in range(max_inspections + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 1.0:
            break

        reply = _call_llm_json(remaining_budget=remaining, messages=messages)
        if not reply:
            return None

        action = str(reply.get("action", "")).strip().lower()
        if not action:
            action = "final"

        if action == "inspect" and inspect_count < max_inspections:
            inspect_count += 1
            op = str(reply.get("op") or reply.get("tool") or "").strip()
            if op == "read_file_lines":
                tool_out = read_file_lines(
                    folder,
                    reply.get("path", ""),
                    reply.get("start_line", 1),
                    reply.get("end_line", 200),
                )
            elif op == "search_in_project":
                tool_out = search_in_project(folder, reply.get("query", ""))
            else:
                tool_out = f"Unknown inspection op '{op}'. Use read_file_lines or search_in_project, or return action='final' JSON."

            messages.append({
                "role": "assistant",
                "content": json.dumps(reply, ensure_ascii=False),
            })
            obs_text = f"INSPECTION RESULT ({inspect_count}/{max_inspections}):\n{tool_out[:5000]}"
            if inspect_count >= max_inspections:
                obs_text += "\n\nInspection limit reached (3/3). You MUST now return a plain action='final' JSON object."
            messages.append({"role": "user", "content": obs_text})
            continue

        final_response = reply
        break

    if not final_response:
        return None

    # Pre-apply syntax & uniqueness verification gate (with 1 self-correction attempt)
    if final_response.get("can_patch"):
        prev_explanation = str(final_response.get("explanation_ar") or "").strip()
        rel_file = str(final_response.get("file") or default_file or "").strip().replace("\\", "/")
        old_code = final_response.get("old_code", "")
        new_code = final_response.get("new_code", "")
        resolved: dict[str, str] = {}
        raw_focus = final_response.get("focus_line")
        ok, verify_err = verify_proposed_patch(
            folder, rel_file, old_code, new_code, focus_line=raw_focus, resolved_out=resolved
        )

        if not ok:
            remaining = deadline - time.monotonic()
            if remaining > 3.0:
                messages.append({
                    "role": "assistant",
                    "content": json.dumps(final_response, ensure_ascii=False),
                })
                messages.append({
                    "role": "user",
                    "content": (
                        f"PROPOSED PATCH FAILED VERIFICATION:\n"
                        f"Target file: {rel_file}\n"
                        f"Verification error: {verify_err}\n"
                        f"Return a corrected plain JSON object with action='final', exact raw old_code (no line numbers), and valid syntax, "
                        f"or set can_patch=false and explain the fix in Arabic."
                    ),
                })
                retry_reply = _call_llm_json(remaining_budget=remaining, messages=messages)
                if retry_reply:
                    if not retry_reply.get("explanation_ar") and prev_explanation:
                        retry_reply["explanation_ar"] = prev_explanation
                    final_response = retry_reply
                    if final_response.get("can_patch"):
                        rel_file = str(final_response.get("file") or rel_file or default_file or "").strip().replace("\\", "/")
                        old_code = final_response.get("old_code", "")
                        new_code = final_response.get("new_code", "")
                        resolved = {}
                        ok, verify_err = verify_proposed_patch(
                            folder,
                            rel_file,
                            old_code,
                            new_code,
                            focus_line=final_response.get("focus_line"),
                            resolved_out=resolved,
                        )

        if ok:
            final_response["file"] = rel_file
            if resolved:
                final_response["old_code"] = resolved["old_code"]
                final_response["new_code"] = resolved["new_code"]
        else:
            logger.warning("Autofix patch downgraded after verification failure: %s", verify_err)
            preserved_explanation = str(final_response.get("explanation_ar") or prev_explanation or "").strip()
            return {
                "explanation_ar": preserved_explanation or "تعذر التحقق من سلامة التعديل المقترح تلقائياً. راجع سجل الأخطاء للتفاصيل.",
                "can_patch": False,
            }

    return final_response


def call_llm_for_fix(error_log: str, filename: str, file_content: str) -> dict | None:
    prompt = (
        "You are an expert Discord bot debugger (Python & Node.js). "
        "Analyze the error log and source file below. Return STRICT JSON ONLY (no markdown fences) with keys:\n"
        '{"explanation_ar": "شرح واضح ومختصر للسبب والحل بالعربي", '
        '"can_patch": true/false, "old_code": "exact snippet from file", "new_code": "fixed snippet"}\n\n'
        f"FILE ({filename}):\n{file_content[:6000]}\n\nERROR LOG:\n{error_log[-2500:]}"
    )
    return _call_llm_json(prompt, remaining_budget=60.0)


def _has_ai_keys() -> bool:
    has_primary = bool(AI_PRIMARY_URL and AI_PRIMARY_KEY and AI_PRIMARY_MODELS)
    has_secondary = bool(AI_SECONDARY_URL and AI_SECONDARY_KEY and AI_SECONDARY_MODELS)
    return bool(
        has_primary
        or has_secondary
        or GEMINI_API_KEY
        or GROQ_API_KEY
        or OPENAI_API_KEY
        or (CF_ACCOUNT_ID and CF_API_TOKEN)
    )


def _list_project_files(folder: str, limit: int = 50) -> tuple[list[str], int]:
    all_files: list[str] = []
    for root, dirs, files in os.walk(folder, followlinks=False):
        dirs[:] = [
            d
            for d in sorted(dirs)
            if d not in _EXCLUDED_PROJECT_DIRS and not os.path.islink(os.path.join(root, d))
        ]
        for fname in sorted(files):
            fp = os.path.join(root, fname)
            if os.path.islink(fp):
                continue
            rel = os.path.relpath(fp, folder).replace("\\", "/")
            if rel in {"bot_log.txt", BACKUP_FILENAME} or _is_sensitive_env_file(rel) or not is_safe_path(folder, rel):
                continue
            all_files.append(rel)
    return all_files[:limit], len(all_files)


def _strip_emojis(text: str) -> str:
    if not isinstance(text, str):
        return ""
    cleaned = re.sub(r"[\U0001F300-\U0001FAFF\u2600-\u27BF\uFE0F\u200D]", "", text)
    return cleaned.strip()


# ==============================================================================
# NATIVE TOOL-CALLING AI CHAT AGENT (/api/ai_chat)
# ==============================================================================
_CHAT_CF_MODELS = ["@cf/qwen/qwen3-30b-a3b-fp8", "@cf/zai-org/glm-4.7-flash"]  # used by _ai_diagnose_crash_ar
_AGENT_CF_MODELS = ("@cf/qwen/qwen3-30b-a3b-fp8",)
MAX_TOOL_ROUNDS = 6
_CHAT_AGENT_DEADLINE_SECONDS = 52.0
_CHAT_AGENT_HTTP_TIMEOUT = 25.0
_AGENT_MAX_FILE_BYTES = 3 * 1024 * 1024  # 3 MB cap per workspace file
_AGENT_READ_MAX_LINES = 60               # hard cap per read_lines call
_AGENT_SEARCH_MAX_HITS = 12              # max matches returned by search_code
_AGENT_SEARCH_SNIPPET_CHARS = 100        # max snippet length per search_code match
_AGENT_TREE_MAX_ENTRIES = 30             # max file tree entries in initial context
_AGENT_MAX_TOKENS = 2048                 # max completion tokens per agent call (leaves headroom for reasoning)
_AGENT_TOOL_RESULT_MAX_CHARS = 3500      # max chars per tool response appended to messages
_PROVIDER_COOLDOWN_SECONDS = 60.0        # 60-second cooldown after HTTP 429 or 402 (never for Cloudflare fallback)
_PROVIDER_COOLDOWN_UNTIL: dict[tuple[str, str], float] = {}
_PROVIDER_COOLDOWN_LOCK = threading.Lock()
_CHAT_AGENT_ASYNC_DEADLINE_SECONDS = 90.0
_AI_CHAT_JOB_TTL_SECONDS = 600.0         # prune async jobs older than 10 minutes
AI_CHAT_JOBS: dict[str, dict] = {}
_AI_CHAT_JOBS_LOCK = threading.Lock()
_AGENT_EXCLUDED_DIRS = frozenset({
    "node_modules",
    ".hosty_libs",
    "__pycache__",
    ".git",
    "venv",
    ".venv",
})
_AGENT_LOCKFILES = frozenset({"package-lock.json", "yarn.lock", "pnpm-lock.yaml"})
_CHAT_HONEST_TIMEOUT_REPLY = (
    "انتهى الوقت المخصص لتحليل الملفات في هذه الجولة. حدد اسم الملف أو السؤال بشكل أدق وأعد المحاولة."
)
_MAX_CHAT_IMAGES = 3
_MAX_CHAT_IMAGE_BYTES = 800 * 1024  # 800 KB decoded max per image
_VISION_IMAGE_TOKEN_ESTIMATE = 1500
_VISION_FALLBACK_REPLY = (
    "تحليل الصور متوقف مؤقتاً بسبب الضغط، من فضلك انسخ نص الخطأ وابعته هنا وهحلهولك فوراً."
)
_VISION_DEFAULT_PROMPT = "حلّل صورة الخطأ المرفقة وساعدني في إصلاحه."
_VISION_DATA_URL_RE = re.compile(
    r"^data:image/(jpeg|jpg|png|webp|gif);base64,(.+)$",
    re.IGNORECASE | re.DOTALL,
)
_VISION_MODEL_EXACT = frozenset({
    "deepseek/deepseek-v4.1-flash-1214:free",
    "anthropic/claude-haiku-5.5",
    "vaaya/free",
    "deepseek/deepseek-v4-flash:free",
})
_VISION_MODEL_SUBSTRINGS = ("deepseek-v4", "claude", "gemma-4", "vaaya/free")
_TEXT_ONLY_MODEL_SUBSTRINGS = ("gpt-oss-120b", "gpt-oss-20b", "qwen3-30b-a3b-fp8")
_ERROR_MENTION_RE = re.compile(
    r"(ايرور|إيرور|خطأ|وقع|فصل|كراش|انهار|مشكلة|مش شغال|بايظ|\berror\b|\bcrash\b|\btraceback\b|\bexception\b)",
    re.IGNORECASE,
)


def _validate_chat_images(raw_images: object) -> tuple[list[str], str | None]:
    """Validate up to 3 base64 image data URLs (<= 800 KB decoded each)."""
    if raw_images is None:
        return [], None
    if not isinstance(raw_images, list):
        return [], "images must be an array of base64 data URLs"
    if len(raw_images) > _MAX_CHAT_IMAGES:
        return [], f"Too many images: maximum is {_MAX_CHAT_IMAGES} per request"

    validated: list[str] = []
    for idx, item in enumerate(raw_images):
        if not isinstance(item, str) or not item.strip():
            return [], f"images[{idx}] must be a non-empty base64 image data URL"
        url = item.strip()
        m = _VISION_DATA_URL_RE.match(url)
        if not m:
            return [], f"images[{idx}] must be a valid data:image/(jpeg|jpg|png|webp|gif);base64,... URL"
        mime_sub = m.group(1).lower()
        b64_payload = re.sub(r"\s+", "", m.group(2))
        if not b64_payload:
            return [], f"images[{idx}] has empty base64 data"
        # Fast pre-check before decoding huge payloads
        if len(b64_payload) > int(_MAX_CHAT_IMAGE_BYTES * 4 / 3) + 16:
            return [], f"images[{idx}] exceeds the 800KB maximum size"
        try:
            decoded = base64.b64decode(b64_payload, validate=True)
        except Exception:
            return [], f"images[{idx}] contains invalid base64 data"
        if not decoded:
            return [], f"images[{idx}] decoded to empty data"
        if len(decoded) > _MAX_CHAT_IMAGE_BYTES:
            return [], f"images[{idx}] exceeds the 800KB maximum size"
        validated.append(f"data:image/{mime_sub};base64,{b64_payload}")
    return validated, None


def _is_vision_capable_model(tier: str, model_id: str) -> bool:
    """Allow only vision-capable models when images are attached; skip text-only/CF qwen3 models."""
    if tier == "cloudflare":
        return False
    mid = (model_id or "").strip().lower()
    if not mid or any(bad in mid for bad in _TEXT_ONLY_MODEL_SUBSTRINGS):
        return False
    if mid in _VISION_MODEL_EXACT:
        return True
    return any(tok in mid for tok in _VISION_MODEL_SUBSTRINGS)


def _sanitize_history_content(raw_content: object) -> str:
    """Keep chat history strictly text-only by replacing base64 images with lightweight markers."""
    if isinstance(raw_content, list):
        text_parts: list[str] = []
        img_count = 0
        for part in raw_content:
            if not isinstance(part, dict):
                continue
            ptype = part.get("type")
            if ptype == "text" and isinstance(part.get("text"), str):
                text_parts.append(part["text"].strip())
            elif ptype == "image_url":
                img_count += 1
        combined = " ".join(p for p in text_parts if p).strip()
        if img_count > 0:
            marker = f"[مرفق {img_count} صور]"
            combined = f"{combined} {marker}".strip() if combined else marker
        return combined[:600]
    if isinstance(raw_content, str):
        cleaned = re.sub(
            r"data:image/[a-zA-Z0-9.+-]+;base64,[A-Za-z0-9+/=\s]+",
            "[مرفق 1 صور]",
            raw_content,
            flags=re.IGNORECASE,
        )
        return cleaned.strip()[:600]
    return ""


def _extract_recent_error_log_snippet(folder: str, max_lines: int = 15, max_chars: int = 1000) -> str:
    """Return the last N non-empty lines of bot_log.txt, redacted and capped at max_chars."""
    log_path = os.path.join(folder, "bot_log.txt")
    if not os.path.isfile(log_path) or os.path.islink(log_path):
        return ""
    try:
        raw_log = read_log_tail(log_path, 4096)
    except Exception:
        return ""
    lines = [ln.rstrip() for ln in raw_log.splitlines() if ln.strip()]
    if not lines:
        return ""
    snippet = "\n".join(lines[-max_lines:])
    snippet = _redact_secrets_text(snippet)
    return snippet[-max_chars:]

_SECRET_KV_RE = re.compile(
    r'("(?:[^"\\]|\\.)*(?:token|secret|password|passwd|api[_-]?key|apikey|webhook|mongo[a-z_]*uri|authorization|private[_-]?key)'
    r'(?:[^"\\]|\\.)*"\s*:\s*)"(?:[^"\\]|\\.)*"',
    re.IGNORECASE,
)
_DISCORD_TOKEN_RE = re.compile(r"[MNO][A-Za-z\d_-]{23,27}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,}")


def _redact_secrets_text(text: str) -> str:
    if not isinstance(text, str) or not text:
        return text or ""
    out = _SECRET_KV_RE.sub(r'\1"[REDACTED]"', text)
    return _DISCORD_TOKEN_RE.sub("[REDACTED_TOKEN]", out)


def _is_protected_agent_file(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").strip("/")
    base = os.path.basename(norm).lower()
    if not base:
        return False
    if _is_sensitive_env_file(norm) or base == BACKUP_FILENAME.lower():
        return True
    if base in {"id_rsa", "id_ed25519", ".npmrc", ".pypirc"} or base.endswith((".pem", ".key")):
        return True
    return False


def _format_compact_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes}B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024.0:.1f}KB"
    return f"{num_bytes / (1024.0 * 1024.0):.2f}MB"


def _normalize_rel_agent_path(raw_path: object) -> str | None:
    if not isinstance(raw_path, str):
        return None
    cleaned = raw_path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.rstrip("/")
    if not cleaned or "\x00" in cleaned:
        return None
    return cleaned


def _is_binary_file_fast(fpath: str, fname: str) -> bool:
    _, ext = os.path.splitext(fname.lower())
    if ext in _BINARY_EXTENSIONS:
        return True
    try:
        with open(fpath, "rb") as bf:
            head = bf.read(1024)
        return b"\x00" in head
    except OSError:
        return True


def _tool_list_files(folder: str, subdir: object = "") -> str:
    raw_sub = subdir if isinstance(subdir, str) else ""
    cleaned_sub = raw_sub.strip().replace("\\", "/")
    while cleaned_sub.startswith("./"):
        cleaned_sub = cleaned_sub[2:]
    cleaned_sub = cleaned_sub.rstrip("/")

    if cleaned_sub in {"", "."}:
        target_dir = os.path.realpath(folder)
    else:
        if cleaned_sub.startswith("/") or not is_safe_path(folder, cleaned_sub):
            return "Access denied: path escapes workspace."
        if any(part in _AGENT_EXCLUDED_DIRS for part in cleaned_sub.split("/")):
            return "Access denied: excluded directory."
        if _is_protected_agent_file(cleaned_sub):
            return "Access denied: protected path."
        cand_dir = os.path.join(folder, cleaned_sub)
        if os.path.islink(cand_dir):
            return "Access denied: symbolic links are not allowed."
        if not os.path.isdir(cand_dir):
            return f"Error: directory not found: {cleaned_sub}"
        target_dir = cand_dir

    entries: list[str] = []
    max_entries = 120
    total_entries = 0

    for root, dirs, files in os.walk(target_dir, followlinks=False):
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            dp = os.path.join(root, d)
            if d in _AGENT_EXCLUDED_DIRS or os.path.islink(dp):
                continue
            rel_d = os.path.relpath(dp, folder).replace("\\", "/")
            if not is_safe_path(folder, rel_d):
                continue
            kept_dirs.append(d)
            if root == target_dir:
                total_entries += 1
                if len(entries) < max_entries:
                    entries.append(f"[dir]  {rel_d}/")
        dirs[:] = kept_dirs

        for fname in sorted(files):
            fp = os.path.join(root, fname)
            if os.path.islink(fp):
                continue
            rel = os.path.relpath(fp, folder).replace("\\", "/")
            if rel == "bot_log.txt" or _is_protected_agent_file(rel) or not is_safe_path(folder, rel):
                continue
            total_entries += 1
            if len(entries) >= max_entries:
                continue
            try:
                fsize = os.path.getsize(fp)
            except OSError:
                continue
            size_str = _format_compact_bytes(fsize)
            if fsize > _AGENT_MAX_FILE_BYTES:
                entries.append(f"{rel} ({size_str}, >3MB skipped)")
            elif _is_binary_file_fast(fp, fname):
                entries.append(f"{rel} ({size_str}, binary)")
            else:
                line_cnt = 0
                try:
                    with open(fp, "r", encoding="utf-8", errors="replace") as tf:
                        for _ in tf:
                            line_cnt += 1
                    entries.append(f"{rel} ({size_str}, {line_cnt} lines)")
                except OSError:
                    entries.append(f"{rel} ({size_str})")

    if not entries:
        return "(empty directory)"
    if total_entries > max_entries:
        entries.append(f"... (+{total_entries - max_entries} more entries; pass subdir to narrow)")
    return "\n".join(entries)


def _tool_search_code(folder: str, query: object, file_glob: object = "") -> str:
    if not isinstance(query, str) or not query.strip():
        return "Error: query must be a non-empty string."
    needle = query.strip().lower()
    glob_pat = (file_glob if isinstance(file_glob, str) else "").strip().replace("\\", "/")
    while glob_pat.startswith("./"):
        glob_pat = glob_pat[2:]
    glob_low = glob_pat.lower()

    primary_files: list[tuple[str, str, str]] = []
    deferred_lockfiles: list[tuple[str, str, str]] = []

    for root, dirs, files in os.walk(folder, followlinks=False):
        dirs[:] = [
            d
            for d in sorted(dirs)
            if d not in _AGENT_EXCLUDED_DIRS and not os.path.islink(os.path.join(root, d))
        ]
        for fname in sorted(files):
            fp = os.path.join(root, fname)
            if os.path.islink(fp):
                continue
            rel = os.path.relpath(fp, folder).replace("\\", "/")
            if rel == "bot_log.txt" or _is_protected_agent_file(rel) or not is_safe_path(folder, rel):
                continue
            if glob_low and not (
                fnmatch.fnmatch(rel.lower(), glob_low) or fnmatch.fnmatch(fname.lower(), glob_low)
            ):
                continue
            try:
                if os.path.getsize(fp) > _AGENT_MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            if _is_binary_file_fast(fp, fname):
                continue
            if fname.lower() in _AGENT_LOCKFILES:
                deferred_lockfiles.append((fp, rel, fname))
            else:
                primary_files.append((fp, rel, fname))

    hits: list[str] = []
    for fp, rel, _fname in primary_files + deferred_lockfiles:
        try:
            with open(fp, "r", encoding="utf-8", errors="replace") as tf:
                for line_no, raw_line in enumerate(tf, 1):
                    if needle in raw_line.lower():
                        snippet = _redact_secrets_text(raw_line.strip())[:_AGENT_SEARCH_SNIPPET_CHARS]
                        hits.append(f"{rel}:{line_no}: {snippet}")
                        if len(hits) >= _AGENT_SEARCH_MAX_HITS:
                            return "\n".join(hits)
        except OSError:
            continue

    if not hits:
        suffix = f" (file_glob='{glob_pat}')" if glob_pat else ""
        return f"No matches found for '{query.strip()}'{suffix}."
    return "\n".join(hits)


def _tool_read_lines(folder: str, path: object, start_line: object = 1, end_line: object = _AGENT_READ_MAX_LINES) -> str:
    cleaned = _normalize_rel_agent_path(path)
    if not cleaned:
        return "Error: path is required."
    if cleaned.startswith("/") or not is_safe_path(folder, cleaned):
        return "Access denied: path escapes workspace."
    if _is_protected_agent_file(cleaned):
        return "Access denied: protected secret or internal file."
    if any(part in _AGENT_EXCLUDED_DIRS for part in cleaned.split("/")):
        return "Access denied: excluded directory."

    fpath = os.path.join(folder, cleaned)
    if os.path.islink(fpath) or not os.path.isfile(fpath):
        return f"Error: file not found: {cleaned}"

    try:
        fsize = os.path.getsize(fpath)
    except OSError as exc:
        return f"Error reading {cleaned}: {exc}"
    if fsize > _AGENT_MAX_FILE_BYTES:
        return f"Error: {cleaned} exceeds 3 MB size limit ({_format_compact_bytes(fsize)})."
    if _is_binary_file_fast(fpath, os.path.basename(cleaned)):
        return f"Error: {cleaned} is a binary file and cannot be read as text."

    try:
        s_line = max(1, int(start_line))
    except (TypeError, ValueError):
        s_line = 1
    try:
        e_line = int(end_line)
    except (TypeError, ValueError):
        e_line = s_line + _AGENT_READ_MAX_LINES - 1
    if e_line < s_line:
        e_line = s_line
    e_line = min(e_line, s_line + _AGENT_READ_MAX_LINES - 1)

    out_lines: list[str] = []
    total_lines = 0
    actual_end = s_line - 1
    try:
        with open(fpath, "r", encoding="utf-8", errors="replace") as tf:
            for idx, raw in enumerate(tf, 1):
                total_lines = idx
                if s_line <= idx <= e_line:
                    text_ln = raw.rstrip("\r\n")
                    if len(text_ln) > 500:
                        text_ln = text_ln[:500] + " ... [line truncated]"
                    out_lines.append(f"{idx:4d} | {text_ln}")
                    actual_end = idx
    except OSError as exc:
        return f"Error reading {cleaned}: {exc}"

    if not out_lines:
        return f"[{cleaned}] No lines in range {s_line}-{e_line} (file has {total_lines} lines)."
    body = _redact_secrets_text("\n".join(out_lines))
    return f"[{cleaned} lines {s_line}-{actual_end} of {total_lines}]\n{body}"


def _find_surrounding_context_for_failed_patch(fpath: str, old_code: str) -> str:
    """Locate the closest real numbered lines in fpath when propose_edit fails verification."""
    try:
        if os.path.getsize(fpath) > _AGENT_MAX_FILE_BYTES:
            return ""
        with open(fpath, "r", encoding="utf-8", errors="replace") as f:
            file_lines = f.read().splitlines()
    except OSError:
        return ""
    if not file_lines:
        return "(file is empty)"

    total = len(file_lines)
    raw_candidates: list[str] = []
    if isinstance(old_code, str):
        for ln in old_code.splitlines():
            stripped = re.sub(r"^\s*\d+\s*\|\s?", "", ln).strip()
            if len(stripped) >= 4:
                raw_candidates.append(stripped)

    hit_lines: list[int] = []
    if raw_candidates:
        probes = sorted(raw_candidates, key=len, reverse=True)[:3]
        for probe in probes:
            p_low = probe.lower()
            for idx, fln in enumerate(file_lines, 1):
                if p_low in fln.lower():
                    if all(abs(idx - prev) > 15 for prev in hit_lines):
                        hit_lines.append(idx)
                    if len(hit_lines) >= 2:
                        break
            if hit_lines:
                break

    if not hit_lines and isinstance(old_code, str):
        toks = sorted(
            {t.lower() for t in re.findall(r"[\w\u0600-\u06FF]{4,}", old_code) if not t.isdigit()},
            key=len,
            reverse=True,
        )[:8]
        if toks:
            scored_lns: list[tuple[int, int]] = []
            for idx, fln in enumerate(file_lines, 1):
                fl_low = fln.lower()
                score = sum(len(t) for t in toks if t in fl_low)
                if score > 0:
                    scored_lns.append((score, idx))
            for _score, idx in sorted(scored_lns, key=lambda item: (-item[0], item[1])):
                if all(abs(idx - prev) > 15 for prev in hit_lines):
                    hit_lines.append(idx)
                if len(hit_lines) >= 2:
                    break

    if not hit_lines:
        end_cap = min(total, 50)
        numbered = [f"{i:4d} | {file_lines[i - 1][:300]}" for i in range(1, end_cap + 1)]
        return (
            f"No lines matched old_code; showing lines 1-{end_cap} of {total} "
            f"(use search_code/read_lines to inspect further):\n"
            + _redact_secrets_text("\n".join(numbered))[:2400]
        )

    blocks: list[str] = []
    for center in hit_lines[:2]:
        s_i = max(1, center - 18)
        e_i = min(total, center + 18)
        chunk = "\n".join(f"{i:4d} | {file_lines[i - 1][:300]}" for i in range(s_i, e_i + 1))
        blocks.append(f"[Real file lines {s_i}-{e_i} of {total}]\n{chunk}")
    return _redact_secrets_text("\n\n".join(blocks))[:2600]


def _strip_single_line_comment(line: str) -> str:
    """Strip trailing // or # single-line comment when outside string quotes."""
    in_quote: str | None = None
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_quote is not None:
            if ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            i += 1
            continue
        if ch == "#" or (ch == "/" and i + 1 < n and line[i + 1] == "/"):
            return line[:i]
        i += 1
    return line


def _normalize_code_for_noop_check(code: str) -> str:
    """Remove single-line comments (//, #) and normalize whitespace for no-op patch detection."""
    stripped_lines = [_strip_single_line_comment(ln) for ln in code.splitlines()]
    return re.sub(r"\s+", " ", "\n".join(stripped_lines)).strip()


def _apply_trailing_newline_policy(matched_old: str, new_str: str) -> str:
    if matched_old.endswith("\n") and new_str != "" and not new_str.endswith("\n"):
        return new_str + "\n"
    return new_str


def _resolve_edit_span_in_content(
    orig_content: str,
    pending_content: str,
    old_str: str,
    new_str: str,
    start_line: int | None = None,
    end_line: int | None = None,
) -> tuple[bool, str, str, str]:
    """Resolve an edit against pending_content (exact -> stripped line match -> optional start_line/end_line)."""
    pending_lines = pending_content.splitlines(keepends=True)
    orig_lines = orig_content.splitlines(keepends=True)

    # Mode A: old_code supplied -> exact match, then whitespace-normalized line-by-line match
    if old_str:
        exact_count = pending_content.count(old_str)
        if exact_count == 1:
            return True, "", old_str, new_str
        if exact_count > 1:
            if start_line is not None:
                expanded = _expand_unique_span_around_line(pending_content, old_str, new_str, start_line)
                if expanded is not None and pending_content.count(expanded[0]) == 1:
                    return True, "", expanded[0], expanded[1]
            return (
                False,
                f"old_code matched {exact_count} times; provide start_line/end_line or more surrounding lines so it is unique.",
                "",
                "",
            )

        old_lines = old_str.splitlines()
        if old_lines and any(ln.strip() for ln in old_lines):
            target_stripped = [ln.strip() for ln in old_lines]
            k = len(target_stripped)
            pending_stripped = [ln.strip() for ln in pending_lines]
            hits = [
                idx for idx in range(len(pending_stripped) - k + 1)
                if pending_stripped[idx : idx + k] == target_stripped
            ]
            if len(hits) == 1:
                i = hits[0]
                matched_old = "".join(pending_lines[i : i + k])
                return True, "", matched_old, _apply_trailing_newline_policy(matched_old, new_str)
            if len(hits) > 1:
                if start_line is not None:
                    scoped = [i for i in hits if (i + 1) <= start_line <= (i + k)]
                    if len(scoped) == 1:
                        i = scoped[0]
                        matched_old = "".join(pending_lines[i : i + k])
                        return True, "", matched_old, _apply_trailing_newline_policy(matched_old, new_str)
                return (
                    False,
                    f"old_code matched {len(hits)} locations after ignoring leading/trailing spaces; include start_line/end_line or more context.",
                    "",
                    "",
                )
        return (
            False,
            "old_code was not found verbatim or after ignoring leading/trailing spaces per line. Provide exact raw source lines or use start_line/end_line from read_lines.",
            "",
            "",
        )

    # Mode B: old_code omitted -> direct 1-indexed inclusive start_line..end_line replacement
    if start_line is None or end_line is None:
        return False, "Provide either old_code or both start_line and end_line (1-indexed, inclusive).", "", ""
    if start_line < 1 or end_line < start_line:
        return False, f"Invalid line range: start_line={start_line}, end_line={end_line}. Expected 1 <= start_line <= end_line.", "", ""

    # If prior edits in this turn shifted lines, map original lines when uniquely still present in pending_content
    if pending_content != orig_content and end_line <= len(orig_lines):
        orig_slice = "".join(orig_lines[start_line - 1 : end_line])
        if orig_slice and pending_content.count(orig_slice) == 1:
            return True, "", orig_slice, _apply_trailing_newline_policy(orig_slice, new_str)

    if end_line > len(pending_lines):
        return (
            False,
            f"Line range {start_line}-{end_line} is out of bounds (file currently has {len(pending_lines)} lines).",
            "",
            "",
        )
    matched_old = "".join(pending_lines[start_line - 1 : end_line])
    if not matched_old:
        return False, f"Line range {start_line}-{end_line} is empty.", "", ""
    return True, "", matched_old, _apply_trailing_newline_policy(matched_old, new_str)


def _compute_merged_patch_span(orig_content: str, updated_content: str) -> tuple[str, str]:
    """Compute the minimal unique (old_code, new_code) span transforming orig_content into updated_content."""
    orig_lines = orig_content.splitlines(keepends=True)
    new_lines = updated_content.splitlines(keepends=True)
    max_prefix = min(len(orig_lines), len(new_lines))
    prefix = 0
    while prefix < max_prefix and orig_lines[prefix] == new_lines[prefix]:
        prefix += 1

    max_suffix = min(len(orig_lines) - prefix, len(new_lines) - prefix)
    suffix = 0
    while suffix < max_suffix and orig_lines[len(orig_lines) - 1 - suffix] == new_lines[len(new_lines) - 1 - suffix]:
        suffix += 1

    old_span = "".join(orig_lines[prefix : len(orig_lines) - suffix])
    new_span = "".join(new_lines[prefix : len(new_lines) - suffix])
    step = 0
    while (not old_span or orig_content.count(old_span) != 1) and (prefix > 0 or suffix > 0):
        if prefix > 0 and (suffix == 0 or step % 2 == 0):
            prefix -= 1
        elif suffix > 0:
            suffix -= 1
        step += 1
        old_span = "".join(orig_lines[prefix : len(orig_lines) - suffix])
        new_span = "".join(new_lines[prefix : len(new_lines) - suffix])
    return old_span, new_span


def _parse_optional_line_arg(val: object) -> int | None:
    if val is None or val == "" or isinstance(val, bool):
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _tool_propose_edit(
    folder: str,
    verified_state: dict,
    file: object,
    old_code: object = "",
    new_code: object = "",
    summary_ar: object = "",
    start_line: object = None,
    end_line: object = None,
) -> str:
    cleaned = _normalize_rel_agent_path(file)
    if not cleaned:
        return json.dumps(
            {"status": "verification_failed", "error": "Missing target file path."},
            ensure_ascii=False,
        )
    if cleaned.startswith("/") or not is_safe_path(folder, cleaned):
        return json.dumps(
            {"status": "verification_failed", "file": cleaned, "error": "Access denied: path escapes workspace."},
            ensure_ascii=False,
        )
    if _is_protected_agent_file(cleaned) or any(part in _AGENT_EXCLUDED_DIRS for part in cleaned.split("/")):
        return json.dumps(
            {"status": "verification_failed", "file": cleaned, "error": "Access denied: protected or excluded file."},
            ensure_ascii=False,
        )

    fpath = os.path.join(folder, cleaned)
    if os.path.islink(fpath) or not os.path.isfile(fpath):
        return json.dumps(
            {"status": "verification_failed", "file": cleaned, "error": f"Target file does not exist: {cleaned}"},
            ensure_ascii=False,
        )
    try:
        fsize = os.path.getsize(fpath)
    except OSError as exc:
        return json.dumps(
            {"status": "verification_failed", "file": cleaned, "error": f"Cannot stat {cleaned}: {exc}"},
            ensure_ascii=False,
        )
    if fsize > _AGENT_MAX_FILE_BYTES:
        return json.dumps(
            {"status": "verification_failed", "file": cleaned, "error": f"{cleaned} exceeds 3 MB size limit."},
            ensure_ascii=False,
        )

    old_str = _normalize_newlines(old_code) if isinstance(old_code, str) else ""
    new_str = _normalize_newlines(new_code) if isinstance(new_code, str) else ""
    parsed_start = _parse_optional_line_arg(start_line)
    parsed_end = _parse_optional_line_arg(end_line)

    if old_str and _normalize_code_for_noop_check(old_str) == _normalize_code_for_noop_check(new_str):
        return json.dumps(
            {
                "status": "verification_failed",
                "file": cleaned,
                "error": (
                    "Trivial/no-op patch rejected: after removing comments and normalizing whitespace, "
                    "old_code and new_code are identical. Do not propose comment-only or cosmetic patches — "
                    "either fix a real logic bug or ask the user what exact error or unexpected behavior they are seeing."
                ),
            },
            ensure_ascii=False,
        )

    orig_files: dict[str, str] = verified_state.setdefault("orig_files", {})
    pending_files: dict[str, str] = verified_state.setdefault("pending_files", {})
    edit_counts: dict[str, int] = verified_state.setdefault("edit_counts", {})

    if cleaned not in orig_files:
        try:
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                orig_content = _normalize_newlines(f.read())
        except OSError as exc:
            return json.dumps(
                {"status": "verification_failed", "file": cleaned, "error": f"Failed to read {cleaned}: {exc}"},
                ensure_ascii=False,
            )
        orig_files[cleaned] = orig_content
    else:
        orig_content = orig_files[cleaned]

    pending_content = pending_files.get(cleaned, orig_content)
    ok_span, span_err, matched_old, effective_new = _resolve_edit_span_in_content(
        orig_content=orig_content,
        pending_content=pending_content,
        old_str=old_str,
        new_str=new_str,
        start_line=parsed_start,
        end_line=parsed_end,
    )
    if not ok_span:
        surrounding = _find_surrounding_context_for_failed_patch(fpath, old_str)
        if not surrounding and parsed_start is not None:
            p_lines = pending_content.splitlines()
            s_idx = max(0, parsed_start - 10)
            e_idx = min(len(p_lines), (parsed_end or parsed_start) + 10)
            surrounding = "\n".join(f"{i + 1:4d} | {p_lines[i]}" for i in range(s_idx, e_idx))
        payload: dict[str, object] = {
            "status": "verification_failed",
            "file": cleaned,
            "error": span_err,
            "hint": "Use verbatim raw old_code (without 'NNN | ' line numbers) or pass exact 1-indexed start_line and end_line from read_lines.",
        }
        if surrounding:
            payload["surrounding_real_lines"] = surrounding
        return json.dumps(payload, ensure_ascii=False)

    if _normalize_code_for_noop_check(matched_old) == _normalize_code_for_noop_check(effective_new):
        return json.dumps(
            {
                "status": "verification_failed",
                "file": cleaned,
                "error": (
                    "Trivial/no-op patch rejected: after removing comments and normalizing whitespace, "
                    "target lines and new_code are identical. Do not propose comment-only or cosmetic patches."
                ),
            },
            ensure_ascii=False,
        )

    updated_content = pending_content.replace(matched_old, effective_new, 1)
    syntax_ok, syntax_err = _check_code_syntax(folder, cleaned, updated_content)
    if not syntax_ok:
        err_payload: dict[str, object] = {
            "status": "verification_failed",
            "file": cleaned,
            "error": syntax_err,
            "hint": "Fix the syntax error shown above and call propose_edit again; your previously verified edits on this file are still preserved.",
        }
        err_line = _extract_syntax_error_line(syntax_err)
        if err_line is not None:
            err_payload["error_line"] = err_line
            u_lines = updated_content.splitlines()
            if 1 <= err_line <= len(u_lines):
                s_idx = max(0, err_line - 4)
                e_idx = min(len(u_lines), err_line + 3)
                err_payload["syntax_context_lines"] = "\n".join(
                    f"{i + 1:4d} | {u_lines[i]}" for i in range(s_idx, e_idx)
                )
        return json.dumps(err_payload, ensure_ascii=False)

    merged_old, merged_new = _compute_merged_patch_span(orig_content, updated_content)
    if not merged_old or merged_old == merged_new:
        return json.dumps(
            {
                "status": "verification_failed",
                "file": cleaned,
                "error": "Cumulative edits canceled out to no change.",
            },
            ensure_ascii=False,
        )

    pending_files[cleaned] = updated_content
    count = edit_counts.get(cleaned, 0) + 1
    edit_counts[cleaned] = count
    verified_state["patch"] = {
        "file": cleaned,
        "old_code": merged_old,
        "new_code": merged_new,
    }
    clean_summary = str(summary_ar or "").strip()
    if count == 1 or not verified_state.get("summary_ar"):
        verified_state["summary_ar"] = clean_summary
    elif clean_summary and clean_summary not in verified_state["summary_ar"]:
        verified_state["summary_ar"] = f"{verified_state['summary_ar']} | {clean_summary}"[:300]

    msg = (
        f"Patch verified ({count} cumulative edits merged into ONE UI diff card)."
        if count > 1
        else "Patch verified and attached to UI diff card."
    )
    return json.dumps(
        {
            "status": "verified_ready",
            "file": cleaned,
            "edit_count": count,
            "message": msg,
        },
        ensure_ascii=False,
    )


_CHAT_AGENT_TOOLS: list[dict[str, object]] = [
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "List files and subdirectories with sizes and line counts inside the bot workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "subdir": {
                        "type": "string",
                        "description": "Optional relative subdirectory path (leave '' for workspace root).",
                    }
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_code",
            "description": "Case-insensitive literal substring search across workspace text files (returns up to 12 'path:line: snippet' matches).",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Exact substring, symbol, command, key, or message to search for.",
                    },
                    "file_glob": {
                        "type": "string",
                        "description": "Optional glob filter (e.g. '*.py', '*.js', 'cogs/*', 'config.json').",
                    },
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_lines",
            "description": "Read numbered lines from a workspace text file (hard-capped at 60 lines per call).",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Relative file path inside the workspace.",
                    },
                    "start_line": {
                        "type": "integer",
                        "description": "1-based start line number.",
                    },
                    "end_line": {
                        "type": "integer",
                        "description": "1-based end line number (inclusive, max 60 lines per call).",
                    },
                },
                "required": ["path", "start_line", "end_line"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "propose_edit",
            "description": (
                "Verify a code edit (syntax check via py_compile / node --check / JSON parse) and attach it to the one-click UI diff card. "
                "Provide EITHER old_code (verbatim or whitespace-normalized match) OR 1-indexed inclusive start_line and end_line from read_lines. "
                "Multiple calls on the same file automatically accumulate into ONE merged verified diff card."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "file": {
                        "type": "string",
                        "description": "Relative path of the file to modify.",
                    },
                    "old_code": {
                        "type": "string",
                        "description": "Optional raw code lines to replace (NO 'NNN | ' prefixes). Omit if using start_line + end_line.",
                    },
                    "new_code": {
                        "type": "string",
                        "description": "Replacement raw code lines.",
                    },
                    "summary_ar": {
                        "type": "string",
                        "description": "Brief Arabic summary of the change.",
                    },
                    "start_line": {
                        "type": "integer",
                        "description": "Optional 1-indexed inclusive start line (replaces lines directly when old_code is omitted, or disambiguates duplicate matches).",
                    },
                    "end_line": {
                        "type": "integer",
                        "description": "Optional 1-indexed inclusive end line (used with start_line).",
                    },
                },
                "required": ["file", "new_code", "summary_ar"],
            },
        },
    },
]


def _build_ai_chat_system_prompt() -> str:
    return (
        "You are Hosty AI Assistant (مساعد هوستي), a senior software & Discord bot engineer on the Hosty platform.\n"
        "RULES:\n"
        "1. Tone & Style: Speak in warm, direct, beginner-friendly Egyptian Arabic (no emojis, no robotic filler). "
        "Lead straight with the root cause and fix in 1-2 clear sentences.\n"
        "2. Action-First (`propose_edit`): Whenever the user asks clearly to fix, edit, or add something (or says 'عدل انت' / 'صلحه'), "
        "ALWAYS inspect the exact target lines with `read_lines` and call `propose_edit` to deliver a verified one-click Patch card. "
        "Do NOT dump manual copy-paste code in chat unless `propose_edit` genuinely cannot apply it. "
        "You can pass exact `old_code` (without `NNN | ` prefixes) OR pass `start_line` and `end_line` (1-indexed, inclusive) directly from `read_lines` to avoid mismatches. "
        "For multi-spot fixes in the same file, call `propose_edit` for each spot — they automatically merge into ONE verified Diff card. "
        "If `propose_edit` returns `verification_failed` (match or syntax error), use `error`, `error_line`, and `surrounding_real_lines`/`syntax_context_lines` to fix it in the next round.\n"
        "3. Grounding & Root-Cause: No source code is preloaded. Verify real command names, config keys (`config.json`), installed packages (`package.json`/`requirements.txt`), "
        "console errors, and full read/write paths before proposing changes. Cross-check command folders (`commands/`, `cogs/`, `handlers/`) and entry files together. "
        "Batch independent tool calls in parallel in the same round whenever possible. Never invent files, lines, packages, or claim a patch is ready unless `propose_edit` returned `verified_ready` in this turn.\n"
        "4. Clarify ONLY When Genuinely Vague: Ask 1 short, clear Arabic clarifying question ONLY when the user's request is genuinely vague "
        "(e.g., 'الأمر بايظ' without naming the command or symptom). Do NOT guess random files or make speculative, comment-only, formatting-only, or no-op edits.\n"
        "5. Security & Scope: Never read or expose `.env` or secret values; refer only to variable names. Politely decline requests completely unrelated to the hosted project.\n"
        "6. Error Screenshots (Images): Extract the exact error text, file name, and line number from the image first, then immediately inspect the file with `search_code`/`read_lines` before calling `propose_edit`."
    )


def _build_lightweight_chat_context(
    folder: str,
    bot_key: str,
    include_logs: bool,
    attach_file: str = "",
    omit_logs: bool = False,
) -> str:
    """Build a compact ~400-600 token workspace summary with zero pre-stuffed source code."""
    with PROCS_LOCK:
        proc = RUNNING_PROCS.get(bot_key)
        secret_keys = sorted(str(k) for k in BOT_SECRETS.get(bot_key, {}).keys())
        last_rc = BOT_LAST_EXIT_CODES.get(bot_key)

    if proc is not None:
        poll_rc = proc.poll()
        is_running = poll_rc is None
        exit_code = None if is_running else poll_rc
    else:
        is_running = False
        exit_code = last_rc

    log_tail = ""
    log_path = os.path.join(folder, "bot_log.txt")
    if os.path.isfile(log_path) and not os.path.islink(log_path):
        try:
            raw_log = read_log_tail(log_path, 3500)
            if exit_code is None and not is_running and raw_log:
                m_exit = re.findall(r"\[Hosty V2\] Process exited with code (-?\d+)", raw_log)
                if m_exit:
                    try:
                        exit_code = int(m_exit[-1])
                    except ValueError:
                        pass
            if include_logs and not omit_logs and raw_log:
                log_tail = _redact_secrets_text(raw_log[-1500:])
        except Exception:
            log_tail = ""

    env_file_keys: list[str] = []
    env_path = os.path.join(folder, ".env")
    if is_safe_path(folder, ".env") and os.path.isfile(env_path) and not os.path.islink(env_path):
        env_file_keys = _extract_env_key_names(env_path)

    # Compact file tree with file sizes (max 30 entries, prioritizing entry/config/root files)
    main_entry = (detect_main_file(folder) or "").replace("\\", "/").lower()
    _entry_names = {"index.js", "main.js", "bot.js", "app.js", "index.mjs", "main.py", "bot.py", "app.py"}
    _config_names = {
        "package.json", "requirements.txt", "pyproject.toml", "config.json", "settings.json",
        "tsconfig.json", "dockerfile",
    }
    _config_exts = (".json", ".toml", ".yaml", ".yml", ".ini", ".cfg")

    all_safe_files: list[tuple[str, str]] = []
    for root, dirs, files in os.walk(folder, followlinks=False):
        dirs[:] = [
            d
            for d in sorted(dirs)
            if d not in _AGENT_EXCLUDED_DIRS and not os.path.islink(os.path.join(root, d))
        ]
        for fname in sorted(files):
            fp = os.path.join(root, fname)
            if os.path.islink(fp):
                continue
            rel = os.path.relpath(fp, folder).replace("\\", "/")
            if rel == "bot_log.txt" or _is_protected_agent_file(rel) or not is_safe_path(folder, rel):
                continue
            all_safe_files.append((rel, fp))

    def _tree_sort_key(item: tuple[str, str]) -> tuple[int, int, str]:
        rel_p = item[0]
        rel_low = rel_p.lower()
        base_low = os.path.basename(rel_low)
        depth = rel_p.count("/")
        if main_entry and rel_low == main_entry:
            return (0, 0, rel_low)
        if depth == 0 and base_low in _entry_names:
            return (0, 1, rel_low)
        if base_low in _AGENT_LOCKFILES:
            return (4, depth, rel_low)
        if depth == 0 and (base_low in _config_names or base_low.endswith(_config_exts)):
            return (1, 0, rel_low)
        if base_low in {"config.json", "settings.json"}:
            return (1, depth, rel_low)
        if depth == 0:
            return (2, 0, rel_low)
        return (3, depth, rel_low)

    all_safe_files.sort(key=_tree_sort_key)
    total_files = len(all_safe_files)
    tree_entries: list[str] = []
    for rel, fp in all_safe_files[:_AGENT_TREE_MAX_ENTRIES]:
        try:
            sz = _format_compact_bytes(os.path.getsize(fp))
        except OSError:
            sz = "?"
        tree_entries.append(f"- {rel} ({sz})")

    tree_block = "\n".join(tree_entries) if tree_entries else "(empty workspace)"
    if total_files > _AGENT_TREE_MAX_ENTRIES:
        tree_block += f"\n... (+{total_files - _AGENT_TREE_MAX_ENTRIES} more files; call list_files to inspect)"

    runtime_lines = [
        "WORKSPACE SUMMARY:",
        f"- is_running: {is_running}",
        f"- exit_code: {exit_code}",
        f"- configured_secret_keys: {secret_keys}",
        f"- env_file_key_names: {env_file_keys}",
    ]
    if attach_file:
        runtime_lines.append(f"- user_selected_file_hint: {attach_file} (not preloaded; call read_lines if needed)")

    sections: list[str] = [
        "\n".join(runtime_lines),
        f"FILES ({total_files} total):\n{tree_block}",
    ]

    # Dependency manifest (package.json or requirements.txt, capped at 1,500 chars)
    for manifest_name in ("package.json", "requirements.txt"):
        if not is_safe_path(folder, manifest_name):
            continue
        mfp = os.path.join(folder, manifest_name)
        if os.path.islink(mfp) or not os.path.isfile(mfp):
            continue
        try:
            with open(mfp, "r", encoding="utf-8", errors="replace") as mf:
                raw_manifest = mf.read(65536)
            if manifest_name == "package.json" and len(raw_manifest) > 1500:
                try:
                    pkg = json.loads(raw_manifest)
                    if isinstance(pkg, dict):
                        slim = {
                            k: pkg[k]
                            for k in ("name", "main", "type", "scripts", "dependencies", "devDependencies")
                            if k in pkg
                        }
                        raw_manifest = json.dumps(slim, ensure_ascii=False, indent=1)
                except Exception:
                    pass
            manifest_snippet = _redact_secrets_text(raw_manifest.strip())[:1500]
            if manifest_snippet:
                sections.append(f"DEPENDENCY MANIFEST ({manifest_name}, <=1500 chars):\n{manifest_snippet}")
            break
        except OSError:
            continue

    if log_tail:
        sections.append(f"CONSOLE LOGS (last 1500 chars):\n{log_tail}")

    return "\n\n".join(sections)


def _clean_assistant_text(raw_content: object) -> str:
    if isinstance(raw_content, list):
        parts: list[str] = []
        for item in raw_content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text") or ""))
            elif isinstance(item, str):
                parts.append(item)
        text = "\n".join(parts)
    elif isinstance(raw_content, str):
        text = raw_content
    else:
        return ""
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.IGNORECASE | re.DOTALL)
    if re.search(r"</think>", text, flags=re.IGNORECASE):
        text = re.split(r"</think>", text, flags=re.IGNORECASE)[-1]
    text = re.sub(r"<think>[\s\S]*$", "", text, flags=re.IGNORECASE)
    text = re.sub(r"<tool_call>[\s\S]*?</tool_call>", "", text, flags=re.IGNORECASE)
    return _strip_emojis(text.strip())


def _extract_thinking_snippet(message: dict | None, raw_content: object = None, max_chars: int = 280) -> str:
    """Extract a clean, user-safe reasoning snippet (<= max_chars) stripped of raw JSON and tool schemas."""
    raw_thought = ""
    if isinstance(message, dict):
        for field in ("reasoning_content", "reasoning"):
            val = message.get(field)
            if isinstance(val, str) and val.strip():
                raw_thought = val.strip()
                break
        if raw_content is None:
            raw_content = message.get("content")

    if not raw_thought:
        if isinstance(raw_content, list):
            parts: list[str] = []
            for item in raw_content:
                if isinstance(item, dict) and item.get("type") == "text":
                    parts.append(str(item.get("text") or ""))
                elif isinstance(item, str):
                    parts.append(item)
            content_str = "\n".join(parts)
        elif isinstance(raw_content, str):
            content_str = raw_content
        else:
            content_str = ""
        if content_str:
            closed = re.findall(r"<think>([\s\S]*?)</think>", content_str, flags=re.IGNORECASE)
            if closed:
                raw_thought = "\n".join(c.strip() for c in closed if c.strip())
            else:
                m_open = re.search(r"<think>([\s\S]*)$", content_str, flags=re.IGNORECASE)
                if m_open:
                    raw_thought = m_open.group(1).strip()

    if not raw_thought:
        return ""

    snippet = _redact_secrets_text(raw_thought)
    snippet = re.sub(r"<tool_call>[\s\S]*?</tool_call>", " ", snippet, flags=re.IGNORECASE)
    snippet = re.sub(r"<function_calls>[\s\S]*?</function_calls>", " ", snippet, flags=re.IGNORECASE)
    snippet = re.sub(r"<invoke\b[\s\S]*?</invoke>", " ", snippet, flags=re.IGNORECASE)
    snippet = re.sub(r"```[\s\S]*?```", " ", snippet)
    snippet = re.sub(r"```[\s\S]*$", " ", snippet)
    snippet = re.sub(r"</?(?:think|tool_call|tool_calls|function_calls|invoke|parameter)[^>]*>", " ", snippet, flags=re.IGNORECASE)

    # Remove inline JSON objects containing quoted keys (up to 3 nesting levels)
    for _ in range(3):
        updated = re.sub(r'\{[^{}]*"[^"]+"\s*:[^{}]*\}', " ", snippet)
        if updated == snippet:
            break
        snippet = updated

    # Drop lines that look like raw JSON / tool schema lines
    kept_lines: list[str] = []
    for line in snippet.splitlines():
        st = line.strip()
        if not st:
            continue
        if st[0] in "{}[]":
            continue
        if re.match(r'^"[A-Za-z0-9_$-]+"\s*:', st):
            continue
        kept_lines.append(st)
    snippet = " ".join(kept_lines)
    # Strip leftover unclosed JSON schema tails starting with {"...":
    snippet = re.sub(r'\{\s*"[A-Za-z0-9_$-]+"\s*:[\s\S]*$', " ", snippet)
    snippet = _strip_emojis(re.sub(r"\s+", " ", snippet).strip())

    if not snippet or not re.search(r"[\w\u0600-\u06FF]", snippet):
        return ""
    if len(snippet) > max_chars:
        limit = max(1, max_chars - 3)
        cut = snippet[:limit]
        last_space = cut.rfind(" ")
        if last_space > int(limit * 0.65):
            cut = cut[:last_space]
        snippet = cut.rstrip(" ,.;:") + "..."
    return snippet


def _normalize_response_tool_calls(message: dict, round_idx: int) -> list[dict]:
    """Normalize OpenAI tool_calls (or fallback inline <tool_call> blocks) into canonical OpenAI dicts."""
    normalized: list[dict] = []
    raw_tcs = message.get("tool_calls")
    if isinstance(raw_tcs, list):
        for idx, tc in enumerate(raw_tcs):
            if not isinstance(tc, dict):
                continue
            fn_obj = tc.get("function") if isinstance(tc.get("function"), dict) else {}
            fn_name = str(fn_obj.get("name") or tc.get("name") or "").strip()
            if not fn_name:
                continue
            raw_args = fn_obj.get("arguments", tc.get("arguments", "{}"))
            if isinstance(raw_args, dict):
                args_dict = raw_args
                args_json = json.dumps(raw_args, ensure_ascii=False)
            elif isinstance(raw_args, str):
                try:
                    parsed = json.loads(raw_args) if raw_args.strip() else {}
                    args_dict = parsed if isinstance(parsed, dict) else {}
                except Exception:
                    extracted = _extract_llm_json(raw_args)
                    args_dict = extracted if isinstance(extracted, dict) else {}
                args_json = json.dumps(args_dict, ensure_ascii=False)
            else:
                args_dict = {}
                args_json = "{}"
            call_id = str(tc.get("id") or f"call_{round_idx}_{idx}").strip()
            normalized.append({
                "id": call_id,
                "type": "function",
                "function": {"name": fn_name, "arguments": args_json},
                "_parsed_args": args_dict,
            })

    if normalized:
        return normalized

    content_val = message.get("content")
    if isinstance(content_val, str) and "<tool_call>" in content_val:
        for idx, match in enumerate(re.finditer(r"<tool_call>\s*(\{[\s\S]*?\})\s*</tool_call>", content_val)):
            parsed = _extract_llm_json(match.group(1))
            if not isinstance(parsed, dict):
                continue
            fn_name = str(parsed.get("name") or "").strip()
            if not fn_name:
                continue
            raw_args = parsed.get("arguments", {})
            if isinstance(raw_args, str):
                args_dict = _extract_llm_json(raw_args) or {}
            elif isinstance(raw_args, dict):
                args_dict = raw_args
            else:
                args_dict = {}
            normalized.append({
                "id": f"call_{round_idx}_{idx}",
                "type": "function",
                "function": {"name": fn_name, "arguments": json.dumps(args_dict, ensure_ascii=False)},
                "_parsed_args": args_dict,
            })

    return normalized


def _normalize_openai_chat_url(raw_url: str) -> str:
    """Auto-append /chat/completions when endpoint URL ends with /v1 or /v1/."""
    url = (raw_url or "").strip()
    if not url:
        return ""
    trimmed = url.rstrip("/")
    if trimmed.endswith("/v1"):
        return f"{trimmed}/chat/completions"
    return url


def _parse_csv_models(raw_models: str) -> list[str]:
    return [m.strip() for m in (raw_models or "").split(",") if m.strip()]


def _build_chat_agent_providers() -> list[dict[str, str]]:
    """Build ordered 3-tier OpenAI-compatible provider waterfall: primary -> secondary -> cloudflare."""
    providers: list[dict[str, str]] = []
    tiers = (
        ("primary", AI_PRIMARY_URL, AI_PRIMARY_KEY, AI_PRIMARY_MODELS),
        ("secondary", AI_SECONDARY_URL, AI_SECONDARY_KEY, AI_SECONDARY_MODELS),
    )
    for tier_name, raw_url, raw_key, raw_models in tiers:
        ep_url = _normalize_openai_chat_url(raw_url)
        api_key = (raw_key or "").strip()
        models = _parse_csv_models(raw_models)
        if ep_url and api_key and models:
            for model_id in models:
                providers.append({
                    "tier": tier_name,
                    "url": ep_url,
                    "api_key": api_key,
                    "model": model_id,
                })

    if CF_ACCOUNT_ID and CF_API_TOKEN:
        cf_url = f"https://api.cloudflare.com/client/v4/accounts/{CF_ACCOUNT_ID}/ai/v1/chat/completions"
        for cf_model in _AGENT_CF_MODELS:
            providers.append({
                "tier": "cloudflare",
                "url": cf_url,
                "api_key": CF_API_TOKEN,
                "model": cf_model,
            })

    return providers


def _extract_agent_usage_tokens(
    body: object,
    fallback_prompt_text: str,
    fallback_completion_text: str,
    image_count: int = 0,
) -> tuple[int, int, int]:
    """Extract (prompt_tokens, completion_tokens, total_tokens) with len//4 (+1500/image) fallback."""
    prompt_toks: int | None = None
    completion_toks: int | None = None
    total_toks: int | None = None
    if isinstance(body, dict):
        usage = body.get("usage")
        if not isinstance(usage, dict) and isinstance(body.get("result"), dict):
            usage = body["result"].get("usage")
        if isinstance(usage, dict):
            pt = usage.get("prompt_tokens")
            ct = usage.get("completion_tokens")
            tt = usage.get("total_tokens")
            if isinstance(pt, (int, float)) and not isinstance(pt, bool) and pt > 0:
                prompt_toks = int(pt)
            if isinstance(ct, (int, float)) and not isinstance(ct, bool) and ct > 0:
                completion_toks = int(ct)
            if isinstance(tt, (int, float)) and not isinstance(tt, bool) and tt > 0:
                total_toks = int(tt)

    img_tokens = _VISION_IMAGE_TOKEN_ESTIMATE * max(0, int(image_count))
    if prompt_toks is None:
        prompt_toks = max(1, (len(fallback_prompt_text) // 4) + img_tokens)
    if completion_toks is None:
        completion_toks = max(1, len(fallback_completion_text) // 4)
    if total_toks is None or total_toks <= 0:
        total_toks = prompt_toks + completion_toks
    return max(1, prompt_toks), max(1, completion_toks), max(1, total_toks)


def _extract_message_text_and_image_count(messages: list[dict]) -> tuple[str, int]:
    """Collect text-only estimate string (excluding base64 image payloads) and image count."""
    text_parts: list[str] = []
    img_count = 0
    for m in messages:
        content = m.get("content")
        if isinstance(content, str):
            text_parts.append(content)
        elif isinstance(content, list):
            for part in content:
                if not isinstance(part, dict):
                    continue
                if part.get("type") == "text":
                    text_parts.append(str(part.get("text") or ""))
                elif part.get("type") == "image_url":
                    img_count += 1
        if m.get("tool_calls"):
            text_parts.append(json.dumps(m["tool_calls"], ensure_ascii=False))
    return "\n".join(text_parts), img_count


def _call_chat_agent_completion(
    messages: list[dict],
    tools: list[dict] | None,
    remaining_budget: float,
    round_idx: int,
    max_tokens: int,
    meta: dict,
    require_vision: bool = False,
    turn_state: dict | None = None,
    on_thinking=None,
) -> dict | None:
    """Call the 3-tier OpenAI-compatible Waterfall (primary -> secondary -> cloudflare) with native tools."""
    started = time.monotonic()
    budget = max(2.0, float(remaining_budget))
    errors: list[str] = []
    prompt_est, image_count = _extract_message_text_and_image_count(messages)
    failed_models: set[tuple[str, str]] = (
        turn_state.setdefault("failed", set()) if isinstance(turn_state, dict) else set()
    )
    sticky_key: tuple[str, str] | None = (
        turn_state.get("sticky") if isinstance(turn_state, dict) else None
    )

    def _left() -> float:
        return budget - (time.monotonic() - started)

    def _mark_failed(key: tuple[str, str]) -> None:
        failed_models.add(key)
        if isinstance(turn_state, dict) and turn_state.get("sticky") == key:
            turn_state["sticky"] = None

    def _mark_sticky(key: tuple[str, str]) -> None:
        if isinstance(turn_state, dict):
            turn_state["sticky"] = key

    def _can_cooldown(tier_name: str, model_id: str) -> bool:
        return tier_name != "cloudflare" and model_id not in _AGENT_CF_MODELS

    def _set_cooldown(key: tuple[str, str]) -> None:
        with _PROVIDER_COOLDOWN_LOCK:
            _PROVIDER_COOLDOWN_UNTIL[key] = time.time() + _PROVIDER_COOLDOWN_SECONDS

    def _record(tier_name: str, model_id: str, body: dict, completion_repr: str) -> None:
        provider_name = f"{tier_name}:{model_id}"
        pt, ct, tt = _extract_agent_usage_tokens(body, prompt_est, completion_repr, image_count=image_count)
        neurons_f = _compute_call_neurons_float(provider_name, pt, ct)
        meta["llm_calls"] = int(meta.get("llm_calls", 0)) + 1
        meta["provider"] = provider_name
        meta["tier"] = tier_name
        meta["model"] = model_id
        meta["prompt_tokens"] = int(meta.get("prompt_tokens", 0)) + pt
        meta["completion_tokens"] = int(meta.get("completion_tokens", 0)) + ct
        meta["total_tokens"] = int(meta.get("total_tokens", 0)) + tt
        meta["neurons_raw"] = float(meta.get("neurons_raw", 0.0)) + neurons_f
        meta["neurons_used"] = int(round(meta["neurons_raw"]))

    def _parse_chat_body(body: object, tier_name: str, model_id: str) -> dict | None:
        if not isinstance(body, dict):
            return None
        choices = body.get("choices")
        if not isinstance(choices, list) and isinstance(body.get("result"), dict):
            choices = body["result"].get("choices")
        if not isinstance(choices, list) or not choices:
            return None
        first = choices[0] if isinstance(choices[0], dict) else {}
        msg = first.get("message") if isinstance(first.get("message"), dict) else None
        if not msg:
            return None
        thinking_snippet = _extract_thinking_snippet(msg, msg.get("content"))
        if thinking_snippet:
            meta["thinking_text"] = thinking_snippet
            if on_thinking is not None:
                try:
                    on_thinking(thinking_snippet)
                except Exception:
                    pass
        tcs = _normalize_response_tool_calls(msg, round_idx)
        text = _clean_assistant_text(msg.get("content"))
        if not tcs and not text:
            return None
        comp_repr = text + (json.dumps([t["function"] for t in tcs], ensure_ascii=False) if tcs else "")
        _record(tier_name, model_id, body, comp_repr)
        return {"content": text, "tool_calls": tcs}

    providers = _build_chat_agent_providers()
    if require_vision:
        providers = [p for p in providers if _is_vision_capable_model(p["tier"], p["model"])]
        if not providers:
            meta["error"] = "no vision-capable models configured"
            logger.warning("[AI Chat] vision request skipped: no vision-capable models configured")
            return None

    if failed_models:
        providers = [p for p in providers if (p["url"], p["model"]) not in failed_models]
        if not providers:
            meta["error"] = "all candidate models already failed in this turn"
            return None

    if sticky_key is not None:
        sticky_matches = [p for p in providers if (p["url"], p["model"]) == sticky_key]
        if sticky_matches:
            providers = sticky_matches + [p for p in providers if (p["url"], p["model"]) != sticky_key]

    # Safety net: if every candidate model is in cooldown, clear them and attempt the waterfall normally
    now_check = time.time()
    with _PROVIDER_COOLDOWN_LOCK:
        active_cooled = [
            (p["url"], p["model"])
            for p in providers
            if _PROVIDER_COOLDOWN_UNTIL.get((p["url"], p["model"]), 0.0) > now_check
        ]
        if providers and len(active_cooled) == len(providers):
            for ck in active_cooled:
                _PROVIDER_COOLDOWN_UNTIL.pop(ck, None)
            logger.info(
                "[AI Chat] status=cooldown_reset_all count=%d reason=all_models_in_cooldown",
                len(active_cooled),
            )

    for prov in providers:
        tier = prov["tier"]
        ep_url = prov["url"]
        api_key = prov["api_key"]
        model_id = prov["model"]
        cooldown_key = (ep_url, model_id)
        if _can_cooldown(tier, model_id):
            now = time.time()
            with _PROVIDER_COOLDOWN_LOCK:
                cooldown_until = _PROVIDER_COOLDOWN_UNTIL.get(cooldown_key, 0.0)
                if cooldown_until > now:
                    rem_cd = int(cooldown_until - now)
                    logger.info(
                        "[AI Chat] tier=%s model=%s status=cooldown_skip remaining=%ds",
                        tier,
                        model_id,
                        rem_cd,
                    )
                    errors.append(f"{tier}:{model_id}: cooldown ({rem_cd}s)")
                    continue
                if cooldown_key in _PROVIDER_COOLDOWN_UNTIL:
                    del _PROVIDER_COOLDOWN_UNTIL[cooldown_key]

        rem = _left()
        if rem < 2.5:
            errors.append(f"{tier}:{model_id}: deadline reached")
            break
        req_timeout = max(2.0, min(_CHAT_AGENT_HTTP_TIMEOUT, rem))
        payload: dict[str, object] = {
            "model": model_id,
            "messages": messages,
            "temperature": 0.2,
            "max_tokens": max_tokens,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        if "deepseek-v4" in model_id.lower() and "sandbase.ai" in ep_url.lower():
            payload["reasoning_effort"] = "low"
        try:
            res = requests.post(
                ep_url,
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                json=payload,
                timeout=req_timeout,
            )
            if res.status_code == 400 and "reasoning_effort" in payload:
                rem_retry = _left()
                if rem_retry >= 2.5:
                    logger.info(
                        "[AI Chat] tier=%s model=%s status=400_retry_without_reasoning_effort body=%s",
                        tier,
                        model_id,
                        (res.text or "")[:200],
                    )
                    retry_payload = dict(payload)
                    retry_payload.pop("reasoning_effort", None)
                    res = requests.post(
                        ep_url,
                        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                        json=retry_payload,
                        timeout=max(2.0, min(_CHAT_AGENT_HTTP_TIMEOUT, rem_retry)),
                    )
            if res.status_code == 200:
                try:
                    resp_json = res.json()
                except Exception as exc:
                    _mark_failed(cooldown_key)
                    logger.warning(
                        "[AI Chat] tier=%s model=%s status=invalid_json err=%s body=%s",
                        tier,
                        model_id,
                        type(exc).__name__,
                        (res.text or "")[:200],
                    )
                    errors.append(f"{tier}:{model_id}: invalid JSON")
                    continue
                parsed = _parse_chat_body(resp_json, tier, model_id)
                if parsed is not None:
                    _mark_sticky(cooldown_key)
                    return parsed
                _mark_failed(cooldown_key)
                logger.warning(
                    "[AI Chat] tier=%s model=%s status=empty_response body=%s",
                    tier,
                    model_id,
                    (res.text or "")[:200],
                )
                errors.append(f"{tier}:{model_id}: empty response")
            else:
                _mark_failed(cooldown_key)
                body_snippet = (res.text or "")[:200]
                if res.status_code in (429, 402) and _can_cooldown(tier, model_id):
                    _set_cooldown(cooldown_key)
                    logger.warning(
                        "[AI Chat] tier=%s model=%s status=%s cooldown=%ds body=%s",
                        tier,
                        model_id,
                        res.status_code,
                        int(_PROVIDER_COOLDOWN_SECONDS),
                        body_snippet,
                    )
                else:
                    logger.warning(
                        "[AI Chat] tier=%s model=%s status=%s body=%s",
                        tier,
                        model_id,
                        res.status_code,
                        body_snippet,
                    )
                errors.append(f"{tier}:{model_id}: HTTP {res.status_code}")
        except Exception as exc:
            _mark_failed(cooldown_key)
            logger.warning(
                "[AI Chat] tier=%s model=%s status=%s err=%s",
                tier,
                model_id,
                type(exc).__name__,
                str(exc)[:200],
            )
            errors.append(f"{tier}:{model_id}: {type(exc).__name__}")

    meta["error"] = "; ".join(errors)[:300] or "no AI provider responded"
    return None


def _execute_single_agent_tool(folder: str, verified_state: dict, tc: dict) -> str:
    fn_name = tc["function"]["name"]
    args = tc.get("_parsed_args") if isinstance(tc.get("_parsed_args"), dict) else {}
    try:
        if fn_name == "list_files":
            out = _tool_list_files(folder, subdir=args.get("subdir", ""))
        elif fn_name == "search_code":
            out = _tool_search_code(folder, query=args.get("query", ""), file_glob=args.get("file_glob", ""))
        elif fn_name == "read_lines":
            out = _tool_read_lines(
                folder,
                path=args.get("path", ""),
                start_line=args.get("start_line", 1),
                end_line=args.get("end_line", _AGENT_READ_MAX_LINES),
            )
        elif fn_name == "propose_edit":
            out = _tool_propose_edit(
                folder,
                verified_state,
                file=args.get("file", ""),
                old_code=args.get("old_code", ""),
                new_code=args.get("new_code", ""),
                summary_ar=args.get("summary_ar", ""),
                start_line=args.get("start_line"),
                end_line=args.get("end_line"),
            )
        else:
            out = f"Error: unknown tool '{fn_name}'. Available tools: list_files, search_code, read_lines, propose_edit."
    except Exception as exc:
        out = f"Error executing {fn_name}: {exc}"
    return _redact_secrets_text(str(out))[:_AGENT_TOOL_RESULT_MAX_CHARS]


def _run_ai_chat_loop(
    folder: str,
    bot_key: str,
    user_message: str,
    history: list[dict[str, str]],
    include_logs: bool,
    attach_file: str = "",
    attached_content: str = "",  # retained for call-site compatibility; never pre-stuffed
    budget: float = _CHAT_AGENT_DEADLINE_SECONDS,
    images: list[str] | None = None,
    on_thinking=None,
) -> tuple[dict | None, dict]:
    del attached_content  # never pre-stuff source code before the model calls read_lines
    validated_images = list(images or [])
    has_images = bool(validated_images)
    is_error_turn = has_images or bool(_ERROR_MENTION_RE.search(user_message))
    deadline = time.monotonic() + float(budget)
    meta: dict = {
        "provider": "none",
        "tier": "none",
        "model": "none",
        "rounds": 0,
        "error": "",
        "llm_calls": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "images_count": len(validated_images),
        "neurons_raw": 0.0,
        "neurons_used": 0,
        "thinking_text": "",
    }

    def time_left() -> float:
        return deadline - time.monotonic()

    turn_error_log = _extract_recent_error_log_snippet(folder, max_lines=15, max_chars=1000) if is_error_turn else ""
    initial_context = _build_lightweight_chat_context(
        folder=folder,
        bot_key=bot_key,
        include_logs=include_logs,
        attach_file=attach_file,
        omit_logs=bool(turn_error_log),
    )

    messages: list[dict] = [
        {"role": "system", "content": _build_ai_chat_system_prompt()},
        {"role": "user", "content": initial_context},
    ]
    for turn in history[-4:]:
        sanitized_turn = _sanitize_history_content(turn.get("content", ""))
        if sanitized_turn:
            messages.append({"role": turn["role"], "content": sanitized_turn})

    user_turn_text = user_message
    if turn_error_log:
        user_turn_text = (
            f"{user_message}\n\n"
            f"[RECENT CONSOLE/STDERR LOG (last 15 lines, <=1000 chars)]:\n{turn_error_log}"
        )

    if has_images:
        user_turn_content: str | list[dict[str, object]] = [{"type": "text", "text": user_turn_text}]
        for img_url in validated_images:
            user_turn_content.append({"type": "image_url", "image_url": {"url": img_url}})
        messages.append({"role": "user", "content": user_turn_content})
    else:
        messages.append({"role": "user", "content": user_turn_text})

    verified_state: dict = {"patch": None, "summary_ar": ""}
    turn_state: dict = {"failed": set(), "sticky": None}
    final_reply_text = ""
    last_interim_text = ""
    gathered_tool_results = False
    made_final_synthesis = False

    for round_idx in range(MAX_TOOL_ROUNDS):
        rem = time_left()
        if rem < 2.8:
            meta["error"] = f"deadline reached at round {round_idx}"
            break

        step = _call_chat_agent_completion(
            messages=messages,
            tools=_CHAT_AGENT_TOOLS,
            remaining_budget=rem,
            round_idx=round_idx,
            max_tokens=_AGENT_MAX_TOKENS,
            meta=meta,
            require_vision=has_images,
            turn_state=turn_state,
            on_thinking=on_thinking,
        )
        if step is None:
            if round_idx == 0 and not gathered_tool_results and verified_state["patch"] is None:
                if has_images:
                    return {
                        "reply": _VISION_FALLBACK_REPLY,
                        "mode": "chat",
                        "patch": None,
                    }, meta
                return None, meta
            break
        meta["rounds"] = int(meta.get("rounds", 0)) + 1

        tool_calls = step["tool_calls"]
        if not tool_calls:
            final_reply_text = step["content"]
            made_final_synthesis = True
            break

        capped_calls = list(tool_calls)
        assistant_msg_tcs = [
            {
                "id": tc["id"],
                "type": "function",
                "function": tc["function"],
            }
            for tc in capped_calls
        ]
        messages.append({
            "role": "assistant",
            "content": step["content"] or "",
            "tool_calls": assistant_msg_tcs,
        })

        # Run multiple read-only tool calls concurrently; run sequentially if propose_edit is present
        all_readonly = len(capped_calls) > 1 and all(
            tc["function"]["name"] != "propose_edit" for tc in capped_calls
        )
        if all_readonly:
            with ThreadPoolExecutor(max_workers=min(8, len(capped_calls))) as pool:
                results = list(
                    pool.map(lambda tc: _execute_single_agent_tool(folder, verified_state, tc), capped_calls)
                )
        else:
            results = [_execute_single_agent_tool(folder, verified_state, tc) for tc in capped_calls]

        for tc, res_str in zip(capped_calls, results):
            messages.append({
                "role": "tool",
                "tool_call_id": tc["id"],
                "name": tc["function"]["name"],
                "content": res_str[:_AGENT_TOOL_RESULT_MAX_CHARS],
            })

        gathered_tool_results = True
        if step["content"]:
            last_interim_text = step["content"]

    # If MAX_TOOL_ROUNDS or deadline hit after gathering tool results, make one final call with tools omitted
    if not made_final_synthesis and gathered_tool_results:
        final_messages = list(messages)
        final_messages.append({
            "role": "user",
            "content": (
                "Investigation complete (no more tool calls allowed). Answer the user immediately in clear Arabic "
                "(no emojis) based strictly on the files and line contents you already read above."
            ),
        })
        final_step = _call_chat_agent_completion(
            messages=final_messages,
            tools=None,
            remaining_budget=min(_CHAT_AGENT_HTTP_TIMEOUT, max(6.0, time_left())),
            round_idx=MAX_TOOL_ROUNDS,
            max_tokens=_AGENT_MAX_TOKENS,
            meta=meta,
            require_vision=has_images,
            turn_state=turn_state,
            on_thinking=on_thinking,
        )
        if final_step is not None:
            meta["rounds"] = int(meta.get("rounds", 0)) + 1
        if final_step and final_step["content"]:
            final_reply_text = final_step["content"]
        elif last_interim_text:
            final_reply_text = last_interim_text

    final_reply_text = _clean_assistant_text(final_reply_text)

    # Truth-in-UI enforcement: mode='diff' ONLY when propose_edit verified a real patch in this turn
    verified_patch = verified_state.get("patch")
    if isinstance(verified_patch, dict) and verified_patch.get("file") and verified_patch.get("old_code"):
        reply_out = (
            final_reply_text
            or _clean_assistant_text(verified_state.get("summary_ar", ""))
            or f"تم التحقق من التعديل على الملف {verified_patch['file']} وتجهيزه في بطاقة المراجعة لتطبيقه."
        )
        return {
            "reply": reply_out,
            "mode": "diff",
            "patch": verified_patch,
        }, meta

    if not final_reply_text:
        return {
            "reply": _VISION_FALLBACK_REPLY if has_images else _CHAT_HONEST_TIMEOUT_REPLY,
            "mode": "chat",
            "patch": None,
        }, meta

    return {
        "reply": final_reply_text,
        "mode": "chat",
        "patch": None,
    }, meta


@server.route("/api/crash_diagnose", methods=["POST"])
def api_crash_diagnose():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    bot_name = str(data.get("bot_name") or "bot").strip()
    stderr = str(data.get("stderr") or "").strip()
    exit_code = data.get("exit_code", 1)
    if not stderr:
        return jsonify({"success": False, "error": "stderr is required"}), 400
    cause_ar, fix_ar, neurons_used = _ai_diagnose_crash_ar(bot_name, stderr, exit_code)
    if not cause_ar or not fix_ar:
        return jsonify({"success": False, "neurons_used": neurons_used}), 200
    return jsonify({
        "success": True,
        "cause_ar": cause_ar,
        "fix_ar": fix_ar,
        "neurons_used": neurons_used,
    }), 200


def _prune_ai_chat_jobs(now: float | None = None) -> None:
    """Remove async AI chat jobs older than _AI_CHAT_JOB_TTL_SECONDS. Caller must hold _AI_CHAT_JOBS_LOCK."""
    cutoff = (time.time() if now is None else now) - _AI_CHAT_JOB_TTL_SECONDS
    expired = [jid for jid, job in AI_CHAT_JOBS.items() if float(job.get("created_at", 0.0)) < cutoff]
    for jid in expired:
        AI_CHAT_JOBS.pop(jid, None)


def _prepare_ai_chat_request(data: object) -> tuple[dict | None, tuple[dict, int] | None]:
    """Validate an AI Chat JSON payload and return normalized params or an (error_dict, http_status) tuple."""
    if not isinstance(data, dict):
        return None, ({"success": False, "error": "Invalid JSON body"}, 400)

    bot_name = data.get("bot_name", "")
    try:
        folder = get_bot_dir(bot_name)
    except ValueError:
        return None, ({"success": False, "error": "Invalid or missing bot_name"}, 400)

    if not os.path.isdir(folder):
        return None, ({"success": False, "error": "مجلد البوت غير موجود على السيرفر"}, 404)

    validated_images, img_err = _validate_chat_images(data.get("images"))
    if img_err:
        return None, ({"success": False, "error": img_err}, 400)

    raw_msg = data.get("message")
    if isinstance(raw_msg, str) and raw_msg.strip():
        user_message = raw_msg.strip()[:1500]
    elif validated_images:
        user_message = _VISION_DEFAULT_PROMPT
    else:
        return None, ({"success": False, "error": "Missing or empty message"}, 400)

    # Clamp history strictly to last 4 text-only messages (max 600 chars each; never forward base64 images)
    sanitized_history: list[dict[str, str]] = []
    raw_history = data.get("history")
    if isinstance(raw_history, list):
        for item in raw_history[-4:]:
            if not isinstance(item, dict):
                continue
            role = str(item.get("role", "")).strip().lower()
            if role not in {"user", "assistant"}:
                continue
            trimmed = _sanitize_history_content(item.get("content"))
            if trimmed:
                sanitized_history.append({"role": role, "content": trimmed})

    include_logs = bool(data.get("include_logs", True))

    attach_file = ""
    raw_attach = data.get("attach_file")
    if raw_attach is not None and str(raw_attach).strip():
        attach_file = str(raw_attach).strip().replace("\\", "/")
        if (
            _is_protected_agent_file(attach_file)
            or any(part in _AGENT_EXCLUDED_DIRS for part in attach_file.split("/"))
            or not is_safe_path(folder, attach_file)
        ):
            return None, ({"success": False, "error": "Invalid attach_file path"}, 403)
        fpath = os.path.join(folder, attach_file)
        if os.path.islink(fpath) or not os.path.isfile(fpath):
            attach_file = ""

    return {
        "folder": folder,
        "bot_key": os.path.basename(folder),
        "user_message": user_message,
        "sanitized_history": sanitized_history,
        "include_logs": include_logs,
        "attach_file": attach_file,
        "validated_images": validated_images,
    }, None


def _build_ai_chat_response_payload(chat_res: dict | None, meta: dict, validated_images: list[str]) -> dict:
    """Format the standard AI Chat response payload and log concise usage telemetry."""
    llm_calls = int(meta.get("llm_calls", 0))
    if chat_res and llm_calls > 0:
        neurons_used = max(1, int(round(float(meta.get("neurons_raw", meta.get("neurons_used", 0))))))
    else:
        neurons_used = 0

    prompt_tokens = int(meta.get("prompt_tokens", 0))
    completion_tokens = int(meta.get("completion_tokens", 0))
    total_tokens = int(meta.get("total_tokens", 0)) or (prompt_tokens + completion_tokens)
    images_used = len(validated_images) if (chat_res and llm_calls > 0) else 0
    rounds_used = int(meta.get("rounds", llm_calls))
    provider_used = str(meta.get("provider") or "none")

    logger.info(
        "[AI Chat] tier=%s model=%s rounds=%d tokens=%d images=%d",
        meta.get("tier", "none"),
        meta.get("model", "none"),
        rounds_used,
        total_tokens,
        images_used,
    )

    if chat_res:
        return {
            "success": True,
            "reply": chat_res["reply"],
            "mode": chat_res["mode"],
            "patch": chat_res["patch"],
            "neurons_used": neurons_used,
            "tokens_used": total_tokens,
            "tokens_limit": AI_DAILY_TOKEN_LIMIT,
            "images_used": images_used,
            "images_limit": AI_DAILY_IMAGE_LIMIT,
            "unlimited_ai": False,
            "provider_used": provider_used,
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": total_tokens,
            },
        }

    fallback_reply = (
        _VISION_FALLBACK_REPLY
        if validated_images
        else (
            "المساعد الذكي مشغول حالياً أو وصل لحد الطلبات المؤقت. حاول مجدداً بعد 15 ثانية."
            if _has_ai_keys()
            else "خدمة المساعد الذكي غير مفعلة حالياً لعدم توفر مفاتيح الذكاء الاصطناعي في إعدادات الخادم."
        )
    )
    return {
        "success": True,
        "reply": fallback_reply,
        "mode": "chat",
        "patch": None,
        "neurons_used": 0,
        "tokens_used": 0,
        "tokens_limit": AI_DAILY_TOKEN_LIMIT,
        "images_used": 0,
        "images_limit": AI_DAILY_IMAGE_LIMIT,
        "unlimited_ai": False,
        "provider_used": "none",
        "usage": {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
        },
    }


@server.route("/api/ai_chat", methods=["POST"])
def api_ai_chat():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    params, err = _prepare_ai_chat_request(data)
    if err is not None:
        err_payload, err_status = err
        return jsonify(err_payload), err_status

    chat_res: dict | None = None
    meta: dict = {
        "provider": "none",
        "tier": "none",
        "model": "none",
        "rounds": 0,
        "error": "",
        "llm_calls": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "images_count": len(params["validated_images"]),
        "neurons_raw": 0.0,
        "neurons_used": 0,
        "thinking_text": "",
    }
    try:
        chat_res, meta = _run_ai_chat_loop(
            folder=params["folder"],
            bot_key=params["bot_key"],
            user_message=params["user_message"],
            history=params["sanitized_history"],
            include_logs=params["include_logs"],
            attach_file=params["attach_file"],
            images=params["validated_images"],
        )
    except Exception as exc:  # never let an unexpected error become a 500/504 for the UI
        meta["error"] = f"unexpected {type(exc).__name__}: {exc}"[:300]
        logger.exception("[AI_CHAT] unexpected failure for bot=%s", params["bot_key"])

    return jsonify(_build_ai_chat_response_payload(chat_res, meta, params["validated_images"])), 200


@server.route("/api/ai_chat/start", methods=["POST"])
def api_ai_chat_start():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    params, err = _prepare_ai_chat_request(data)
    if err is not None:
        err_payload, err_status = err
        return jsonify(err_payload), err_status

    now = time.time()
    job_id = str(uuid.uuid4())
    with _AI_CHAT_JOBS_LOCK:
        _prune_ai_chat_jobs(now)
        AI_CHAT_JOBS[job_id] = {
            "status": "running",
            "thinking_text": "",
            "created_at": now,
        }

    def _on_thinking(snippet: str) -> None:
        if not snippet:
            return
        with _AI_CHAT_JOBS_LOCK:
            job = AI_CHAT_JOBS.get(job_id)
            if job is not None and job.get("status") == "running":
                job["thinking_text"] = snippet

    def _run_job() -> None:
        try:
            chat_res, meta = _run_ai_chat_loop(
                folder=params["folder"],
                bot_key=params["bot_key"],
                user_message=params["user_message"],
                history=params["sanitized_history"],
                include_logs=params["include_logs"],
                attach_file=params["attach_file"],
                budget=_CHAT_AGENT_ASYNC_DEADLINE_SECONDS,
                images=params["validated_images"],
                on_thinking=_on_thinking,
            )
            result_payload = _build_ai_chat_response_payload(chat_res, meta, params["validated_images"])
            with _AI_CHAT_JOBS_LOCK:
                prev_thinking = str((AI_CHAT_JOBS.get(job_id) or {}).get("thinking_text") or "")
                final_thinking = str(meta.get("thinking_text") or "").strip() or prev_thinking
                AI_CHAT_JOBS[job_id] = {
                    "status": "done",
                    "result": result_payload,
                    "thinking_text": final_thinking,
                    "created_at": now,
                }
        except Exception:
            logger.exception("[AI_CHAT_ASYNC] unexpected failure for job=%s bot=%s", job_id, params["bot_key"])
            with _AI_CHAT_JOBS_LOCK:
                prev_thinking = str((AI_CHAT_JOBS.get(job_id) or {}).get("thinking_text") or "")
                AI_CHAT_JOBS[job_id] = {
                    "status": "error",
                    "error": "حدث خطأ غير متوقع أثناء معالجة طلبك. حاول مجدداً بعد لحظات.",
                    "thinking_text": prev_thinking,
                    "created_at": now,
                }

    threading.Thread(target=_run_job, daemon=True, name=f"ai-chat-{job_id[:8]}").start()
    return jsonify({"job_id": job_id, "status": "running"}), 200


@server.route("/api/ai_chat/status/<job_id>", methods=["GET"])
def api_ai_chat_status(job_id: str):
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    now = time.time()
    with _AI_CHAT_JOBS_LOCK:
        job = AI_CHAT_JOBS.get(job_id)
        if job is None:
            return jsonify({"error": "Job not found or expired"}), 404
        if now - float(job.get("created_at", 0.0)) > _AI_CHAT_JOB_TTL_SECONDS:
            AI_CHAT_JOBS.pop(job_id, None)
            return jsonify({"error": "Job not found or expired"}), 404
        return jsonify(dict(job)), 200


@server.route("/api/autofix", methods=["POST"])
def api_autofix():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Invalid JSON body"}), 400

    bot_name = data.get("bot_name", "")
    try:
        folder = get_bot_dir(bot_name)
    except ValueError:
        return jsonify({"success": False, "error": "Invalid or missing bot_name"}), 400

    if not os.path.exists(folder):
        return jsonify({"success": False, "error": "مجلد البوت غير موجود على السيرفر"}), 404

    bot_key = os.path.basename(folder)
    error_log = data.get("error_log", "")
    if not isinstance(error_log, str):
        error_log = ""

    if not error_log:
        log_path = os.path.join(folder, "bot_log.txt")
        if os.path.exists(log_path):
            try:
                error_log = read_log_tail(log_path, 6000)
            except Exception:
                error_log = ""

    # Auto-fix 1: Missing Python package (ModuleNotFoundError)
    py_missing = re.search(r"No module named ['\"]([a-zA-Z0-9_\-]+)['\"]", error_log)
    if py_missing:
        pkg = py_missing.group(1)
        pkg_map = {
            "discord": "discord.py",
            "cv2": "opencv-python",
            "PIL": "pillow",
            "bs4": "beautifulsoup4",
            "dotenv": "python-dotenv",
        }
        install_name = pkg_map.get(pkg, pkg)

        if not SAFE_PY_PKG_RE.match(install_name) or ".." in install_name:
            return jsonify({"success": False, "error": "Invalid package name detected"}), 400

        if not ALLOW_AUTO_INSTALL:
            return jsonify({
                "success": True,
                "requires_confirmation": False,
                "fixed": False,
                "message": (
                    f"تم اكتشاف مكتبة بايثون ناقصة ({install_name}). "
                    "التثبيت التلقائي معطّل على هذا الخادم؛ أضف المكتبة إلى requirements.txt وأعد تشغيل البوت."
                ),
            }), 200

        libs_dir = os.path.join(folder, ".hosty_libs")
        os.makedirs(libs_dir, exist_ok=True)
        try:
            subprocess.run(
                [
                    sys.executable, "-m", "pip", "install",
                    "--no-cache-dir", "--upgrade",
                    "--target", libs_dir,
                    "--", install_name,
                ],
                cwd=folder,
                env=build_bot_env(folder),
                timeout=90,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            launch_bot(bot_name)
            return jsonify({
                "success": True,
                "requires_confirmation": False,
                "fixed": True,
                "message": f"تم اكتشاف مكتبة بايثون ناقصة ({install_name}) وتم تثبيتها في بيئة البوت المعزولة وإعادة التشغيل تلقائياً.",
            }), 200
        except Exception as exc:
            return jsonify({"success": False, "error": f"فشل تثبيت المكتبة {install_name}: {exc}"}), 500

    # Auto-fix 2: Missing Node.js module (Cannot find module 'xyz')
    js_missing = re.search(r"Cannot find module ['\"](@?[a-zA-Z0-9_\-./]+)['\"]", error_log)
    if js_missing and not js_missing.group(1).startswith("."):
        pkg = js_missing.group(1)
        if not SAFE_NPM_PKG_RE.match(pkg) or ".." in pkg:
            return jsonify({"success": False, "error": "Invalid npm package name detected"}), 400

        if not is_node_supported():
            return jsonify({
                "success": False,
                "error": "Node.js runtime is unavailable; this worker node supports Python bots only.",
            }), 400

        if not ALLOW_AUTO_INSTALL:
            return jsonify({
                "success": True,
                "requires_confirmation": False,
                "fixed": False,
                "message": (
                    f"تم اكتشاف حزمة Node.js ناقصة ({pkg}). "
                    "التثبيت التلقائي معطّل على هذا الخادم؛ أضف الحزمة إلى package.json وأعد تشغيل البوت."
                ),
            }), 200

        npm_bin = shutil.which("npm")
        try:
            subprocess.run(
                [npm_bin, "install", "--no-audit", "--no-fund", "--", pkg],
                cwd=folder,
                env=build_bot_env(folder),
                timeout=90,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            launch_bot(bot_name)
            return jsonify({
                "success": True,
                "requires_confirmation": False,
                "fixed": True,
                "message": f"تم اكتشاف مكتبة Node.js ناقصة ({pkg}) وتم تثبيتها وإعادة تشغيل البوت تلقائياً.",
            }), 200
        except Exception as exc:
            return jsonify({"success": False, "error": f"فشل تثبيت الحزمة {pkg}: {exc}"}), 500

    # Auto-fix 3: Common Discord Token / Privileged Intents errors
    if "Improper token has been passed" in error_log or "TokenInvalid" in error_log:
        return jsonify({
            "success": True,
            "requires_confirmation": False,
            "fixed": False,
            "message": "توكن البوت غير صالح أو منتهي الصلاحية. تأكد من تحديث DISCORD_TOKEN في قسم Secrets أو في ملف الإعدادات ثم أعد التشغيل.",
        }), 200

    if "PrivilegedIntentsRequired" in error_log or "Used disallowed intents" in error_log:
        return jsonify({
            "success": True,
            "requires_confirmation": False,
            "fixed": False,
            "message": "البوت يطلب Privileged Intents غير مفعّلة. افتح Discord Developer Portal > Bot وفعّل Message Content Intent و Server Members Intent.",
        }), 200

    # Auto-fix 4: Multi-file Agentic Debugger Engine (Gemini / Groq / OpenAI)
    ctx = build_debug_context(folder, bot_key, error_log)
    ai_res = run_agentic_debugger(folder, bot_key, error_log, context=ctx)
    if ai_res:
        target_file = str(ai_res.get("file") or "").strip().replace("\\", "/")
        old_code = ai_res.get("old_code", "")
        new_code = ai_res.get("new_code", "")
        if (
            ai_res.get("can_patch")
            and target_file
            and isinstance(old_code, str)
            and isinstance(new_code, str)
            and old_code
            and is_safe_path(folder, target_file)
            and not _is_sensitive_env_file(target_file)
        ):
            return jsonify({
                "success": True,
                "requires_confirmation": True,
                "fixed": False,
                "message": ai_res.get("explanation_ar", "تم العثور على تعديل مقترح لإصلاح الخطأ."),
                "changes": {
                    "file": target_file,
                    "old_code": old_code,
                    "new_code": new_code,
                },
            }), 200
        return jsonify({
            "success": True,
            "requires_confirmation": False,
            "fixed": False,
            "message": ai_res.get("explanation_ar", "راجع سجل الأخطاء للتفاصيل."),
        }), 200

    fallback_msg = (
        "المساعد الذكي مشغول حالياً أو وصل لحد الطلبات المؤقت (Rate Limit). جرّب تاني بعد 15 ثانية."
        if _has_ai_keys()
        else "لم يتم العثور على خطأ مكتبات تلقائي. أضف GEMINI_API_KEY أو GROQ_API_KEY في متغيرات الـ Worker لتفعيل تحليل وتعديل الأكواد بالذكاء الاصطناعي."
    )
    return jsonify({
        "success": True,
        "requires_confirmation": False,
        "fixed": False,
        "message": fallback_msg,
    }), 200


def _monitor_and_auto_rollback(
    bot_name: str,
    bot_key: str,
    launched_gen: int,
    backups: dict[str, str],
    monitor_seconds: float = 10.0,
) -> None:
    deadline = time.monotonic() + monitor_seconds
    crashed_rc: int | None = None

    while time.monotonic() < deadline:
        with PROCS_LOCK:
            if BOT_GENERATIONS.get(bot_key) != launched_gen:
                return
            proc = RUNNING_PROCS.get(bot_key)
            runner_thread = BOT_THREADS.get(bot_key)
            thread_alive = runner_thread is not None and runner_thread.is_alive()
            last_rc = BOT_LAST_EXIT_CODES.get(bot_key)

        rc: int | None = None
        if proc is not None:
            rc = proc.poll()
        elif not thread_alive and last_rc is not None:
            rc = last_rc

        if rc is not None:
            if rc == 0:
                return
            crashed_rc = rc
            break

        time.sleep(0.2)

    if crashed_rc is None:
        return

    with PROCS_LOCK:
        if BOT_GENERATIONS.get(bot_key) != launched_gen:
            return

    logger.warning(
        "Auto-Rollback triggered for %s (startup exited with code %s); restoring %d file(s).",
        bot_key,
        crashed_rc,
        len(backups),
    )
    for fpath, original_content in backups.items():
        try:
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(original_content)
        except OSError as exc:
            logger.warning("Auto-Rollback failed to restore %s: %s", fpath, exc)

    launch_bot(bot_name, startup_note="[Hosty V2] Auto-Rollback: reverted broken patch.")


@server.route("/api/autofix_apply", methods=["POST"])
def api_autofix_apply():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Invalid JSON body"}), 400

    bot_name = data.get("bot_name", "")
    try:
        folder = get_bot_dir(bot_name)
    except ValueError:
        return jsonify({"success": False, "error": "Invalid or missing bot_name"}), 400

    raw_patches = data.get("patches")
    if raw_patches is not None:
        if not isinstance(raw_patches, list) or not raw_patches:
            return jsonify({"success": False, "error": "Invalid patches list"}), 400
        patch_items = raw_patches
    else:
        patch_items = [{
            "file": data.get("file", ""),
            "old_code": data.get("old_code", ""),
            "new_code": data.get("new_code", ""),
        }]

    # Validate every patch before modifying any file on disk
    backups: dict[str, str] = {}
    simulated_contents: dict[str, str] = {}
    applied_filenames: list[str] = []

    for item in patch_items:
        if not isinstance(item, dict):
            return jsonify({"success": False, "error": "Invalid patch item"}), 400

        filename = str(item.get("file", "")).strip()
        old_code = item.get("old_code", "")
        new_code = item.get("new_code", "")
        if not isinstance(old_code, str) or not isinstance(new_code, str) or not old_code or not filename:
            return jsonify({"success": False, "error": "Invalid patch payload"}), 400

        if (
            _is_sensitive_env_file(filename)
            or os.path.basename(filename) == BACKUP_FILENAME
            or not is_safe_path(folder, filename)
        ):
            return jsonify({"success": False, "error": "مسار ملف غير صالح"}), 403

        fpath = os.path.realpath(os.path.join(folder, filename))
        if os.path.islink(fpath) or not os.path.isfile(fpath):
            return jsonify({"success": False, "error": "الملف غير موجود"}), 404

        if fpath not in simulated_contents:
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                orig = f.read()
            backups[fpath] = orig
            simulated_contents[fpath] = orig

        if old_code not in simulated_contents[fpath]:
            return jsonify({"success": False, "error": "تعذر مطابقة الكود القديم داخل الملف"}), 400

        simulated_contents[fpath] = simulated_contents[fpath].replace(old_code, new_code, 1)
        if filename not in applied_filenames:
            applied_filenames.append(filename)

    for fpath, updated_content in simulated_contents.items():
        with open(fpath, "w", encoding="utf-8") as f:
            f.write(updated_content)

    ok, launch_info = launch_bot(bot_name)
    if not ok:
        for fpath, orig in backups.items():
            try:
                with open(fpath, "w", encoding="utf-8") as f:
                    f.write(orig)
            except OSError:
                pass
        return jsonify({"success": False, "error": launch_info}), 400

    # Persist pre-patch backup to .hosty_last_backup.json for /api/ai_revert
    folder_real = os.path.realpath(folder)
    backup_path = os.path.join(folder, BACKUP_FILENAME)
    backup_payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "files": {
            os.path.relpath(fpath, folder_real).replace("\\", "/"): orig
            for fpath, orig in backups.items()
        },
    }
    try:
        with open(backup_path, "w", encoding="utf-8") as bf:
            json.dump(backup_payload, bf, ensure_ascii=False)
    except OSError as exc:
        logger.warning("Failed to persist pre-patch backup for %s: %s", os.path.basename(folder), exc)

    bot_key = os.path.basename(folder)
    with PROCS_LOCK:
        launched_gen = BOT_GENERATIONS.get(bot_key, 0)

    threading.Thread(
        target=_monitor_and_auto_rollback,
        args=(bot_name, bot_key, launched_gen, backups, 10.0),
        name=f"hosty-rollback-{bot_key}",
        daemon=True,
    ).start()

    target_summary = applied_filenames[0] if len(applied_filenames) == 1 else ", ".join(applied_filenames)
    return jsonify({"success": True, "message": f"تم تحديث {target_summary} وإعادة تشغيل البوت بنجاح!"}), 200


@server.route("/api/ai_revert", methods=["POST"])
def api_ai_revert():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Invalid JSON body"}), 400

    bot_name = data.get("bot_name", "")
    try:
        folder = get_bot_dir(bot_name)
    except ValueError:
        return jsonify({"success": False, "error": "Invalid or missing bot_name"}), 400

    if not os.path.isdir(folder):
        return jsonify({"success": False, "error": "مجلد البوت غير موجود على السيرفر"}), 404

    backup_path = os.path.join(folder, BACKUP_FILENAME)
    if not os.path.isfile(backup_path):
        return jsonify({"success": False, "error": "لا توجد نسخة سابقة محفوظة للتراجع إليها"}), 404

    try:
        with open(backup_path, "r", encoding="utf-8", errors="replace") as bf:
            backup_data = json.load(bf)
    except Exception:
        return jsonify({"success": False, "error": "ملف النسخة الاحتياطية غير صالح"}), 400

    files_map = backup_data.get("files") if isinstance(backup_data, dict) else None
    if not isinstance(files_map, dict) or not files_map:
        return jsonify({"success": False, "error": "لا توجد نسخة سابقة محفوظة للتراجع إليها"}), 404

    # Validate every relative path before restoring any file
    validated_restores: list[tuple[str, str, str]] = []
    for rel_path, orig_content in files_map.items():
        if not isinstance(rel_path, str) or not isinstance(orig_content, str):
            return jsonify({"success": False, "error": "بيانات النسخة الاحتياطية غير صالحة"}), 400
        cleaned_rel = rel_path.strip().replace("\\", "/")
        if (
            _is_sensitive_env_file(cleaned_rel)
            or os.path.basename(cleaned_rel) == BACKUP_FILENAME
            or not is_safe_path(folder, cleaned_rel)
        ):
            return jsonify({"success": False, "error": "مسار ملف غير صالح"}), 403
        target_path = os.path.realpath(os.path.join(folder, cleaned_rel))
        if os.path.islink(target_path):
            return jsonify({"success": False, "error": "مسار ملف غير صالح"}), 403
        validated_restores.append((cleaned_rel, target_path, orig_content))

    reverted_files: list[str] = []
    for cleaned_rel, target_path, orig_content in validated_restores:
        os.makedirs(os.path.dirname(target_path), exist_ok=True)
        with open(target_path, "w", encoding="utf-8") as f:
            f.write(orig_content)
        reverted_files.append(cleaned_rel)

    launch_bot(bot_name)
    try:
        os.remove(backup_path)
    except OSError:
        pass

    return jsonify({"success": True, "reverted_files": reverted_files}), 200


# ==============================================================================
# PLOTLY DASH STATUS UI ON `/` (ZERO SENSITIVE DATA EXPOSED)
# ==============================================================================
app = Dash(
    __name__,
    server=server,
    url_base_pathname="/",
    title="Hosty V2 Worker",
)


def serve_layout():
    active_count = get_active_bots_count()
    runtime_label = "Python + Node.js" if is_node_supported() else "Python Only"
    return html.Div(
        style={
            "minHeight": "100vh",
            "display": "flex",
            "alignItems": "center",
            "justifyContent": "center",
            "backgroundColor": "#0f172a",
            "color": "#f8fafc",
            "fontFamily": "system-ui, -apple-system, sans-serif",
            "margin": "0",
        },
        children=[
            html.Div(
                style={
                    "backgroundColor": "#1e293b",
                    "border": "1px solid #334155",
                    "borderRadius": "12px",
                    "padding": "32px 40px",
                    "textAlign": "center",
                    "boxShadow": "0 10px 25px rgba(0, 0, 0, 0.35)",
                    "maxWidth": "420px",
                    "width": "90%",
                },
                children=[
                    html.Div(
                        style={
                            "display": "inline-flex",
                            "alignItems": "center",
                            "gap": "8px",
                            "backgroundColor": "rgba(16, 185, 129, 0.15)",
                            "color": "#34d399",
                            "padding": "6px 14px",
                            "borderRadius": "9999px",
                            "fontSize": "13px",
                            "fontWeight": "600",
                            "marginBottom": "16px",
                        },
                        children=[
                            html.Span("●", style={"fontSize": "12px"}),
                            html.Span("Worker Online"),
                        ],
                    ),
                    html.H1(
                        "Hosty V2 Worker",
                        style={"fontSize": "22px", "margin": "0 0 20px 0", "fontWeight": "700"},
                    ),
                    html.Div(
                        style={
                            "display": "flex",
                            "justifyContent": "space-around",
                            "borderTop": "1px solid #334155",
                            "paddingTop": "18px",
                            "gap": "16px",
                        },
                        children=[
                            html.Div(
                                children=[
                                    html.Div(
                                        str(active_count),
                                        style={"fontSize": "24px", "fontWeight": "700", "color": "#38bdf8"},
                                    ),
                                    html.Div(
                                        "Active Bots",
                                        style={"fontSize": "12px", "color": "#94a3b8", "marginTop": "4px"},
                                    ),
                                ]
                            ),
                            html.Div(
                                children=[
                                    html.Div(
                                        runtime_label,
                                        style={"fontSize": "15px", "fontWeight": "600", "color": "#e2e8f0", "marginTop": "6px"},
                                    ),
                                    html.Div(
                                        "Runtime",
                                        style={"fontSize": "12px", "color": "#94a3b8", "marginTop": "6px"},
                                    ),
                                ]
                            ),
                        ],
                    ),
                ],
            )
        ],
    )


app.layout = serve_layout


# ==============================================================================
# DIRECT-TO-CLOUDFLARE-R2 ASYNC UPLOADS (/internal/upload_*)
# ==============================================================================
try:
    MAX_UPLOAD_MB = max(1, int((os.getenv("MAX_UPLOAD_MB", "150") or "150").strip()))
except ValueError:
    MAX_UPLOAD_MB = 150
MAX_UPLOAD_R2_BYTES = MAX_UPLOAD_MB * 1024 * 1024
R2_UPLOAD_PRESIGN_EXPIRES = 1800  # 30 minutes
R2_UPLOAD_JOB_TTL_SECONDS = 1800  # 30 minutes
R2_UPLOAD_MAX_ZIP_FILES = 5000
R2_UPLOAD_MAX_ZIP_UNCOMPRESSED_BYTES = max(500 * 1024 * 1024, MAX_UPLOAD_R2_BYTES)

_R2_UPLOAD_JOBS: dict[str, dict] = {}
_R2_UPLOAD_JOBS_LOCK = threading.Lock()
_R2_UPLOAD_CLIENT_LOCK = threading.Lock()
_R2_UPLOAD_CLIENT_STATE: dict[str, object] = {"cfg": None, "client": None}


def _get_r2_upload_client() -> tuple[object | None, str, str | None]:
    """Return a cached (boto3_s3_client, bucket_name, error_message) for Cloudflare R2."""
    bucket = (os.getenv("R2_BUCKET_NAME", "") or os.getenv("R2_BUCKET", "")).strip()
    access_key = os.getenv("R2_ACCESS_KEY_ID", "").strip()
    secret_key = os.getenv("R2_SECRET_ACCESS_KEY", "").strip()
    endpoint_url = os.getenv("R2_ENDPOINT_URL", "").strip()
    if not endpoint_url:
        account_id = (os.getenv("R2_ACCOUNT_ID", "") or os.getenv("CF_ACCOUNT_ID", "")).strip()
        if account_id:
            endpoint_url = f"https://{account_id}.r2.cloudflarestorage.com"

    missing: list[str] = []
    if not bucket:
        missing.append("R2_BUCKET_NAME")
    if not access_key:
        missing.append("R2_ACCESS_KEY_ID")
    if not secret_key:
        missing.append("R2_SECRET_ACCESS_KEY")
    if not endpoint_url:
        missing.append("R2_ENDPOINT_URL (or R2_ACCOUNT_ID)")
    if missing:
        return None, "", f"R2 storage is not configured (missing: {', '.join(missing)})"

    cfg_key = (endpoint_url, access_key, secret_key)
    with _R2_UPLOAD_CLIENT_LOCK:
        if _R2_UPLOAD_CLIENT_STATE["cfg"] == cfg_key and _R2_UPLOAD_CLIENT_STATE["client"] is not None:
            return _R2_UPLOAD_CLIENT_STATE["client"], bucket, None
        try:
            import boto3
            from botocore.config import Config
        except ImportError:
            return None, "", "boto3 is not installed on the worker"
        client = boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            region_name="auto",
            config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
        )
        _R2_UPLOAD_CLIENT_STATE["cfg"] = cfg_key
        _R2_UPLOAD_CLIENT_STATE["client"] = client
        return client, bucket, None


def _sanitize_r2_upload_filename(raw_name: object) -> tuple[str, str, str | None]:
    """Validate upload filename against path traversal; return (local_filename, key_safe_filename, error)."""
    if not isinstance(raw_name, str):
        return "", "", "Invalid or missing filename"
    cleaned = raw_name.strip()
    if (
        not cleaned
        or "\x00" in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or cleaned in {".", ".."}
        or os.path.splitdrive(cleaned)[0]
    ):
        return "", "", "Invalid filename"
    if len(cleaned) > 180:
        return "", "", "Filename is too long"

    key_safe = re.sub(r"[^a-zA-Z0-9._-]", "_", cleaned).strip("._")
    if not key_safe:
        _, ext = os.path.splitext(cleaned)
        safe_ext = re.sub(r"[^a-zA-Z0-9.]", "", ext)[:20]
        key_safe = f"upload{safe_ext}"
    return cleaned, key_safe[:180], None


def _sanitize_r2_target_path(raw_target: object) -> tuple[str, str | None]:
    """Validate optional relative target directory path against path traversal."""
    if raw_target is None:
        return "", None
    if not isinstance(raw_target, str):
        return "", "Invalid target_path"
    raw = raw_target.strip()
    if not raw:
        return "", None
    if "\x00" in raw or os.path.splitdrive(raw)[0]:
        return "", "Invalid target_path"
    norm = raw.replace("\\", "/")
    if norm.startswith("/"):
        return "", "Invalid target_path"
    parts = [p for p in norm.split("/") if p]
    if any(p in {".", ".."} for p in parts):
        return "", "Invalid target_path"
    return "/".join(parts), None


def _prune_r2_upload_jobs(now: float | None = None) -> None:
    """Remove expired R2 upload jobs. Caller must hold _R2_UPLOAD_JOBS_LOCK."""
    cutoff = (time.time() if now is None else now) - R2_UPLOAD_JOB_TTL_SECONDS
    expired = [jid for jid, job in _R2_UPLOAD_JOBS.items() if float(job.get("created_at", 0.0)) < cutoff]
    for jid in expired:
        _R2_UPLOAD_JOBS.pop(jid, None)


def _set_r2_upload_job(job_id: str, status: str, error: str = "") -> None:
    with _R2_UPLOAD_JOBS_LOCK:
        job = _R2_UPLOAD_JOBS.get(job_id)
        if job is not None:
            job["status"] = status
            job["error"] = error


def _merge_directory_tree(src_root: str, dst_root: str) -> None:
    """Recursively move extracted files from src_root into dst_root, preserving unrelated siblings."""
    os.makedirs(dst_root, exist_ok=True)
    for item in os.listdir(src_root):
        src_path = os.path.join(src_root, item)
        dst_path = os.path.join(dst_root, item)
        if os.path.isdir(src_path) and not os.path.islink(src_path):
            if os.path.isfile(dst_path) or os.path.islink(dst_path):
                os.unlink(dst_path)
            _merge_directory_tree(src_path, dst_path)
        else:
            if os.path.isdir(dst_path) and not os.path.islink(dst_path):
                shutil.rmtree(dst_path)
            shutil.move(src_path, dst_path)


def _resolve_r2_bot_ref(data: dict) -> tuple[str, str, str, list[str]]:
    """Resolve bot folder using existing routes' bot_name convention, falling back to bot_id.

    Returns (bot_ref, safe_bot_key, folder, allowed_r2_prefixes). Raises ValueError if invalid.
    """
    raw_name = data.get("bot_name")
    raw_id = data.get("bot_id")
    clean_name = raw_name.strip() if isinstance(raw_name, str) else ""
    clean_id = raw_id.strip() if isinstance(raw_id, str) else ""
    bot_ref = clean_name or clean_id
    if not bot_ref:
        raise ValueError("Invalid or missing bot_name/bot_id")

    folder = get_bot_dir(bot_ref)
    safe_key = os.path.basename(folder)
    allowed_prefixes = [f"tmp_uploads/{safe_key}/"]

    # Allow presign->commit transition when presign used bot_id and commit also supplies bot_name
    if clean_id and clean_id != bot_ref:
        id_folder = get_bot_dir(clean_id)
        id_key = os.path.basename(id_folder)
        id_prefix = f"tmp_uploads/{id_key}/"
        if id_prefix not in allowed_prefixes:
            allowed_prefixes.append(id_prefix)

    return bot_ref, safe_key, folder, allowed_prefixes


def _extract_r2_zip_safely(zip_path: str, extract_dir: str) -> tuple[str, int]:
    """Validate and stream-extract a ZIP archive with symlink, Zip-Slip, and size protections."""
    if not zipfile.is_zipfile(zip_path):
        raise ValueError("Uploaded file is not a valid ZIP archive")

    os.makedirs(extract_dir, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        eligible_infos: list[tuple[zipfile.ZipInfo, str]] = []
        file_count = 0
        declared_uncompressed = 0

        for info in infos:
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                raise ValueError("ZIP archive contains symbolic links, which are forbidden")

            raw_member = info.filename.replace("\\", "/")
            if not raw_member or "\x00" in raw_member:
                continue
            if raw_member.startswith("/") or os.path.splitdrive(raw_member)[0]:
                raise ValueError("ZIP archive contains unsafe absolute paths")

            parts = [p for p in raw_member.split("/") if p and p != "."]
            if ".." in parts:
                raise ValueError("ZIP archive contains path traversal entries")
            if not parts:
                continue
            if any(seg in {"node_modules", "__MACOSX", "__pycache__"} for seg in parts):
                continue

            rel_member = "/".join(parts)
            if not is_safe_path(extract_dir, rel_member):
                raise ValueError("ZIP archive contains invalid entry path")

            if info.is_dir() or raw_member.endswith("/"):
                eligible_infos.append((info, rel_member))
                continue

            if info.file_size < 0:
                raise ValueError("Invalid file size in ZIP header")

            file_count += 1
            if file_count > R2_UPLOAD_MAX_ZIP_FILES:
                raise ValueError(f"ZIP archive exceeds maximum file count ({R2_UPLOAD_MAX_ZIP_FILES} files)")

            declared_uncompressed += info.file_size
            if declared_uncompressed > R2_UPLOAD_MAX_ZIP_UNCOMPRESSED_BYTES:
                raise ValueError(
                    f"ZIP archive exceeds maximum uncompressed size ({R2_UPLOAD_MAX_ZIP_UNCOMPRESSED_BYTES // (1024 * 1024)} MB)"
                )

            eligible_infos.append((info, rel_member))

        if file_count == 0:
            raise ValueError("ZIP archive contains no extractable files")

        actual_uncompressed = 0
        extracted_file_count = 0
        for info, rel_member in eligible_infos:
            dest_path = os.path.join(extract_dir, rel_member)
            if not is_safe_path(extract_dir, rel_member):
                raise ValueError("Unsafe extraction target")

            if info.is_dir() or info.filename.replace("\\", "/").endswith("/"):
                os.makedirs(dest_path, exist_ok=True)
                continue

            os.makedirs(os.path.dirname(dest_path), exist_ok=True)
            with zf.open(info, "r") as src, open(dest_path, "wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    actual_uncompressed += len(chunk)
                    if actual_uncompressed > R2_UPLOAD_MAX_ZIP_UNCOMPRESSED_BYTES:
                        raise ValueError(
                            f"ZIP archive decompression exceeded {R2_UPLOAD_MAX_ZIP_UNCOMPRESSED_BYTES // (1024 * 1024)} MB limit"
                        )
                    dst.write(chunk)
            extracted_file_count += 1

    if extracted_file_count == 0:
        raise ValueError("ZIP archive extracted 0 files")

    extracted_items = os.listdir(extract_dir)
    content_root = extract_dir
    if len(extracted_items) == 1 and extracted_items[0].lower() != "src":
        single_candidate = os.path.join(extract_dir, extracted_items[0])
        if os.path.isdir(single_candidate) and not os.path.islink(single_candidate):
            content_root = single_candidate
    if not os.listdir(content_root):
        raise ValueError("ZIP archive extracted 0 files")
    return content_root, extracted_file_count


def _run_r2_upload_commit_job(
    job_id: str,
    s3_client: object,
    bucket: str,
    r2_key: str,
    bot_ref: str,
    folder: str,
    local_filename: str,
    target_path: str,
    extract_zip: bool,
) -> None:
    os.makedirs(BOTS_DIR, exist_ok=True)
    staging_root = tempfile.mkdtemp(prefix=".hosty_r2_upload_", dir=BOTS_DIR)
    local_tmp_path = os.path.join(staging_root, "_upload.tmp")
    try:
        _set_r2_upload_job(job_id, "downloading")
        head = s3_client.head_object(Bucket=bucket, Key=r2_key)
        remote_size = int(head.get("ContentLength", 0)) if isinstance(head, dict) else 0
        if remote_size > MAX_UPLOAD_R2_BYTES:
            raise ValueError(f"Uploaded file exceeds maximum allowed size ({MAX_UPLOAD_MB} MB)")

        s3_client.download_file(bucket, r2_key, local_tmp_path)
        actual_size = os.path.getsize(local_tmp_path)
        if actual_size > MAX_UPLOAD_R2_BYTES:
            raise ValueError(f"Uploaded file exceeds maximum allowed size ({MAX_UPLOAD_MB} MB)")

        if extract_zip and local_filename.lower().endswith(".zip"):
            _set_r2_upload_job(job_id, "extracting")
            extract_dir = os.path.join(staging_root, "extracted")
            content_root, extracted_file_count = _extract_r2_zip_safely(local_tmp_path, extract_dir)
            if extracted_file_count <= 0:
                raise ValueError("ZIP archive extracted 0 files")
            if target_path:
                os.makedirs(folder, exist_ok=True)
                if not is_safe_path(folder, target_path):
                    raise ValueError("Invalid target_path")
                dest_dir = os.path.join(folder, target_path)
                _merge_directory_tree(content_root, dest_dir)
            else:
                stop_bot_process(bot_ref)
                if os.path.exists(folder):
                    shutil.rmtree(folder)
                os.makedirs(folder, exist_ok=True)
                for item in os.listdir(content_root):
                    shutil.move(os.path.join(content_root, item), os.path.join(folder, item))
            logger.info(
                "[R2_UPLOAD] job=%s bot=%s extracted=%d files into %s",
                job_id,
                os.path.basename(folder),
                extracted_file_count,
                target_path or "/",
            )
        else:
            _set_r2_upload_job(job_id, "saving")
            os.makedirs(folder, exist_ok=True)
            rel_dest = f"{target_path}/{local_filename}" if target_path else local_filename
            if not is_safe_path(folder, rel_dest):
                raise ValueError("Invalid upload target")
            dest_path = os.path.join(folder, rel_dest)
            os.makedirs(os.path.dirname(dest_path), exist_ok=True)
            if not is_safe_path(folder, rel_dest) or os.path.isdir(dest_path):
                raise ValueError("Invalid upload target")
            shutil.move(local_tmp_path, dest_path)
            logger.info(
                "[R2_UPLOAD] job=%s bot=%s saved=%s (%d bytes)",
                job_id,
                os.path.basename(folder),
                rel_dest,
                actual_size,
            )

        _set_r2_upload_job(job_id, "done", "")
    except Exception as exc:
        logger.warning("[R2_UPLOAD] job=%s key=%s failed: %s", job_id, r2_key, exc)
        _set_r2_upload_job(job_id, "error", str(exc)[:300])
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)
        try:
            s3_client.delete_object(Bucket=bucket, Key=r2_key)
        except Exception as del_exc:
            logger.warning("[R2_UPLOAD] job=%s failed to delete temp object %s: %s", job_id, r2_key, del_exc)


@server.route("/internal/upload_presign", methods=["POST"])
def internal_upload_presign():
    if not is_authorized():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"ok": False, "error": "Invalid JSON body"}), 400

    try:
        _, safe_bot_id, folder, _ = _resolve_r2_bot_ref(data)
    except ValueError:
        return jsonify({"ok": False, "error": "Invalid or missing bot_name/bot_id"}), 400

    _, key_safe_filename, fn_err = _sanitize_r2_upload_filename(data.get("filename"))
    if fn_err:
        return jsonify({"ok": False, "error": fn_err}), 400

    target_path, tp_err = _sanitize_r2_target_path(data.get("target_path"))
    if tp_err or (target_path and not is_safe_path(folder, target_path)):
        return jsonify({"ok": False, "error": tp_err or "Invalid target_path"}), 400

    raw_size = data.get("file_size")
    if isinstance(raw_size, bool) or raw_size is None:
        return jsonify({"ok": False, "error": "Invalid or missing file_size"}), 400
    try:
        file_size = int(raw_size)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "Invalid file_size"}), 400
    if file_size < 0 or file_size > MAX_UPLOAD_R2_BYTES:
        return jsonify({"ok": False, "error": f"file_size exceeds maximum allowed size ({MAX_UPLOAD_MB} MB)"}), 400

    raw_ct = data.get("content_type")
    if raw_ct is None or (isinstance(raw_ct, str) and not raw_ct.strip()):
        content_type = "application/octet-stream"
    elif isinstance(raw_ct, str) and "\r" not in raw_ct and "\n" not in raw_ct:
        content_type = raw_ct.strip()[:200]
    else:
        return jsonify({"ok": False, "error": "Invalid content_type"}), 400

    s3_client, bucket, r2_err = _get_r2_upload_client()
    if r2_err or s3_client is None:
        return jsonify({"ok": False, "error": r2_err or "R2 client unavailable"}), 503

    r2_key = f"tmp_uploads/{safe_bot_id}/{uuid.uuid4()}_{key_safe_filename}"
    try:
        upload_url = s3_client.generate_presigned_url(
            "put_object",
            Params={
                "Bucket": bucket,
                "Key": r2_key,
                "ContentType": content_type,
            },
            ExpiresIn=R2_UPLOAD_PRESIGN_EXPIRES,
        )
    except Exception as exc:
        logger.warning("[R2_UPLOAD] presign failed for bot=%s: %s", safe_bot_id, exc)
        return jsonify({"ok": False, "error": "Failed to generate presigned upload URL"}), 500

    return jsonify({
        "ok": True,
        "upload_url": upload_url,
        "r2_key": r2_key,
        "max_mb": MAX_UPLOAD_MB,
    }), 200


@server.route("/internal/upload_commit", methods=["POST"])
def internal_upload_commit():
    if not is_authorized():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"ok": False, "error": "Invalid JSON body"}), 400

    try:
        bot_ref, _, folder, allowed_prefixes = _resolve_r2_bot_ref(data)
    except ValueError:
        return jsonify({"ok": False, "error": "Invalid or missing bot_name/bot_id"}), 400

    r2_key = data.get("r2_key")
    matched_prefix = next(
        (p for p in allowed_prefixes if isinstance(r2_key, str) and r2_key.startswith(p)),
        "",
    )
    if (
        not isinstance(r2_key, str)
        or not matched_prefix
        or len(r2_key) <= len(matched_prefix)
        or "\x00" in r2_key
        or "\\" in r2_key
        or ".." in r2_key.split("/")
    ):
        return jsonify({"ok": False, "error": "Invalid r2_key for bot"}), 400

    local_filename, _, fn_err = _sanitize_r2_upload_filename(data.get("filename"))
    if fn_err:
        return jsonify({"ok": False, "error": fn_err}), 400

    target_path, tp_err = _sanitize_r2_target_path(data.get("target_path"))
    if tp_err or (target_path and not is_safe_path(folder, target_path)):
        return jsonify({"ok": False, "error": tp_err or "Invalid target_path"}), 400

    extract_zip = bool(data.get("extract_zip", False))

    s3_client, bucket, r2_err = _get_r2_upload_client()
    if r2_err or s3_client is None:
        return jsonify({"ok": False, "error": r2_err or "R2 client unavailable"}), 503

    now = time.time()
    job_id = str(uuid.uuid4())
    with _R2_UPLOAD_JOBS_LOCK:
        _prune_r2_upload_jobs(now)
        _R2_UPLOAD_JOBS[job_id] = {
            "status": "downloading",
            "error": "",
            "created_at": now,
        }

    threading.Thread(
        target=_run_r2_upload_commit_job,
        args=(job_id, s3_client, bucket, r2_key, bot_ref, folder, local_filename, target_path, extract_zip),
        daemon=True,
        name=f"r2-upload-{job_id[:8]}",
    ).start()

    return jsonify({"ok": True, "job_id": job_id}), 200


@server.route("/internal/upload_status/<job_id>", methods=["GET"])
def internal_upload_status(job_id: str):
    if not is_authorized():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401

    now = time.time()
    with _R2_UPLOAD_JOBS_LOCK:
        job = _R2_UPLOAD_JOBS.get(job_id)
        if job is None:
            return jsonify({"ok": False, "error": "Job not found or expired"}), 404
        if now - float(job.get("created_at", 0.0)) > R2_UPLOAD_JOB_TTL_SECONDS:
            _R2_UPLOAD_JOBS.pop(job_id, None)
            return jsonify({"ok": False, "error": "Job not found or expired"}), 404
        return jsonify({
            "ok": True,
            "status": job.get("status", "downloading"),
            "error": job.get("error", ""),
        }), 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port, debug=False)