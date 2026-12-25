import os
import re
import sys
import hmac
import json
import time
import shutil
import hashlib
import logging
import zipfile
import tempfile
import threading
import subprocess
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
CF_ACCOUNT_ID = os.getenv("CF_ACCOUNT_ID", "").strip()
CF_API_TOKEN = os.getenv("CF_API_TOKEN", "").strip()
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
    if old_code == new_code:
        return False, "new_code is identical to old_code; no changes proposed."

    try:
        with open(fpath, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except OSError as exc:
        return False, f"Failed to read {cleaned}: {exc}"

    effective_old = old_code
    effective_new = new_code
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
                return False, f"Python syntax check failed: {err_msg[:400]}"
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
                return False, f"JavaScript syntax check failed: {err_msg[:400]}"
        except Exception as exc:
            return False, f"JavaScript syntax check error: {exc}"
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
        return True, ""

    return True, ""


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
    return bool(GEMINI_API_KEY or GROQ_API_KEY or OPENAI_API_KEY or (CF_ACCOUNT_ID and CF_API_TOKEN))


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


_PATCH_INTENT_RE = re.compile(
    r"(جهّز لي إصلاح|جهز لي اصلاح|إصلاح الكود|اصلاح الكود|عدل الكود|عدّل الكود|عدل|تعديل|صلّح|صلح|إصلاح|اصلاح|باتش|طبق|صحح|غير الكود|اكتب الكود|نعم|موافق|أيوة|ايوه|patch|fix|edit|diff|apply|change|update|modify)",
    re.IGNORECASE,
)

# Explicit edit/fix intent in formal or colloquial Arabic (Egyptian / Gulf / Levantine) and English.
# NOTE: bare "غير" is intentionally excluded ("البوت غير شغال" is a problem report, not an edit request).
_FIX_PHRASES_AR = (
    r"جهّ?ز لي (?:ال)?[إا]صلاح|[إا]صلاح (?:ال)?(?:كود|خطأ|مشكل)|عدّ?ل (?:ال)?كود|تعديل (?:ال)?كود|غيّ?ر (?:ال)?كود"
)
_FIX_VERBS_AR = (
    r"(?:اضف|أضف|ضيف|اضيف|أضيف|عدّ?ل|اعدل|أعدل|صلّ?ح|[إأا]صلح|بدّ?ل|ابدل|أبدل|غيّر|غير(?=(?:ها|هم|هن|ه|لي|ني)(?!\w))|اغيّ?ر|أغيّ?ر|"
    r"حط|احط|أحط|خلّ?ي|شيل|احذف|امسح|ازل|أزل)(?:ها|هم|هن|ه|لي|ني)?"
)
_EXPLICIT_FIX_RE = re.compile(
    rf"(?:{_FIX_PHRASES_AR})|(?<!\w)(?:{_FIX_VERBS_AR})(?!\w)|\b(?:fix|patch|edit|add|change|replace|remove|update|modify)\b",
    re.IGNORECASE,
)
_STALLING_REPLY_RE = re.compile(
    r"(سأقوم بقراءة|سأقرأ الكود|سأفحص الكود|سأقوم بفحص|سأبحث في|جاري قراءة|دعني أقرأ|سأتحقق من الملف|سأقوم بتعديل|سأعدل|جاري فحص)",
    re.IGNORECASE,
)
_FALSE_EDIT_CLAIM_RE = re.compile(
    r"(لقد قمت بتعديل|قمت بتعديل|(?<!ي)تم تعديل (?:ال)?(?:كود|ملف)|قمت بتغيير (?:ال)?كود|عدّ?لت (?:ال)?(?:كود|ملف))",
    re.IGNORECASE,
)
_CHAT_CF_MODELS = ["@cf/qwen/qwen3-30b-a3b-fp8", "@cf/zai-org/glm-4.7-flash"]
_CHAT_PATCH_CF_MODELS = ["@cf/zai-org/glm-4.7-flash", "@cf/qwen/qwen3-30b-a3b-fp8"]
_CHAT_TOTAL_BUDGET_SECONDS = 32.0
_CHAT_CF_TIMEOUT = 12.0
_CHAT_FALLBACK_TIMEOUT = 10.0
_CHAT_SEARCH_EXTENSIONS = frozenset({".py", ".js", ".mjs", ".cjs", ".json"})
_CHAT_SKIP_FILES = frozenset({"package-lock.json", "yarn.lock", "pnpm-lock.yaml"})
_CHAT_TOKEN_STOPLIST = frozenset({
    "discord.js", "discord.py", "node.js", "package.json", "index.js", "main.js", "main.py",
    "console.log", "module.exports", "process.env", "require", "undefined",
    "the", "and", "for", "with", "from", "into", "this", "that", "have", "what", "when", "where",
    "why", "how", "can", "you", "fix", "edit", "add", "change", "update", "modify", "patch",
    "delete", "remove", "replace", "line", "file", "code", "bot", "error", "help", "please",
    "check", "show", "make", "want", "need", "does", "work", "not", "true", "false", "null", "none",
})
_ARABIC_DIGITS_TRANS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")
_OUTLINE_LANDMARK_RE = re.compile(
    r"(?:\bfunction\b|\basync\b|\bclient\.on\b|\bclient\.once\b|\bstartsWith\b|\bprefix\b|\bsetName\b|\bmodule\.exports\b|\bdef\s+[A-Za-z_]|@(?:bot|client)\.)",
    re.IGNORECASE,
)
_AR_CODE_HINTS: tuple[tuple[str, str], ...] = (
    (r"بريفكس|بادئة", "prefix"),
    (r"ترحيب", "welcome"),
    (r"تذكرة|تكت|تيكت", "ticket"),
    (r"إمبيد|امبيد", "embed"),
    (r"لون|ألوان|الوان", "color"),
    (r"حظر|بان", "ban"),
    (r"طرد|كيك", "kick"),
)
_CHAT_HONEST_TIMEOUT_REPLY = (
    "استغرق تحليل الملفات وقتاً أطول من المتوقع، جرّب تحديد اسم الملف في القائمة أعلاه أو إعادة المحاولة."
)
_REPLY_KEYS = ("reply", "explanation_ar", "explanation", "message", "answer", "analysis", "summary")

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


def _extract_reply_text(resp: dict | None) -> str:
    if not isinstance(resp, dict):
        return ""
    for key in _REPLY_KEYS:
        val = resp.get(key)
        if isinstance(val, str) and val.strip():
            return _strip_emojis(val.strip())
    return ""


def _read_head_lines(fpath: str, max_lines: int) -> tuple[str, int]:
    """Return (first max_lines lines, total line count) of a text file."""
    lines: list[str] = []
    total = 0
    with open(fpath, "r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            total += 1
            if total <= max_lines:
                lines.append(raw.rstrip("\n"))
    return "\n".join(lines), total


def _chat_manifest_parts(folder: str) -> list[str]:
    """package.json / requirements.txt (<= 80 lines) and config.json / settings.json (<= 120 lines)."""
    parts: list[str] = []

    def _safe_file(rel: str) -> str | None:
        if _is_sensitive_env_file(rel) or not is_safe_path(folder, rel):
            return None
        fp = os.path.join(folder, rel)
        if os.path.islink(fp) or not os.path.isfile(fp):
            return None
        return fp

    for rel in ("package.json", "requirements.txt"):
        fp = _safe_file(rel)
        if not fp:
            continue
        try:
            text, total = _read_head_lines(fp, 80)
        except OSError:
            continue
        if total > 80 and rel == "package.json":
            try:
                with open(fp, "r", encoding="utf-8", errors="replace") as pf:
                    pkg = json.load(pf)
                slim = {k: pkg.get(k) for k in ("main", "type", "dependencies", "devDependencies") if k in pkg}
                text = json.dumps(slim, ensure_ascii=False, indent=1)[:3000]
            except Exception:
                pass
        elif total > 80:
            text += "\n... (truncated)"
        parts.append(f"[{rel}]\n{_redact_secrets_text(text)}")

    for rel in ("config.json", "settings.json", "config/config.json", "config/settings.json"):
        fp = _safe_file(rel)
        if not fp:
            continue
        try:
            text, total = _read_head_lines(fp, 120)
        except OSError:
            continue
        if total > 120:
            parts.append(f"[{rel}] (skipped: {total} lines, use read_file to inspect specific parts)")
            continue
        parts.append(f"[{rel}]\n{_redact_secrets_text(text)}")
    return parts


def _build_file_outline(fpath: str, max_entries: int = 65) -> tuple[str, int]:
    """Build a compact numbered outline (up to 65 key landmarks) across the entire file."""
    landmarks: list[tuple[int, str]] = []
    total_lines = 0
    with open(fpath, "r", encoding="utf-8", errors="replace") as f:
        for idx, raw in enumerate(f, 1):
            total_lines = idx
            stripped = raw.strip()
            if not stripped:
                continue
            if _OUTLINE_LANDMARK_RE.search(stripped):
                landmarks.append((idx, stripped[:120]))

    if len(landmarks) > max_entries:
        step = len(landmarks) / float(max_entries)
        sampled = [landmarks[min(int(i * step), len(landmarks) - 1)] for i in range(max_entries)]
        landmarks = sampled

    outline_lines = [f"{ln:4d} | {txt}" for ln, txt in landmarks]
    return _redact_secrets_text("\n".join(outline_lines)), total_lines


def _extract_mentioned_line_refs(
    folder: str,
    user_message: str,
    attach_file: str = "",
) -> list[tuple[str, int]]:
    """Extract explicit line-number references like 'سطر 300', 'السطر 300', 'line 300', ':300', 'index.js:300'."""
    if not user_message:
        return []
    norm_msg = user_message.translate(_ARABIC_DIGITS_TRANS)
    refs: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()

    def _resolve_file_hint(raw_hint: str) -> str | None:
        cand = raw_hint.strip().strip("\"'`").replace("\\", "/").lstrip("./")
        if not cand or _is_sensitive_env_file(cand) or os.path.basename(cand) == BACKUP_FILENAME:
            return None
        if is_safe_path(folder, cand) and os.path.isfile(os.path.join(folder, cand)):
            return cand
        base = os.path.basename(cand).lower()
        for root, dirs, files in os.walk(folder, followlinks=False):
            dirs[:] = [d for d in sorted(dirs) if d not in _EXCLUDED_PROJECT_DIRS and not os.path.islink(os.path.join(root, d))]
            for fname in sorted(files):
                if fname.lower() == base:
                    rel = os.path.relpath(os.path.join(root, fname), folder).replace("\\", "/")
                    if is_safe_path(folder, rel) and not _is_sensitive_env_file(rel):
                        return rel
        return None

    # Default target file when only a bare line number is given: attach_file -> mentioned file -> main_file
    default_target = ""
    if attach_file and is_safe_path(folder, attach_file) and os.path.isfile(os.path.join(folder, attach_file)):
        default_target = attach_file
    if not default_target:
        for fm in re.finditer(r"[A-Za-z0-9_.\-/\\]{1,120}\.[A-Za-z0-9]{1,8}(?![A-Za-z0-9_])", norm_msg):
            resolved = _resolve_file_hint(fm.group(0))
            if resolved:
                default_target = resolved
                break
    if not default_target:
        default_target = detect_main_file(folder) or ""

    def _push(rel_file: str, line_num: int) -> None:
        if not rel_file or line_num < 1:
            return
        key = (rel_file, line_num)
        if key not in seen:
            seen.add(key)
            refs.append(key)

    # 1. Explicit file:line (e.g. index.js:300 or commands/ping.js:45)
    for m in re.finditer(r"([A-Za-z0-9_.\-/\\]{1,120}\.[A-Za-z0-9]{1,8}):(\d{1,6})\b", norm_msg):
        resolved = _resolve_file_hint(m.group(1))
        if resolved:
            _push(resolved, int(m.group(2)))

    # 2. Arabic / English line number phrases (سطر 300, السطر 300, سطر رقم 300, line 300, line #300)
    for m in re.finditer(r"(?:(?:ال)?سطر(?:\s+رقم)?\s*[:#]?\s*|\bline\b\s*[:#]?\s*)(\d{1,6})\b", norm_msg, re.IGNORECASE):
        if default_target:
            _push(default_target, int(m.group(1)))

    # 3. Bare :300 (preceded by start of string or whitespace so timestamps like 12:30 are ignored)
    for m in re.finditer(r"(?:^|\s):(\d{1,6})\b", norm_msg):
        if default_target:
            _push(default_target, int(m.group(1)))

    return refs[:3]


def _presearch_chat_context(
    folder: str,
    bot_key: str,
    log_text: str,
    history: list[dict[str, str]],
    user_message: str,
    attach_file: str = "",
    include_main_fallback: bool = False,
    time_cap: float = 1.5,
) -> list[dict]:
    """Fast local Python pre-search: up to 3 code windows (+-25 lines, max 3200 chars) matching line refs/files/errors/symbols."""
    started = time.monotonic()

    # Locally scan the last 4500 chars of bot_log.txt for deep stacktraces (0 extra Neurons; LLM prompt stays at 1500 chars)
    local_log = log_text or ""
    bot_log_fp = os.path.join(folder, "bot_log.txt")
    if os.path.isfile(bot_log_fp) and not os.path.islink(bot_log_fp):
        try:
            disk_tail = read_log_tail(bot_log_fp, 6000)[-4500:]
            if len(disk_tail) >= len(local_log):
                local_log = disk_tail
            elif local_log and local_log not in disk_tail:
                local_log = f"{disk_tail}\n{local_log}"[-4500:]
        except Exception:
            pass
    local_log = local_log[-4500:]

    corpus_parts = [local_log]
    for h in history[-4:]:
        corpus_parts.append(h.get("content", ""))
    corpus_parts.append(user_message or "")
    corpus = "\n".join(corpus_parts)

    windows: list[dict] = []
    seen_spans: list[tuple[str, int]] = []

    def _add_window(rel_path: str, focus_ln: int, reason: str) -> None:
        if len(windows) >= 3:
            return
        for prev_rel, prev_ln in seen_spans:
            if prev_rel == rel_path and abs(prev_ln - focus_ln) <= 25:
                return
        fpath = os.path.join(folder, rel_path)
        if (
            not is_safe_path(folder, rel_path)
            or _is_sensitive_env_file(rel_path)
            or os.path.basename(rel_path) == BACKUP_FILENAME
            or os.path.islink(fpath)
            or not os.path.isfile(fpath)
        ):
            return
        try:
            s_ln, e_ln, snippet = _read_numbered_window(fpath, max(1, focus_ln - 25), focus_ln + 25)
            if not snippet:
                return
            seen_spans.append((rel_path, focus_ln))
            windows.append({
                "file": rel_path,
                "focus_line": focus_ln,
                "start_line": s_ln,
                "end_line": e_ln,
                "reason": reason,
                "snippet": _redact_secrets_text(snippet[:3200]),
            })
        except OSError:
            pass

    # 0. Explicit line-number mentions in user_message (e.g. سطر 300, السطر 300, line 300, :300)
    for rel_line_file, ln_num in _extract_mentioned_line_refs(folder, user_message, attach_file=attach_file):
        _add_window(rel_line_file, ln_num, f"line_ref:{ln_num}")
    if len(windows) >= 3:
        return windows

    # 1. Stack-trace file:line references (most recent / innermost frames prioritized first across 4500-char log tail)
    trace_hits: list[tuple[int, str, int]] = []
    for m in re.finditer(r'File\s+["\']([^"\'\r\n]+)["\'],\s*line\s+(\d+)', corpus):
        rel = _resolve_trace_path(folder, m.group(1), bot_key)
        if rel:
            trace_hits.append((m.start(), rel, int(m.group(2))))
    for m in re.finditer(r'\bat\s+(?:[^\s(\r\n]+\s+\()?([^()\r\n]+?):(\d+):(\d+)\)?', corpus):
        rel = _resolve_trace_path(folder, m.group(1), bot_key)
        if rel:
            trace_hits.append((m.start(), rel, int(m.group(2))))
    for m in re.finditer(r'(?m)^\s*([^\s():\r\n][^:\r\n]*\.(?:js|mjs|cjs|ts|py)):(\d+)(?::(\d+))?', corpus):
        rel = _resolve_trace_path(folder, m.group(1), bot_key)
        if rel:
            trace_hits.append((m.start(), rel, int(m.group(2))))
    for _, rel, ln_num in sorted(trace_hits, key=lambda item: item[0], reverse=True):
        _add_window(rel, ln_num, "stacktrace")
        if len(windows) >= 3:
            return windows

    # 2. Files / paths / error symbols / 0-Neuron high-signal message tokens
    tokens: list[str] = []
    file_candidates: list[str] = []
    raw_umsg = user_message or ""
    norm_umsg = raw_umsg.translate(_ARABIC_DIGITS_TRANS)

    def _push_token(val: str, min_len: int = 4, allow_stoplist: bool = False) -> None:
        tok = val.strip().strip("\"'`“”‘’«»")
        if (
            len(tok) >= min_len
            and tok not in tokens
            and (allow_stoplist or tok.lower() not in _CHAT_TOKEN_STOPLIST)
            and not tok.lower().startswith(("http://", "https://", "node:", "node_modules"))
        ):
            tokens.append(tok)

    def _push_file_cand(val: str) -> None:
        cand = val.strip().strip("\"'`").replace("\\", "/").lstrip("./")
        if cand and cand not in file_candidates and not cand.lower().startswith(("http://", "https://", "node:")):
            file_candidates.append(cand)

    # 0-Neuron local high-signal extraction from user_message (IDs, hex colors, slash/prefix commands, quoted Arabic/English)
    for m in re.finditer(r"\b\d{17,20}\b", norm_umsg):
        _push_token(m.group(0))
    hex_cores: list[str] = []
    for m in re.finditer(r"(?:#|0x)[0-9a-fA-F]{6}", norm_umsg):
        full_hex = m.group(0)
        _push_token(full_hex)
        core_hex = full_hex[1:] if full_hex.startswith("#") else full_hex[2:]
        if core_hex not in hex_cores:
            hex_cores.append(core_hex)
    for m in re.finditer(r"(?:^|\s)[/!?]([A-Za-z0-9_-]{2,32})\b", norm_umsg):
        cmd_tok = m.group(1)
        if len(cmd_tok) == 2:
            _push_token(m.group(0).strip(), min_len=2, allow_stoplist=True)
        _push_token(cmd_tok, min_len=2, allow_stoplist=True)
    for m in re.finditer(
        r'"([^"\r\n]{2,120})"|\'([^\'\r\n]{2,120})\'|`([^`\r\n]{2,120})`|“([^”\r\n]{2,120})”|‘([^’\r\n]{2,120})’|«([^»\r\n]{2,120})»',
        raw_umsg,
    ):
        q_val = next((g for g in m.groups() if g), "")
        if q_val:
            _push_token(q_val.replace("\\", "/"), min_len=2, allow_stoplist=True)

    if attach_file:
        _push_token(attach_file)
        _push_token(os.path.basename(attach_file))

    # Prioritize file names and code identifiers directly in user_message before broader log/history corpus
    for m in re.finditer(r"[A-Za-z0-9_.\-/\\]{1,120}\.[A-Za-z0-9]{1,8}(?![A-Za-z0-9_])", norm_umsg):
        raw_p = m.group(0).replace("\\", "/")
        _push_file_cand(raw_p)
        _push_token(raw_p)
        base_p = os.path.basename(raw_p)
        if base_p and base_p != raw_p:
            _push_file_cand(base_p)
            _push_token(base_p)
    for m in re.finditer(r"\b([A-Za-z][A-Za-z0-9]{0,40}(?:_[A-Za-z0-9]{1,40}|[a-z][A-Z][A-Za-z0-9]{0,40}))\b", raw_umsg):
        _push_token(m.group(1), min_len=3)

    for m in re.finditer(
        r"(?:ReferenceError|NameError|TypeError|AttributeError):\s*(?:name\s+['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?|([A-Za-z_][A-Za-z0-9_]*)\s+is not defined|[^\r\n]*has no attribute\s+['\"]([A-Za-z_][A-Za-z0-9_]*)['\"])",
        corpus,
    ):
        sym = m.group(1) or m.group(2) or m.group(3)
        if sym:
            _push_token(sym, min_len=3)

    # NOTE: bounded quantifiers on purpose: an unbounded pattern here backtracks catastrophically on long
    # dot-less runs (e.g. a 1500-char message pasted without spaces), which would hang the request.
    for m in re.finditer(r"[A-Za-z0-9_.\-/\\]{1,120}\.[A-Za-z0-9]{1,8}(?![A-Za-z0-9_])", corpus):
        raw_p = m.group(0).replace("\\", "/")
        _push_file_cand(raw_p)
        _push_token(raw_p)
        base_p = os.path.basename(raw_p)
        if base_p and base_p != raw_p:
            _push_file_cand(base_p)
            _push_token(base_p)
    for m in re.finditer(r"['\"`]([^'\"`\r\n]{4,100})['\"`]", corpus):
        _push_token(m.group(1).replace("\\", "/"))
    for m in re.finditer(r"\b([A-Za-z][A-Za-z0-9_-]{2,35})\b", raw_umsg):
        _push_token(m.group(1), min_len=3)
    for ar_pat, en_kw in _AR_CODE_HINTS:
        if re.search(ar_pat, raw_umsg):
            _push_token(en_kw, min_len=3)
    for core_hex in hex_cores:
        if len(tokens) < 18:
            _push_token(core_hex, min_len=6)
    tokens = tokens[:18]

    # 2a. Prioritize searching keyword tokens inside attach_file first (reaches line 5000+ immediately in 3 MB files)
    if attach_file and tokens and is_safe_path(folder, attach_file) and not _is_sensitive_env_file(attach_file):
        att_fp = os.path.join(folder, attach_file)
        if not os.path.islink(att_fp) and os.path.isfile(att_fp):
            try:
                if os.path.getsize(att_fp) <= 3 * 1024 * 1024:
                    non_self = [
                        t for t in tokens
                        if t.lower() not in {attach_file.lower(), os.path.basename(attach_file).lower()}
                    ]
                    if non_self:
                        non_self_low = [t.lower() for t in non_self]
                        att_hits: dict[int, list[int]] = {}
                        with open(att_fp, "r", encoding="utf-8", errors="replace") as af:
                            for ln_no, line_txt in enumerate(af, 1):
                                low_line = line_txt.lower()
                                for t_idx, t_low in enumerate(non_self_low):
                                    if t_low in low_line:
                                        prev_lns = att_hits.setdefault(t_idx, [])
                                        if len(prev_lns) < 3 and (not prev_lns or (ln_no - prev_lns[-1]) > 25):
                                            prev_lns.append(ln_no)
                        for t_idx in sorted(att_hits):
                            for ln_no in att_hits[t_idx]:
                                _add_window(attach_file, ln_no, f"attach_kw:{non_self[t_idx]}")
                                if len(windows) >= 3:
                                    return windows
            except OSError:
                pass

    # 2b. Direct mentioned relative file paths (e.g. "commands/ping.js", "cogs/tickets.py")
    for cand in file_candidates[:12]:
        if len(windows) >= 3:
            return windows
        _, ext = os.path.splitext(cand.lower())
        if ext in _CHAT_SEARCH_EXTENSIONS and cand != os.path.basename(cand) or (
            ext in _CHAT_SEARCH_EXTENSIONS and os.path.isfile(os.path.join(folder, cand))
        ):
            _add_window(cand, 26, "mentioned_file")

    # 2c. Walk project files (including cogs/, commands/, events/, utils/) up to 3 MB per file, prioritized by token rank
    if tokens or file_candidates:
        cand_lower = {c.lower() for c in file_candidates[:12]}
        tokens_low = [t.lower() for t in tokens]
        scored_hits: list[tuple[int, int, str, int, str]] = []
        file_order = 0
        budget_exhausted = False
        for root, dirs, files in os.walk(folder, followlinks=False):
            if budget_exhausted:
                break
            dirs[:] = [
                d for d in sorted(dirs)
                if d not in _EXCLUDED_PROJECT_DIRS and not os.path.islink(os.path.join(root, d))
            ]
            for fname in sorted(files):
                if (time.monotonic() - started) > time_cap:
                    budget_exhausted = True
                    break
                _, ext = os.path.splitext(fname.lower())
                if ext not in _CHAT_SEARCH_EXTENSIONS or fname in _CHAT_SKIP_FILES:
                    continue
                fp = os.path.join(root, fname)
                if os.path.islink(fp):
                    continue
                rel = os.path.relpath(fp, folder).replace("\\", "/")
                if not is_safe_path(folder, rel) or _is_sensitive_env_file(rel) or rel == BACKUP_FILENAME:
                    continue
                file_order += 1
                is_mentioned = rel.lower() in cand_lower or fname.lower() in cand_lower
                matched_in_file = False
                if tokens_low:
                    try:
                        if os.path.getsize(fp) <= 3 * 1024 * 1024:
                            per_tok_lns: dict[int, list[int]] = {}
                            with open(fp, "r", encoding="utf-8", errors="replace") as cf:
                                for ln_no, line_txt in enumerate(cf, 1):
                                    low_line = line_txt.lower()
                                    for t_idx, t_low in enumerate(tokens_low):
                                        if t_low in low_line:
                                            prev_lns = per_tok_lns.setdefault(t_idx, [])
                                            if len(prev_lns) < 3 and (not prev_lns or (ln_no - prev_lns[-1]) > 25):
                                                prev_lns.append(ln_no)
                            for t_idx, lns in per_tok_lns.items():
                                matched_in_file = True
                                rank_boost = -1 if is_mentioned else 0
                                for ln_no in lns:
                                    scored_hits.append((rank_boost, t_idx, rel, ln_no, f"token:{tokens[t_idx]}"))
                    except OSError:
                        pass
                if is_mentioned and not matched_in_file:
                    _add_window(rel, 26, "mentioned_file")
                    if len(windows) >= 3:
                        return windows

        scored_hits.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
        for _, _, rel, ln_no, reason in scored_hits:
            _add_window(rel, ln_no, reason)
            if len(windows) >= 3:
                return windows

    # 3. Fallback: top of the entrypoint (only when the user wants an edit and nothing matched)
    if not windows and include_main_fallback:
        main_file = detect_main_file(folder)
        if main_file:
            _add_window(main_file, 26, "main_file")

    return windows


def _build_patch_retry_feedback(
    folder: str,
    p_file: str,
    p_old: str,
    p_new: str,
    p_focus: int | None,
    verify_err: str,
) -> str:
    """Build targeted self-correction feedback with actual file lines and cross-file matches."""
    parts = [
        "PROPOSED PATCH FAILED VERIFICATION:",
        f"Target file: {p_file}",
        f"Verification error: {verify_err}",
    ]

    cleaned = p_file.strip().replace("\\", "/")
    fpath = os.path.join(folder, cleaned) if cleaned else ""
    if cleaned and is_safe_path(folder, cleaned) and not _is_sensitive_env_file(cleaned) and os.path.isfile(fpath):
        try:
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                file_text = f.read()

            if isinstance(p_new, str) and p_new.strip() and p_new.strip() in file_text:
                parts.append(
                    f"NOTE: The proposed new_code snippet already exists in {cleaned}. "
                    "Check if the target value is already updated here or actually defined in another file."
                )

            anchor_line: int | None = None
            if p_focus is not None:
                try:
                    anchor_line = max(1, int(p_focus))
                except (TypeError, ValueError):
                    anchor_line = None

            if anchor_line is None and isinstance(p_old, str):
                candidate_lines = [ln.strip() for ln in p_old.splitlines() if len(ln.strip()) >= 5]
                if candidate_lines:
                    probe = max(candidate_lines, key=len).lower()
                    for idx, raw_ln in enumerate(file_text.splitlines(), 1):
                        if probe in raw_ln.lower():
                            anchor_line = idx
                            break

            if anchor_line is not None:
                s_ln, e_ln, snippet = _read_numbered_window(fpath, max(1, anchor_line - 35), anchor_line + 35)
                if snippet:
                    parts.append(
                        f"ACTUAL LINES IN {cleaned} (lines {s_ln}-{e_ln}):\n{_redact_secrets_text(snippet[:3200])}"
                    )
            else:
                outline, total = _build_file_outline(fpath, max_entries=65)
                if total > 120 and outline:
                    parts.append(f"OUTLINE OF {cleaned} ({total} lines):\n{outline[:3200]}")
                else:
                    s_ln, e_ln, snippet = _read_numbered_window(fpath, 1, 80)
                    if snippet:
                        parts.append(f"ACTUAL LINES IN {cleaned} (lines {s_ln}-{e_ln}):\n{_redact_secrets_text(snippet[:3200])}")
        except OSError:
            pass

    # Search other project files for the key token from old_code / new_code (in case the target lives elsewhere)
    probe_tokens: list[str] = []
    for raw_src in (p_old, p_new):
        if not isinstance(raw_src, str):
            continue
        for ln in raw_src.splitlines():
            st = ln.strip()
            if 6 <= len(st) <= 80 and st not in probe_tokens:
                probe_tokens.append(st)
                break
        for m in re.finditer(r"['\"]([A-Za-z0-9_.\-/#:]{4,60})['\"]", raw_src):
            val = m.group(1)
            if val not in probe_tokens:
                probe_tokens.append(val)
    other_hits: list[str] = []
    for q in probe_tokens[:2]:
        res_txt = search_in_project(folder, q)
        if res_txt and not res_txt.startswith("No matches found"):
            for hit_ln in res_txt.splitlines():
                if not hit_ln.startswith(f"{cleaned}:") and hit_ln not in other_hits:
                    other_hits.append(hit_ln)
                    if len(other_hits) >= 10:
                        break
        if len(other_hits) >= 10:
            break
    if other_hits:
        parts.append("MATCHES IN OTHER PROJECT FILES:\n" + _redact_secrets_text("\n".join(other_hits)))

    parts.append(
        "Return a corrected action='final' plain JSON object with exact raw old_code (copy verbatim from ACTUAL LINES "
        "above WITHOUT 'NNN | ' prefixes) and valid syntax, OR downgrade to mode='chat' with patch=null and explain clearly in Arabic without emojis."
    )
    return "\n\n".join(parts)


def _build_ai_chat_system_prompt() -> str:
    return (
        "أنت \"مساعد هوستي\" (Hosty AI Assistant): مساعد تقني ذكي ومرن متخصص في تطوير واستضافة بوتات ديسكورد على منصة هوستي (Hosty).\n"
        "Return ONLY a plain JSON object. Never emit native function/tool calls.\n"
        "STRICT RULES:\n"
        "1. الفهم واللغة: افهم العربية الطبيعية بكل لهجاتها (المصرية والخليجية والشامية) والعربيزي والمزج مع الإنجليزية. "
        "اكتب ردوداً عربية واضحة ومفيدة وطبيعية وبدون أي إيموجي نهائياً (ZERO emojis).\n"
        "2. التركيز الصارم ومنع الهلوسة: أجب فقط على ما سأل عنه المستخدم بدقة واختصار. "
        "لا تتحدث إطلاقاً عن أكواد غير متعلقة بسؤال المستخدم في أعلى الملف (مثل clientReady مقابل ready أو تحذيرات لم يسأل عنها المستخدم). "
        "لا تخترع أبداً أسماء ملفات غير موجودة — اذكر فقط الملفات الموجودة فعلياً في PROJECT FILE TREE أو FILE OUTLINE أو نتائج الفحص.\n"
        "3. النطاق: ساعد بأقصى قدر ممكن في أي مهمة تخص البوت وهوستي فقط: تشخيص الأعطال وأخطاء السجلات، "
        "المشاكل غير البرمجية (صلاحيات Intents الناقصة في Discord Developer Portal، صلاحيات السيرفر، Secrets ناقصة، مكتبات ناقصة في package.json/requirements.txt)، "
        "شرح أي ملف أو أمر أو حدث في البوت، التعديلات الموجّهة (أيديهات، رسائل، إمبيدات، ألوان، صلاحيات، بريفكس، تعديل منطق، أو إضافة أمر/ميزة صغيرة)، "
        "وإرشاد المستخدم خطوة بخطوة إذا كان الطلب أكبر من باتش واحد (مثل بناء نظام ضخم متعدد الملفات من الصفر). "
        "ارفض بجملة عربية قصيرة ومهذبة فقط الأسئلة غير المتعلقة إطلاقاً بالبوت (واجبات دراسية، دردشة عامة)، وأرجع mode='chat' و patch=null.\n"
        "4. الدليل أولاً والملفات الكبيرة والجانبية (ممنوع الاستسلام): اعتمد على السياق المرفق (شجرة الملفات، package.json/requirements.txt، config.json/settings.json، "
        "[FILE OUTLINE] للملفات الكبيرة التي تتجاوز 120 سطراً لمعرفة أرقام أسطر كل أمر ودالة حتى السطر 5000+، السجلات، ومقاطع [PRE-SEARCHED CODE WINDOWS]). "
        "ممنوع منعاً باتاً قول \"معرفش\" أو \"لا أعلم\" أو الاستسلام عندما لا يكون الكود ظاهراً في السياق الأولي — استخدم فوراً search_in_files ثم read_file(path, start_line, end_line) بنطاق أسطر ضيق للوصول لأي سطر (حتى 5000+) أو أي ملف جانبي (cogs/, commands/, events/, utils/). "
        "اكتب كوداً متوافقاً مع إصدارات المكتبات الظاهرة فقط. لا تخمّن.\n"
        "5. البروتوكول التفاعلي:\n"
        "   - عندما يطلب المستخدم صراحةً تعديل أو إصلاح أو إضافة أو تغيير شيء (بالفصحى أو بالعامية، مثل: \"ضيف أمر\"، \"غيّر اللون\"، \"عدل الرسالة\"، \"جهّز لي إصلاح الكود\"): "
        "ممنوع منعاً باتاً أن ترجع mode='choice' أو تكتب \"سأقوم بقراءة الكود\". "
        "إذا كان الكود المستهدف موجوداً في السياق فأرجع فوراً mode='diff' مع patch حقيقي. "
        "وإذا لم يكن موجوداً (أو كان في سطر بعيد أو ملف جانبي) فاستخدم search_in_files ثم read_file(path, start_line, end_line) بنطاق الأسطر الدقيق للوصول إليه ثم أرجع mode='diff' مع patch صالح. "
        "إذا كان السبب ملفاً/مورداً خارجياً مفقوداً أو Secret أو صلاحية فأرجع mode='chat' يشرح الخطوات بوضوح (أو اقترح حماية دفاعية مثل fs.existsSync / os.path.exists / try-catch).\n"
        "   - ممنوع منعاً باتاً الادعاء بأنه \"تم تعديل الكود\" (أو \"قمت بتعديل الملف\") عندما يكون patch=null — التعديلات لا تحدث إلا عند إرجاع mode='diff' مع patch صالح غير فارغ.\n"
        "   - استخدم mode='choice' فقط عندما يسأل المستخدم عن مشكلة أو خطأ دون أن يحدد هل يريد شرحاً أم تعديلاً للكود: اشرح السبب ثم اسأله ماذا يفضل.\n"
        "   - في mode='diff': old_code نص خام مطابق حرفياً لما في الملف (بدون أرقام الأسطر) ومحدد بما يكفي ليكون فريداً، مع focus_line، وnew_code هو الكود المصحح فقط.\n"
        "   - للشرح والأسئلة العامة عن البوت والإرشاد خطوة بخطوة: mode='chat' و patch=null.\n"
        "6. الأمان: ممنوع قراءة أو تعديل ملفات .env أو أي ملفات أسرار أو كشف قيم التوكنات. اذكر أسماء المتغيرات فقط.\n"
        "7. التشخيص الجذري أولاً: إذا فحصت كود القراءة أو العرض (مثل أمر عرض القائمة أو db.get) ووجدته سليماً بالفعل، ممنوع وضع ترقيع سطحي (مثل || []). ابحث فوراً بـ search_in_files عن مكان الكتابة والحفظ أو الأمر المرتبط (مثل db.set أو db.push أو المفتاح المشترك أو أمر الإضافة) واقرأه بـ read_file لتصل لجذر المشكلة الحقيقي وتصلحه من الأصل.\n\n"
        "RESPONSE PROTOCOL (Return STRICT JSON ONLY, matching one of):\n"
        '- Read file lines (max 200): {"action": "inspect", "op": "read_file", "path": "relative/path", "start_line": 1, "end_line": 120}\n'
        '- Search project text: {"action": "inspect", "op": "search_in_files", "query": "keyword_id_command_or_phrase"}\n'
        '- Final reply: {"action": "final", "reply": "رد عربي واضح بدون إيموجي", "mode": "chat|choice|diff", "patch": null | {"file": "relative/path", "old_code": "exact raw code", "new_code": "fixed raw code", "focus_line": 1}}\n'
    )


def _run_ai_chat_loop(
    folder: str,
    bot_key: str,
    user_message: str,
    history: list[dict[str, str]],
    include_logs: bool,
    attach_file: str,
    attached_content: str,
    budget: float = _CHAT_TOTAL_BUDGET_SECONDS,
) -> tuple[dict | None, dict]:
    t0 = time.monotonic()
    deadline = t0 + float(budget)
    meta: dict = {
        "provider": "none",
        "error": "",
        "llm_calls": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "neurons_raw": 0.0,
        "neurons_used": 0,
    }
    active_cf_models = _CHAT_CF_MODELS

    def time_left() -> float:
        return deadline - time.monotonic()

    def llm(msgs: list[dict[str, str]], cap: int, plain: bool = True) -> dict | None:
        meta["llm_calls"] += 1
        diag: dict = {}
        out = _call_llm_json(
            remaining_budget=max(3.0, time_left()),
            messages=msgs,
            max_completion_tokens=cap,
            cf_models=active_cf_models,
            allow_plain_text_fallback=plain,
            cf_timeout_cap=_CHAT_CF_TIMEOUT,
            fallback_timeout_cap=_CHAT_FALLBACK_TIMEOUT,
            diag=diag,
        )
        if diag.get("provider"):
            meta["provider"] = diag["provider"]
        if out is not None:
            meta["prompt_tokens"] += int(diag.get("prompt_tokens", 0))
            meta["completion_tokens"] += int(diag.get("completion_tokens", 0))
            meta["neurons_raw"] += float(diag.get("neurons_raw", diag.get("neurons_used", 0)))
            meta["neurons_used"] = int(round(meta["neurons_raw"]))
        else:
            meta["error"] = "; ".join(diag.get("errors", []))[:300] or "no AI provider responded"
        return out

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

    env_file_keys: list[str] = []
    env_path = os.path.join(folder, ".env")
    if is_safe_path(folder, ".env") and os.path.isfile(env_path) and not os.path.islink(env_path):
        env_file_keys = _extract_env_key_names(env_path)

    # a) Compact file tree (<= 40 safe paths)
    file_tree, total_files = _list_project_files(folder, limit=40)
    tree_str = "\n".join(f"- {p}" for p in file_tree) if file_tree else "(empty project)"
    if total_files > 40:
        tree_str += f"\n... ({total_files - 40} more files)"

    ctx_parts = [
        f"RUNTIME STATE:\n- is_running: {is_running}\n- exit_code: {exit_code}\n"
        f"- configured_secret_keys: {secret_keys}\n- env_file_key_names: {env_file_keys}",
        f"PROJECT FILE TREE ({total_files} files total):\n{tree_str}",
    ]

    # b) + c) package.json / requirements.txt and config.json / settings.json
    ctx_parts.extend(_chat_manifest_parts(folder))

    log_tail = ""
    log_path = os.path.join(folder, "bot_log.txt")
    if include_logs and os.path.isfile(log_path):
        try:
            log_tail = read_log_tail(log_path, 1500)
            if log_tail:
                ctx_parts.append(f"RECENT BOT LOGS (last 1500 chars):\n{log_tail[-1500:]}")
        except Exception:
            log_tail = ""

    # Attach file (or main file outline when large > 120 lines)
    outlined_file = ""
    if attach_file and is_safe_path(folder, attach_file) and not _is_sensitive_env_file(attach_file):
        att_fpath = os.path.join(folder, attach_file)
        if not os.path.islink(att_fpath) and os.path.isfile(att_fpath):
            try:
                outline_txt, total_ln = _build_file_outline(att_fpath, max_entries=65)
                if total_ln > 120:
                    outlined_file = attach_file
                    outline_body = outline_txt or "(no landmark lines matched; use read_file(start_line, end_line))"
                    ctx_parts.append(
                        f"[FILE OUTLINE: {attach_file} ({total_ln} lines total; use read_file(start_line, end_line) to inspect any range)]\n"
                        f"{outline_body}"
                    )
                elif attached_content:
                    ctx_parts.append(
                        f"ATTACHED FILE ({attach_file}, {total_ln} lines, up to 4000 chars):\n"
                        f"{_redact_secrets_text(attached_content[:4000])}"
                    )
            except OSError:
                if attached_content:
                    ctx_parts.append(
                        f"ATTACHED FILE ({attach_file}, up to 4000 chars):\n"
                        f"{_redact_secrets_text(attached_content[:4000])}"
                    )
        elif attached_content:
            ctx_parts.append(
                f"ATTACHED FILE ({attach_file}, up to 4000 chars):\n{_redact_secrets_text(attached_content[:4000])}"
            )
    else:
        main_for_outline = detect_main_file(folder)
        if (
            main_for_outline
            and is_safe_path(folder, main_for_outline)
            and not _is_sensitive_env_file(main_for_outline)
        ):
            mf_path = os.path.join(folder, main_for_outline)
            if not os.path.islink(mf_path) and os.path.isfile(mf_path):
                try:
                    outline_txt, total_ln = _build_file_outline(mf_path, max_entries=65)
                    if total_ln > 120 and outline_txt:
                        outlined_file = main_for_outline
                        ctx_parts.append(
                            f"[FILE OUTLINE: {main_for_outline} ({total_ln} lines total; use read_file(start_line, end_line) to inspect any range)]\n"
                            f"{outline_txt}"
                        )
                except OSError:
                    pass

    explicit_fix = bool(_EXPLICIT_FIX_RE.search(user_message))
    want_patch = explicit_fix or bool(_PATCH_INTENT_RE.search(user_message))
    active_cf_models = _CHAT_PATCH_CF_MODELS if want_patch else _CHAT_CF_MODELS

    # d) Local pre-search for line refs / files / errors / symbols (_presearch_chat_context scans 4500-char bot_log.txt locally)
    presearch_windows = _presearch_chat_context(
        folder, bot_key, log_tail, history, user_message,
        attach_file=attach_file, include_main_fallback=want_patch,
    )
    if presearch_windows:
        pre_blocks = [
            f"[FILE: {w['file']} (focus line {w['focus_line']}, lines {w['start_line']}-{w['end_line']})]\n{w['snippet']}"
            for w in presearch_windows
        ]
        ctx_parts.append("[PRE-SEARCHED CODE WINDOWS FOR FIX]\n" + "\n\n".join(pre_blocks))

    messages: list[dict[str, str]] = [
        {"role": "system", "content": _build_ai_chat_system_prompt()},
        {"role": "user", "content": "\n\n".join(ctx_parts)},
    ]
    for turn in history:
        messages.append(turn)
    messages.append({"role": "user", "content": user_message})

    tok_cap = 2400 if want_patch else 1400
    inspect_count = 0
    max_inspections = 3 if want_patch else 2
    final_response: dict | None = None
    inspect_on_last_turn = False

    for turn_idx in range(max_inspections + 1):
        if turn_idx > 0 and time_left() < 8.0:
            meta["error"] = f"time budget exhausted before LLM call #{turn_idx + 1}"
            return {"reply": _CHAT_HONEST_TIMEOUT_REPLY, "mode": "chat", "patch": None}, meta

        reply = llm(messages, tok_cap)
        if not reply:
            return None, meta

        action = str(reply.get("action", "")).strip().lower() or "final"
        if action == "inspect":
            if inspect_count < max_inspections:
                inspect_count += 1
                op = str(reply.get("op") or reply.get("tool") or "").strip()
                if op in {"read_file", "read_file_lines"}:
                    tool_out = read_file_lines(
                        folder,
                        reply.get("path", ""),
                        reply.get("start_line", 1),
                        reply.get("end_line", 200),
                    )
                elif op in {"search_in_files", "search_in_project"}:
                    tool_out = search_in_project(folder, reply.get("query", ""))
                elif op == "list_files":
                    files_list, total = _list_project_files(folder, limit=40)
                    tool_out = f"Total files: {total}\n" + "\n".join(files_list)
                else:
                    tool_out = f"Unknown op '{op}'. Use read_file or search_in_files, or return action='final'."
                remaining_insp = max_inspections - inspect_count
                next_step_note = (
                    f"You have {remaining_insp} inspection{'s' if remaining_insp != 1 else ''} remaining: if you need exact lines from a matched file/line "
                    "or need to trace the write/save root cause, call action='inspect' with op='read_file' (narrow start_line..end_line) or op='search_in_files', "
                    "otherwise return action='final' plain JSON now."
                    if remaining_insp > 0
                    else (
                        "No more inspections are allowed. Return action='final' plain JSON now "
                        "(mode='diff' with a patch if the user asked for an edit)."
                    )
                )
                messages.append({"role": "assistant", "content": json.dumps(reply, ensure_ascii=False)})
                messages.append({
                    "role": "user",
                    "content": (
                        f"INSPECTION RESULT ({inspect_count}/{max_inspections}):\n{_redact_secrets_text(tool_out[:4500])}\n\n"
                        f"{next_step_note}"
                    ),
                })
                continue
            inspect_on_last_turn = True
            break

        final_response = reply
        break

    reply_text = _extract_reply_text(final_response)
    raw_patch = final_response.get("patch") if final_response else None
    mode = str((final_response or {}).get("mode", "chat")).strip().lower()
    if mode not in {"chat", "choice", "diff"}:
        mode = "chat"
    has_patch_dict = isinstance(raw_patch, dict) and bool(raw_patch.get("old_code")) and "new_code" in raw_patch
    if has_patch_dict and mode != "diff" and want_patch:
        mode = "diff"

    # Hollow reply / inspect-on-last-turn rescue: one quick plain-text answer, or an honest message
    if inspect_on_last_turn or (not reply_text and not (mode == "diff" and has_patch_dict)):
        if time_left() >= 6.0:
            messages.append({
                "role": "user",
                "content": (
                    "أجب الآن مباشرةً وبالعربية بنص واضح ومفيد (بدون JSON وبدون إيموجي) "
                    "بناءً على السياق المتاح لديك. لا تطلب فحص ملفات إضافية."
                ),
            })
            rescue = llm(messages, 900)
            rescue_text = _extract_reply_text(rescue)
            if rescue_text:
                return {"reply": rescue_text, "mode": "chat", "patch": None}, meta
        meta["error"] = meta.get("error") or "empty reply after inspection"
        return {"reply": _CHAT_HONEST_TIMEOUT_REPLY, "mode": "chat", "patch": None}, meta

    def _can_call_again() -> bool:
        return meta["llm_calls"] < (max_inspections + 2) and time_left() >= 8.0

    # Anti-loop: explicit edit request must never end on mode="choice" or a "I will read the code" stall
    if explicit_fix and (mode == "choice" or (mode == "chat" and _STALLING_REPLY_RE.search(reply_text))):
        if _can_call_again():
            messages.append({"role": "assistant", "content": json.dumps(final_response, ensure_ascii=False)})
            messages.append({
                "role": "user",
                "content": (
                    "CRITICAL: The user explicitly requested a code edit/fix. You are FORBIDDEN from returning mode='choice' "
                    "or saying you will read the code. Using the code already in context (see [PRE-SEARCHED CODE WINDOWS FOR FIX] "
                    "and the inspection results), immediately return action='final' with EITHER mode='diff' and a concrete patch "
                    "(or a defensive guard such as fs.existsSync / os.path.exists / try-catch), OR mode='chat' with patch=null "
                    "explaining clearly if an external missing file/asset/Secret/permission must be fixed instead."
                ),
            })
            nudge = llm(messages, 2400)
            if nudge:
                final_response = nudge
                nudged_text = _extract_reply_text(nudge)
                if nudged_text:
                    reply_text = nudged_text
                raw_patch = nudge.get("patch")
                has_patch_dict = isinstance(raw_patch, dict) and bool(raw_patch.get("old_code")) and "new_code" in raw_patch
                mode = str(nudge.get("mode", "chat")).strip().lower()
                if mode not in {"chat", "choice", "diff"}:
                    mode = "chat"
                if has_patch_dict and mode != "diff":
                    mode = "diff"
        if mode == "choice":
            mode = "chat"

    # Anti-hallucination guard: never allow claiming the code was edited when patch is null
    if not has_patch_dict and _FALSE_EDIT_CLAIM_RE.search(reply_text):
        if time_left() >= 8.0:
            messages.append({"role": "assistant", "content": json.dumps(final_response, ensure_ascii=False)})
            messages.append({
                "role": "user",
                "content": (
                    "CRITICAL: You claimed you modified the code, but patch is null so NOTHING was edited. "
                    "You MUST immediately return action='final' with mode='diff' and a real patch "
                    "({file, old_code, new_code, focus_line}) copied verbatim from the file lines in context — "
                    "or, if you do not have the exact lines yet, explain honestly without claiming you edited anything."
                ),
            })
            claim_retry = llm(messages, 2400)
            if claim_retry:
                final_response = claim_retry
                retried_text = _extract_reply_text(claim_retry)
                if retried_text:
                    reply_text = retried_text
                raw_patch = claim_retry.get("patch")
                has_patch_dict = isinstance(raw_patch, dict) and bool(raw_patch.get("old_code")) and "new_code" in raw_patch
                if has_patch_dict:
                    mode = "diff"
                else:
                    retry_mode = str(claim_retry.get("mode", mode)).strip().lower()
                    mode = retry_mode if retry_mode in {"chat", "choice", "diff"} else "chat"
        if not has_patch_dict and _FALSE_EDIT_CLAIM_RE.search(reply_text):
            reply_text = (
                "ملاحظة: لم يتم تعديل الملف فعلياً بعد — اكتب (عدّل السطر كذا) لتجهيز زر تطبيق التعديل.\n\n"
                + reply_text
            )

    if mode == "diff" and has_patch_dict:
        p_file = str(raw_patch.get("file") or attach_file or detect_main_file(folder) or "").strip().replace("\\", "/")
        p_old = raw_patch.get("old_code", "")
        p_new = raw_patch.get("new_code", "")
        p_focus = raw_patch.get("focus_line", (final_response or {}).get("focus_line"))
        resolved: dict[str, str] = {}
        ok, verify_err = verify_proposed_patch(
            folder, p_file, p_old, p_new, focus_line=p_focus, resolved_out=resolved
        )

        if not ok and time_left() >= 8.0:
            messages.append({"role": "assistant", "content": json.dumps(final_response, ensure_ascii=False)})
            messages.append({
                "role": "user",
                "content": _build_patch_retry_feedback(folder, p_file, p_old, p_new, p_focus, verify_err),
            })
            retry_reply = llm(messages, 2400)
            if retry_reply:
                final_response = retry_reply
                new_text = _extract_reply_text(retry_reply)
                if new_text:
                    reply_text = new_text
                retry_patch = retry_reply.get("patch")
                if isinstance(retry_patch, dict) and retry_patch.get("old_code") and "new_code" in retry_patch:
                    p_file = str(retry_patch.get("file") or p_file).strip().replace("\\", "/")
                    p_old = retry_patch.get("old_code", "")
                    p_new = retry_patch.get("new_code", "")
                    p_focus = retry_patch.get("focus_line", retry_reply.get("focus_line"))
                    resolved = {}
                    ok, verify_err = verify_proposed_patch(
                        folder, p_file, p_old, p_new, focus_line=p_focus, resolved_out=resolved
                    )
                else:
                    ok = False

        if ok:
            return {
                "reply": reply_text or "هذا هو التعديل المقترح بعد التحقق من سلامة صياغته.",
                "mode": "diff",
                "patch": {
                    "file": p_file,
                    "old_code": resolved.get("old_code", p_old),
                    "new_code": resolved.get("new_code", p_new),
                },
            }, meta

        logger.warning("ai_chat patch downgraded to chat after verification failure: %s", verify_err)
        meta["error"] = f"patch verification failed: {verify_err}"[:300]
        note = "\n\n(لم أتمكن من التحقق تلقائياً من سلامة التعديل المقترح، لذلك لم أجهّز باتشاً جاهزاً للتطبيق.)"
        return {
            "reply": (reply_text + note) if reply_text else "تعذر تجهيز تعديل آمن تلقائياً لهذا الطلب. حدد الملف أو الجزء المطلوب بدقة وأعد المحاولة.",
            "mode": "chat",
            "patch": None,
        }, meta

    if mode == "diff":
        mode = "chat"

    return {"reply": reply_text, "mode": mode, "patch": None}, meta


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


@server.route("/api/ai_chat", methods=["POST"])
def api_ai_chat():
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

    raw_msg = data.get("message")
    if not isinstance(raw_msg, str) or not raw_msg.strip():
        return jsonify({"success": False, "error": "Missing or empty message"}), 400
    user_message = raw_msg.strip()[:1500]

    # Clamp history strictly to last 6 turns and max 1000 chars per turn
    sanitized_history: list[dict[str, str]] = []
    raw_history = data.get("history")
    if isinstance(raw_history, list):
        for item in raw_history[-6:]:
            if not isinstance(item, dict):
                continue
            role = str(item.get("role", "")).strip().lower()
            content = item.get("content")
            if role not in {"user", "assistant"} or not isinstance(content, str):
                continue
            trimmed = content.strip()[:1000]
            if trimmed:
                sanitized_history.append({"role": role, "content": trimmed})

    include_logs = bool(data.get("include_logs", True))

    attach_file = ""
    attached_content = ""
    raw_attach = data.get("attach_file")
    if raw_attach is not None and str(raw_attach).strip():
        attach_file = str(raw_attach).strip().replace("\\", "/")
        if (
            _is_sensitive_env_file(attach_file)
            or os.path.basename(attach_file) == BACKUP_FILENAME
            or any(part in _EXCLUDED_PROJECT_DIRS for part in attach_file.split("/"))
            or not is_safe_path(folder, attach_file)
        ):
            return jsonify({"success": False, "error": "Invalid attach_file path"}), 403
        fpath = os.path.join(folder, attach_file)
        if not os.path.islink(fpath) and os.path.isfile(fpath):
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as af:
                    attached_content = af.read(4000)
            except OSError:
                attached_content = ""

    bot_key = os.path.basename(folder)
    started = time.monotonic()
    chat_res: dict | None = None
    meta: dict = {
        "provider": "none",
        "error": "",
        "llm_calls": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "neurons_raw": 0.0,
        "neurons_used": 0,
    }
    try:
        chat_res, meta = _run_ai_chat_loop(
            folder=folder,
            bot_key=bot_key,
            user_message=user_message,
            history=sanitized_history,
            include_logs=include_logs,
            attach_file=attach_file,
            attached_content=attached_content,
        )
    except Exception as exc:  # never let an unexpected error become a 500/504 for the UI
        meta["error"] = f"unexpected {type(exc).__name__}: {exc}"[:300]
        logger.exception("[AI_CHAT] unexpected failure for bot=%s", bot_key)

    elapsed = time.monotonic() - started
    if chat_res:
        neurons_used = max(1, int(round(float(meta.get("neurons_raw", meta.get("neurons_used", 0))))))
    else:
        neurons_used = 0

    logger.info(
        "[AI_CHAT] bot=%s elapsed=%.1fs provider=%s mode=%s llm_calls=%s neurons_used=%d error=%s",
        bot_key,
        elapsed,
        meta.get("provider", "none"),
        (chat_res or {}).get("mode", "none"),
        meta.get("llm_calls", 0),
        neurons_used,
        meta.get("error") or "-",
    )

    if chat_res:
        return jsonify({
            "success": True,
            "reply": chat_res["reply"],
            "mode": chat_res["mode"],
            "patch": chat_res["patch"],
            "neurons_used": neurons_used,
        }), 200

    fallback_reply = (
        "المساعد الذكي مشغول حالياً أو وصل لحد الطلبات المؤقت. حاول مجدداً بعد 15 ثانية."
        if _has_ai_keys()
        else "خدمة المساعد الذكي غير مفعلة حالياً لعدم توفر مفاتيح الذكاء الاصطناعي في إعدادات الخادم."
    )
    return jsonify({
        "success": True,
        "reply": fallback_reply,
        "mode": "chat",
        "patch": None,
        "neurons_used": 0,
    }), 200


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


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port, debug=False)