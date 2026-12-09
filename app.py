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
import requests
import psutil
from flask import Flask, request, jsonify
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
ALLOW_AUTO_INSTALL = os.getenv("ALLOW_AUTO_INSTALL", "false").lower() == "true"
ENABLE_DISCORD_PROXY = os.getenv("ENABLE_DISCORD_PROXY", "false").lower() == "true"
PROXY_HOST = os.getenv("PROXY_HOST", "proxy.hosty.qzz.io")

MAX_UPLOAD_BYTES = 25 * 1024 * 1024           # 25 MB upload limit
MAX_ZIP_FILES = 500                           # Zip bomb file count limit
MAX_ZIP_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB uncompressed limit
MAX_LOG_BYTES = 2 * 1024 * 1024               # 2 MB cap per bot_log.txt
LOG_TAIL_BYTES = 20000                        # 20 KB tail read for /api/logs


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


def launch_bot(bot_name: str, secrets_dict: dict | None = None) -> tuple[bool, str]:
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
        cancel_event = threading.Event()
        BOT_CANCEL_EVENTS[bot_key] = cancel_event

    log_path = os.path.join(folder, "bot_log.txt")
    log_writer = BoundedLogWriter(log_path, max_bytes=MAX_LOG_BYTES)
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
            log_writer.write_text(f"\n[Hosty V2] Process exited with code {rc}\n")
        except Exception as exc:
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


# ==============================================================================
# AI AUTOFIX ENGINE (/api/autofix & /api/autofix_apply)
# ==============================================================================
def _extract_llm_json(raw_text: str) -> dict | None:
    if not raw_text or not isinstance(raw_text, str):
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
            if isinstance(parsed, dict) and ("explanation_ar" in parsed or "can_patch" in parsed):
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


def call_llm_for_fix(error_log: str, filename: str, file_content: str) -> dict | None:
    prompt = (
        "You are an expert Discord bot debugger (Python & Node.js). "
        "Analyze the error log and source file below. Return STRICT JSON ONLY (no markdown fences) with keys:\n"
        '{"explanation_ar": "شرح واضح ومختصر للسبب والحل بالعربي", '
        '"can_patch": true/false, "old_code": "exact snippet from file", "new_code": "fixed snippet"}\n\n'
        f"FILE ({filename}):\n{file_content[:6000]}\n\nERROR LOG:\n{error_log[-2500:]}"
    )

    # 1. Try Gemini API (gemini-2.5-flash) if GEMINI_API_KEY is configured
    if GEMINI_API_KEY:
        try:
            url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
            res = requests.post(
                url,
                headers={"x-goog-api-key": GEMINI_API_KEY, "Content-Type": "application/json"},
                json={"contents": [{"parts": [{"text": prompt}]}]},
                timeout=30,
            )
            if res.ok:
                text = res.json()["candidates"][0]["content"]["parts"][0]["text"]
                parsed = _extract_llm_json(text)
                if parsed:
                    return parsed
        except Exception:
            pass

    # 2. Try Groq API if GROQ_API_KEY is configured
    if GROQ_API_KEY:
        try:
            res = requests.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers={"Authorization": f"Bearer {GROQ_API_KEY}", "Content-Type": "application/json"},
                json={
                    "model": "llama-3.3-70b-versatile",
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.1,
                },
                timeout=30,
            )
            if res.ok:
                text = res.json()["choices"][0]["message"]["content"]
                parsed = _extract_llm_json(text)
                if parsed:
                    return parsed
        except Exception:
            pass

    # 3. Try OpenAI API if OPENAI_API_KEY is configured
    if OPENAI_API_KEY:
        try:
            res = requests.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {OPENAI_API_KEY}", "Content-Type": "application/json"},
                json={
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.1,
                },
                timeout=30,
            )
            if res.ok:
                text = res.json()["choices"][0]["message"]["content"]
                parsed = _extract_llm_json(text)
                if parsed:
                    return parsed
        except Exception:
            pass

    return None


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

    error_log = data.get("error_log", "")
    if not isinstance(error_log, str):
        error_log = ""

    if not error_log:
        log_path = os.path.join(folder, "bot_log.txt")
        if os.path.exists(log_path):
            try:
                error_log = read_log_tail(log_path, 3000)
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

    # Auto-fix 4: LLM Code Patch Analysis (Gemini 2.5 Flash / Groq / OpenAI)
    main_file = detect_main_file(folder)
    if main_file and is_safe_path(folder, main_file):
        fpath = os.path.join(folder, main_file)
        with open(fpath, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
        ai_res = call_llm_for_fix(error_log, main_file, content)
        if ai_res:
            if (
                ai_res.get("can_patch")
                and isinstance(ai_res.get("old_code"), str)
                and isinstance(ai_res.get("new_code"), str)
                and ai_res["old_code"]
                and ai_res["old_code"] in content
            ):
                return jsonify({
                    "success": True,
                    "requires_confirmation": True,
                    "fixed": False,
                    "message": ai_res.get("explanation_ar", "تم العثور على تعديل مقترح لإصلاح الخطأ."),
                    "changes": {
                        "file": main_file,
                        "old_code": ai_res["old_code"],
                        "new_code": ai_res["new_code"],
                    },
                }), 200
            return jsonify({
                "success": True,
                "requires_confirmation": False,
                "fixed": False,
                "message": ai_res.get("explanation_ar", "راجع سجل الأخطاء للتفاصيل."),
            }), 200

    return jsonify({
        "success": True,
        "requires_confirmation": False,
        "fixed": False,
        "message": "لم يتم العثور على خطأ مكتبات تلقائي. أضف GEMINI_API_KEY أو GROQ_API_KEY في متغيرات الـ Worker لتفعيل تحليل وتعديل الأكواد بالذكاء الاصطناعي.",
    }), 200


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

    filename = str(data.get("file", "")).strip()
    old_code = data.get("old_code", "")
    new_code = data.get("new_code", "")
    if not isinstance(old_code, str) or not isinstance(new_code, str) or not old_code:
        return jsonify({"success": False, "error": "Invalid patch payload"}), 400

    if not is_safe_path(folder, filename):
        return jsonify({"success": False, "error": "مسار ملف غير صالح"}), 403

    fpath = os.path.join(folder, filename)
    if not os.path.isfile(fpath):
        return jsonify({"success": False, "error": "الملف غير موجود"}), 404

    with open(fpath, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()

    if old_code not in content:
        return jsonify({"success": False, "error": "تعذر مطابقة الكود القديم داخل الملف"}), 400

    updated = content.replace(old_code, new_code, 1)
    with open(fpath, "w", encoding="utf-8") as f:
        f.write(updated)

    launch_bot(bot_name)
    return jsonify({"success": True, "message": f"تم تحديث {filename} وإعادة تشغيل البوت بنجاح!"}), 200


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
