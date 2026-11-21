import os
import re
import json
import time
import shutil
import zipfile
import subprocess
import threading
import requests
import psutil
from flask import Flask, request, jsonify

app = Flask(__name__)

# ==============================================================================
# CONFIGURATION
# ==============================================================================
MASTER_SECRET = os.getenv("MASTER_SECRET", "hosty_secret_test_123")
BOTS_DIR = os.path.abspath(os.getenv("BOTS_DIR", "bots_storage"))
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "").strip()
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
ENABLE_DISCORD_PROXY = os.getenv("ENABLE_DISCORD_PROXY", "false").lower() == "true"
PROXY_HOST = os.getenv("PROXY_HOST", "proxy.hosty.qzz.io")

os.makedirs(BOTS_DIR, exist_ok=True)

RUNNING_PROCS = {}   # bot_name -> subprocess.Popen
BOT_SECRETS = {}     # bot_name -> dict of secrets
PROCS_LOCK = threading.Lock()


# ==============================================================================
# SECURITY & PATH HELPERS
# ==============================================================================
def is_authorized() -> bool:
    return request.headers.get("Authorization", "") == MASTER_SECRET


def get_bot_dir(bot_name: str) -> str:
    safe_name = re.sub(r"[^a-zA-Z0-9_\-\.]", "_", os.path.basename(bot_name.strip()))
    return os.path.join(BOTS_DIR, safe_name)


def is_safe_path(base_dir: str, rel_path: str) -> bool:
    if not rel_path:
        return False
    base_abs = os.path.abspath(base_dir)
    target_abs = os.path.abspath(os.path.join(base_abs, rel_path))
    try:
        return os.path.commonpath([base_abs, target_abs]) == base_abs
    except ValueError:
        return False


def get_folder_size_mb(folder: str) -> float:
    total = 0
    if not os.path.exists(folder):
        return 0.0
    for root, _, files in os.walk(folder):
        if "node_modules" in root or "__pycache__" in root:
            continue
        for f in files:
            fp = os.path.join(root, f)
            try:
                if not os.path.islink(fp):
                    total += os.path.getsize(fp)
            except Exception:
                pass
    return round(total / (1024 * 1024), 2)


def detect_main_file(folder: str):
    candidates = [
        "main.py", "bot.py", "app.py",
        "index.js", "bot.js", "main.js", "server.js", "app.js"
    ]
    for name in candidates:
        if os.path.exists(os.path.join(folder, name)):
            return name
    for fname in sorted(os.listdir(folder)):
        if fname.endswith((".py", ".js")) and not fname.startswith((".", "hosty_", "sitecustomize")):
            return fname
    return None


def stop_bot_process(bot_name: str):
    with PROCS_LOCK:
        proc = RUNNING_PROCS.pop(bot_name, None)
    if proc and proc.poll() is None:
        try:
            parent = psutil.Process(proc.pid)
            for child in parent.children(recursive=True):
                try:
                    child.terminate()
                except Exception:
                    pass
            parent.terminate()
            parent.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def install_extra_dependencies(folder: str, log_path: str):
    req_txt = os.path.join(folder, "requirements.txt")
    pkg_json = os.path.join(folder, "package.json")
    with open(log_path, "a", encoding="utf-8") as lf:
        if os.path.exists(req_txt):
            lf.write("[Hosty V2] Checking requirements.txt...\n")
            lf.flush()
            subprocess.run(
                ["pip", "install", "--no-cache-dir", "-q", "-r", "requirements.txt"],
                cwd=folder, stdout=lf, stderr=subprocess.STDOUT, timeout=180
            )
        if os.path.exists(pkg_json) and not os.path.exists(os.path.join(folder, "node_modules")):
            lf.write("[Hosty V2] Checking package.json...\n")
            lf.flush()
            subprocess.run(
                ["npm", "install", "--omit=dev", "--no-audit", "--no-fund"],
                cwd=folder, stdout=lf, stderr=subprocess.STDOUT, timeout=180
            )


def launch_bot(bot_name: str, secrets_dict: dict | None = None):
    folder = get_bot_dir(bot_name)
    if not os.path.exists(folder):
        return False, "Bot folder not found"

    if secrets_dict is not None:
        BOT_SECRETS[bot_name] = secrets_dict
    else:
        secrets_dict = BOT_SECRETS.get(bot_name, {})

    stop_bot_process(bot_name)
    main_file = detect_main_file(folder)
    if not main_file:
        return False, "No main .py or .js file found"

    log_path = os.path.join(folder, "bot_log.txt")

    def runner():
        with open(log_path, "w", encoding="utf-8") as lf:
            lf.write(f"[Hosty V2] Starting {bot_name} ({main_file})...\n")
        try:
            install_extra_dependencies(folder, log_path)
        except Exception as exc:
            with open(log_path, "a", encoding="utf-8") as lf:
                lf.write(f"[Hosty V2] Dependency warning: {exc}\n")

        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env["NO_COLOR"] = "1"
        env["NODE_PATH"] = "/usr/local/lib/node_modules:/app/node_modules"
        for k, v in (secrets_dict or {}).items():
            env[str(k)] = str(v)

        cmd = ["node", main_file] if main_file.endswith(".js") else ["python3", "-u", main_file]

        with open(log_path, "a", encoding="utf-8") as lf:
            try:
                proc = subprocess.Popen(
                    cmd, cwd=folder, stdout=lf, stderr=subprocess.STDOUT, env=env
                )
                with PROCS_LOCK:
                    RUNNING_PROCS[bot_name] = proc
                proc.wait()
                lf.write(f"\n[Hosty V2] Process exited with code {proc.returncode}\n")
            except Exception as exc:
                lf.write(f"\n[Hosty V2] Failed to start: {exc}\n")

    threading.Thread(target=runner, daemon=True).start()
    return True, main_file


# ==============================================================================
# CORE WORKER ENDPOINTS
# ==============================================================================
@app.route("/")
@app.route("/ping")
def health():
    return jsonify({"status": "ok", "active_bots": len(RUNNING_PROCS)}), 200


@app.route("/api/upload", methods=["POST"])
def api_upload():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    bot_name = request.form.get("bot_name", "").strip()
    uploaded = request.files.get("file")
    if not bot_name or not uploaded:
        return jsonify({"error": "Missing bot_name or file"}), 400

    stop_bot_process(bot_name)
    folder = get_bot_dir(bot_name)
    if os.path.exists(folder):
        shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder, exist_ok=True)

    zip_path = os.path.join(folder, "_upload.zip")
    uploaded.save(zip_path)

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            abs_folder = os.path.abspath(folder)
            for member in zf.namelist():
                if "node_modules/" in member or "__MACOSX/" in member or "__pycache__/" in member:
                    continue
                target = os.path.abspath(os.path.join(abs_folder, member))
                if os.path.commonpath([abs_folder, target]) == abs_folder:
                    zf.extract(member, folder)
    except Exception as exc:
        return jsonify({"error": f"Zip extract error: {exc}"}), 400
    finally:
        if os.path.exists(zip_path):
            os.remove(zip_path)

    items = os.listdir(folder)
    if len(items) == 1 and os.path.isdir(os.path.join(folder, items[0])):
        nested = os.path.join(folder, items[0])
        for item in os.listdir(nested):
            shutil.move(os.path.join(nested, item), folder)
        shutil.rmtree(nested, ignore_errors=True)

    return jsonify({"success": True}), 200


@app.route("/api/start", methods=["POST"])
def api_start():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    bot_name = request.form.get("bot_name", "").strip()
    raw_secrets = request.form.get("secrets")
    if not bot_name:
        return jsonify({"error": "Missing bot_name"}), 400

    parsed_secrets = None
    if raw_secrets is not None:
        try:
            parsed_secrets = json.loads(raw_secrets)
        except Exception:
            parsed_secrets = {}

    ok, info = launch_bot(bot_name, parsed_secrets)
    if not ok:
        return jsonify({"error": info}), 400
    return jsonify({"success": True, "main_file": info}), 200


@app.route("/api/stop", methods=["POST"])
def api_stop():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401
    bot_name = request.form.get("bot_name", "").strip()
    if bot_name:
        stop_bot_process(bot_name)
    return jsonify({"success": True}), 200


@app.route("/api/delete", methods=["POST"])
def api_delete():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401
    bot_name = request.form.get("bot_name", "").strip()
    if bot_name:
        stop_bot_process(bot_name)
        BOT_SECRETS.pop(bot_name, None)
        folder = get_bot_dir(bot_name)
        if os.path.exists(folder):
            shutil.rmtree(folder, ignore_errors=True)
    return jsonify({"success": True}), 200


@app.route("/api/file_action", methods=["POST"])
def api_file_action():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    if request.is_json:
        data = request.get_json(silent=True) or {}
        bot_name = data.get("bot_name", "").strip()
        action = data.get("action", "")
        filename = data.get("filename", "")
        folder = get_bot_dir(bot_name)
        os.makedirs(folder, exist_ok=True)

        if action == "save":
            if not is_safe_path(folder, filename):
                return jsonify({"error": "Invalid path"}), 403
            fpath = os.path.join(folder, filename)
            os.makedirs(os.path.dirname(fpath), exist_ok=True)
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(data.get("content", ""))
        elif action == "create":
            if not is_safe_path(folder, filename):
                return jsonify({"error": "Invalid path"}), 403
            fpath = os.path.join(folder, filename)
            os.makedirs(os.path.dirname(fpath), exist_ok=True)
            open(fpath, "a", encoding="utf-8").close()
        elif action == "delete":
            if not is_safe_path(folder, filename):
                return jsonify({"error": "Invalid path"}), 403
            fpath = os.path.join(folder, filename)
            if os.path.exists(fpath):
                os.remove(fpath)
        elif action == "rename":
            old_n = data.get("old_name", "")
            new_n = data.get("new_name", "")
            if not is_safe_path(folder, old_n) or not is_safe_path(folder, new_n):
                return jsonify({"error": "Invalid path"}), 403
            if os.path.exists(os.path.join(folder, old_n)):
                os.rename(os.path.join(folder, old_n), os.path.join(folder, new_n))
        return jsonify({"success": True}), 200

    bot_name = request.form.get("bot_name", "").strip()
    filename = request.form.get("filename", "").strip()
    uploaded = request.files.get("file")
    folder = get_bot_dir(bot_name)
    if not uploaded or not is_safe_path(folder, filename):
        return jsonify({"error": "Invalid upload"}), 400
    os.makedirs(folder, exist_ok=True)
    uploaded.save(os.path.join(folder, filename))
    return jsonify({"success": True}), 200


@app.route("/api/stats", methods=["GET"])
def api_stats():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    bot_name = request.args.get("bot_name", "").strip()
    folder = get_bot_dir(bot_name)
    disk_mb = get_folder_size_mb(folder)

    ram_mb = 0.0
    cpu_pct = 0.0
    with PROCS_LOCK:
        proc = RUNNING_PROCS.get(bot_name)

    if proc and proc.poll() is None:
        try:
            p = psutil.Process(proc.pid)
            rss = p.memory_info().rss
            cpu = p.cpu_percent(interval=0.05)
            for child in p.children(recursive=True):
                try:
                    rss += child.memory_info().rss
                    cpu += child.cpu_percent(interval=0.05)
                except Exception:
                    pass
            ram_mb = round(rss / (1024 * 1024), 1)
            cpu_pct = round(cpu, 1)
        except Exception:
            pass

    return jsonify({"ram": ram_mb, "cpu": cpu_pct, "disk": disk_mb}), 200


@app.route("/api/logs", methods=["GET"])
def api_logs():
    if not is_authorized():
        return "Unauthorized", 401
    bot_name = request.args.get("bot_name", "").strip()
    log_path = os.path.join(get_bot_dir(bot_name), "bot_log.txt")
    if not os.path.exists(log_path):
        return "Waiting for bot logs...", 200
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()[-20000:], 200
    except Exception:
        return "Unable to read logs.", 200


# ==============================================================================
# AI AUTOFIX ENGINE (/api/autofix & /api/autofix_apply)
# ==============================================================================
def call_llm_for_fix(error_log: str, filename: str, file_content: str):
    prompt = (
        "You are an expert Discord bot debugger (Python & Node.js). "
        "Analyze the error log and source file below. Return STRICT JSON ONLY (no markdown fences) with keys:\n"
        '{"explanation_ar": "شرح واضح ومختصر للسبب والحل بالعربي", '
        '"can_patch": true/false, "old_code": "exact snippet from file", "new_code": "fixed snippet"}\n\n'
        f"FILE ({filename}):\n{file_content[:6000]}\n\nERROR LOG:\n{error_log[-2500:]}"
    )

    # 1. Try Gemini API if GEMINI_API_KEY is configured
    if GEMINI_API_KEY:
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={GEMINI_API_KEY}"
            res = requests.post(
                url,
                json={"contents": [{"parts": [{"text": prompt}]}]},
                timeout=30
            )
            if res.ok:
                text = res.json()["candidates"][0]["content"]["parts"][0]["text"]
                text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.MULTILINE).strip()
                return json.loads(text)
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
                    "temperature": 0.1
                },
                timeout=30
            )
            if res.ok:
                text = res.json()["choices"][0]["message"]["content"]
                text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.MULTILINE).strip()
                return json.loads(text)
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
                    "temperature": 0.1
                },
                timeout=30
            )
            if res.ok:
                text = res.json()["choices"][0]["message"]["content"]
                text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.MULTILINE).strip()
                return json.loads(text)
        except Exception:
            pass

    return None


@app.route("/api/autofix", methods=["POST"])
def api_autofix():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    bot_name = data.get("bot_name", "").strip()
    error_log = data.get("error_log", "")
    folder = get_bot_dir(bot_name)

    if not os.path.exists(folder):
        return jsonify({"success": False, "error": "مجلد البوت غير موجود على السيرفر"}), 404

    if not error_log:
        log_path = os.path.join(folder, "bot_log.txt")
        if os.path.exists(log_path):
            with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                error_log = f.read()[-3000:]

    # Auto-fix 1: Missing Python package (ModuleNotFoundError)
    py_missing = re.search(r"No module named ['\"]([a-zA-Z0-9_\-]+)['\"]", error_log)
    if py_missing:
        pkg = py_missing.group(1)
        pkg_map = {"discord": "discord.py", "cv2": "opencv-python", "PIL": "pillow", "bs4": "beautifulsoup4", "dotenv": "python-dotenv"}
        install_name = pkg_map.get(pkg, pkg)
        try:
            subprocess.run(["pip", "install", "--no-cache-dir", install_name], cwd=folder, timeout=90, check=True)
            launch_bot(bot_name)
            return jsonify({
                "success": True,
                "requires_confirmation": False,
                "fixed": True,
                "message": f"تم اكتشاف مكتبة بايثون ناقصة ({install_name}) وتم تثبيتها وإعادة تشغيل البوت تلقائياً."
            }), 200
        except Exception as exc:
            return jsonify({"success": False, "error": f"فشل تثبيت المكتبة {install_name}: {exc}"}), 500

    # Auto-fix 2: Missing Node.js module (Cannot find module 'xyz')
    js_missing = re.search(r"Cannot find module ['\"](@?[a-zA-Z0-9_\-/]+)['\"]", error_log)
    if js_missing and not js_missing.group(1).startswith("."):
        pkg = js_missing.group(1)
        try:
            subprocess.run(["npm", "install", pkg, "--no-audit", "--no-fund"], cwd=folder, timeout=90, check=True)
            launch_bot(bot_name)
            return jsonify({
                "success": True,
                "requires_confirmation": False,
                "fixed": True,
                "message": f"تم اكتشاف مكتبة Node.js ناقصة ({pkg}) وتم تثبيتها وإعادة تشغيل البوت تلقائياً."
            }), 200
        except Exception as exc:
            return jsonify({"success": False, "error": f"فشل تثبيت الحزمة {pkg}: {exc}"}), 500

    # Auto-fix 3: Common Discord Token / Privileged Intents errors
    if "Improper token has been passed" in error_log or "TokenInvalid" in error_log:
        return jsonify({
            "success": True,
            "requires_confirmation": False,
            "fixed": False,
            "message": "توكن البوت غير صالح أو منتهي الصلاحية. تأكد من تحديث DISCORD_TOKEN في قسم Secrets أو في ملف الإعدادات ثم أعد التشغيل."
        }), 200

    if "PrivilegedIntentsRequired" in error_log or "Used disallowed intents" in error_log:
        return jsonify({
            "success": True,
            "requires_confirmation": False,
            "fixed": False,
            "message": "البوت يطلب Privileged Intents غير مفعّلة. افتح Discord Developer Portal > Bot وفعّل Message Content Intent و Server Members Intent."
        }), 200

    # Auto-fix 4: LLM Code Patch Analysis (Gemini / Groq / OpenAI)
    main_file = detect_main_file(folder)
    if main_file:
        fpath = os.path.join(folder, main_file)
        with open(fpath, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
        ai_res = call_llm_for_fix(error_log, main_file, content)
        if ai_res:
            if ai_res.get("can_patch") and ai_res.get("old_code") and ai_res.get("new_code") and ai_res["old_code"] in content:
                return jsonify({
                    "success": True,
                    "requires_confirmation": True,
                    "fixed": False,
                    "message": ai_res.get("explanation_ar", "تم العثور على تعديل مقترح لإصلاح الخطأ."),
                    "changes": {
                        "file": main_file,
                        "old_code": ai_res["old_code"],
                        "new_code": ai_res["new_code"]
                    }
                }), 200
            return jsonify({
                "success": True,
                "requires_confirmation": False,
                "fixed": False,
                "message": ai_res.get("explanation_ar", "راجع سجل الأخطاء للتفاصيل.")
            }), 200

    return jsonify({
        "success": True,
        "requires_confirmation": False,
        "fixed": False,
        "message": "لم يتم العثور على خطأ مكتبات تلقائي. أضف GEMINI_API_KEY أو GROQ_API_KEY في متغيرات الـ Worker لتفعيل تحليل وتعديل الأكواد بالذكاء الاصطناعي."
    }), 200


@app.route("/api/autofix_apply", methods=["POST"])
def api_autofix_apply():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    bot_name = data.get("bot_name", "").strip()
    filename = data.get("file", "").strip()
    old_code = data.get("old_code", "")
    new_code = data.get("new_code", "")

    folder = get_bot_dir(bot_name)
    if not is_safe_path(folder, filename):
        return jsonify({"success": False, "error": "مسار ملف غير صالح"}), 403

    fpath = os.path.join(folder, filename)
    if not os.path.exists(fpath):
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


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port)
