import base64
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

if sys.platform.startswith("win"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

MASTER_SALT_STR = (os.environ.get("MASTER_SALT") or "").strip()
if not MASTER_SALT_STR:
    raise RuntimeError("CRITICAL ERROR: MASTER_SALT secret is not configured!")
MASTER_SALT = MASTER_SALT_STR.encode("utf-8")
_DEFAULT_QUIET = "1" if os.environ.get("GITHUB_ACTIONS") == "true" else "0"
QUIET_LOGS = str(os.environ.get("QUIET_LOGS", _DEFAULT_QUIET)).strip() == "1"


def _log(msg, verbose=False):
    if verbose and QUIET_LOGS:
        return
    print(msg)


def _get_cipher_key():
    return hashlib.sha256(MASTER_SALT).digest()


def encrypt_data_aes(plain_text):
    return base64.b64encode(_encrypt_bytes_aes(plain_text.encode("utf-8"))).decode("utf-8")


def decrypt_data_aes(enc_b64):
    return _decrypt_bytes_aes(base64.b64decode(enc_b64)).decode("utf-8")


def _encrypt_bytes_aes(raw_bytes):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding

    key = _get_cipher_key()
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(raw_bytes) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    return iv + enc.update(padded) + enc.finalize()


def _decrypt_bytes_aes(enc_bytes):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding

    key = _get_cipher_key()
    iv, ciphertext = enc_bytes[:16], enc_bytes[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    padded = dec.update(ciphertext) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


_ENC_CFG_RAW = (os.environ.get("WORKER_CFG_ENC") or "").strip()
if not _ENC_CFG_RAW:
    raise RuntimeError("CRITICAL ERROR: WORKER_CFG_ENC secret is not configured!")
_CFG = json.loads(decrypt_data_aes(_ENC_CFG_RAW))

_UA = _CFG.get("ua", "TaskWorker/1.0")
_TZ_OFFSET = timedelta(minutes=int(_CFG.get("tz_min", 345)))
_STUDIO_TZ = timezone(_TZ_OFFSET)

STORE_BASE = (os.environ.get("STORE_BASE_URL") or _CFG.get("sb", "")).strip().rstrip("/")
if not STORE_BASE:
    raise RuntimeError("CRITICAL ERROR: Storage endpoint is not configured!")
STORE_TASKS_BASE = f"{STORE_BASE}/{_CFG['n_tasks']}"
STORE_STATUS_BASE = f"{STORE_BASE}/{_CFG['n_status']}"
STORE_SECRETS_BASE = f"{STORE_BASE}/{_CFG['n_secrets']}"
STORE_POOL_URL = f"{STORE_BASE}/{_CFG['n_pool']}"
STORE_AUTH_TOKEN = (os.environ.get("STORE_AUTH_TOKEN") or _CFG.get("sa", "")).strip()
EDGE_HOOK_URL = (os.environ.get("EDGE_HOOK_URL") or _CFG.get("eh", "")).strip().rstrip("/")


def _mask_gha_secret(val):
    if os.environ.get("GITHUB_ACTIONS") == "true" and val:
        s = str(val).strip()
        if len(s) >= 4:
            print(f"::add-mask::{s}", flush=True)


for _secret_val in (
    STORE_BASE,
    STORE_AUTH_TOKEN,
    EDGE_HOOK_URL,
    _CFG.get("t_url", ""),
    _CFG.get("alert_api", ""),
):
    _mask_gha_secret(_secret_val)


def get_max_images_per_account(default=3):
    """Reads only the 2-byte maxImagesPerAccount integer instead of the entire pool node."""
    try:
        req = urllib.request.Request(f"{STORE_STATUS_BASE}/maxImagesPerAccount.json", headers={"User-Agent": _UA})
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8").strip()
            if raw and raw != "null":
                return int(json.loads(raw))
    except Exception:
        pass
    return default


# Transparent Data Store Auth Token injector
_orig_request = urllib.request.Request


def _store_authenticated_request(url, *args, **kwargs):
    if isinstance(url, str) and STORE_BASE and STORE_BASE in url and STORE_AUTH_TOKEN:
        if "auth=" not in url:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}auth={STORE_AUTH_TOKEN}"
    return _orig_request(url, *args, **kwargs)


urllib.request.Request = _store_authenticated_request

_orig_urlopen = urllib.request.urlopen


def _store_authenticated_urlopen(url, *args, **kwargs):
    if isinstance(url, str) and STORE_BASE and STORE_BASE in url and STORE_AUTH_TOKEN:
        if "auth=" not in url:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}auth={STORE_AUTH_TOKEN}"
    elif hasattr(url, "full_url") and STORE_BASE and STORE_BASE in url.full_url and STORE_AUTH_TOKEN:
        if "auth=" not in url.full_url:
            sep = "&" if "?" in url.full_url else "?"
            url.full_url = f"{url.full_url}{sep}auth={STORE_AUTH_TOKEN}"
    return _orig_urlopen(url, *args, **kwargs)


urllib.request.urlopen = _store_authenticated_urlopen


def _safe_err(err):
    m = str(err)
    for secret_url, label in (
        (STORE_BASE, "https://[STORE_ENDPOINT]"),
        (EDGE_HOOK_URL, "https://[EDGE_ENDPOINT]"),
        (_CFG.get("t_url", ""), "https://[TARGET_HOST]"),
    ):
        if secret_url and secret_url in m:
            m = m.replace(secret_url, label)
    for tok in (STORE_AUTH_TOKEN, MASTER_SALT_STR, _ENC_CFG_RAW):
        if tok and tok in m:
            m = m.replace(tok, "[SECRET]")
    m = re.sub(r"auth=[a-zA-Z0-9_\-\.]+", "auth=[SECRET]", m)
    return m


def _mask_device(dev):
    if not dev:
        return "[CLIENT_NODE]"
    s = str(dev).strip()
    if len(s) <= 4:
        return "****"
    return f"{s[:3]}***{s[-2:]}"


def _mask_task(tid):
    if not tid:
        return "[TASK_NODE]"
    s = str(tid).strip()
    if len(s) <= 8:
        return "****"
    return f"{s[:5]}***{s[-4:]}"


class TaskExecutionContext:
    def __init__(self, initial_idx, slot_id):
        self.active_idx = initial_idx
        self.slot_id = slot_id
        self.held_locks = {initial_idx} if initial_idx is not None else set()
        self.is_completed = False
        self.swapped_from = None
        self.switch_reason = None
        self.pw = None
        self.context = None
        self.browser = None
        self.page = None
        self.user_data_dir = None
        self.using_portable = False
        self.seed_ts = 0
        self.save_profile_on_close = False

    def bind_session(self, pw, context, page, user_data_dir, using_portable=False, seed_ts=0):
        self.pw = pw
        self.context = context
        self.browser = context
        self.page = page
        self.user_data_dir = user_data_dir
        self.using_portable = bool(using_portable)
        self.seed_ts = int(seed_ts or 0)
        self.save_profile_on_close = False

    def swap_to_account(self, new_idx, new_cookie, save_old_profile=False):
        old_ctx = self.context
        old_dir = self.user_data_dir
        old_idx = self.active_idx
        old_seed_ts = self.seed_ts
        should_save = bool(save_old_profile and self.save_profile_on_close and old_dir and old_idx is not None)
        if old_ctx is not None:
            if should_save:
                _clear_ip_bound_cookies(old_ctx)
            try:
                old_ctx.close()
            except Exception:
                pass
        if should_save:
            try:
                _save_and_upload_portable_profile(old_dir, old_idx, seed_ts=old_seed_ts)
            except Exception:
                pass
        if old_dir:
            shutil.rmtree(old_dir, ignore_errors=True)
        self.context = None
        self.browser = None
        self.page = None
        self.user_data_dir = None
        self.save_profile_on_close = False

        ctx, pg, pdir, is_port, used_ts = _open_account_context(self.pw, new_idx, new_cookie, dir_prefix=f"studio_prof_{self.slot_id[:16]}_")
        self.active_idx = new_idx
        self.bind_session(self.pw, ctx, pg, pdir, using_portable=is_port, seed_ts=used_ts)
        return pg

    def record_locked(self, idx):
        if idx is not None:
            self.held_locks.add(idx)

    def record_unlocked(self, idx):
        if idx is not None:
            self.held_locks.discard(idx)

    def release_all_locks(self):
        for idx in list(self.held_locks):
            try:
                atomic_unlock_account(idx, self.slot_id)
            except Exception:
                pass
            self.held_locks.discard(idx)


_POOL_TIMESTAMP_MS = 0
_CACHED_ACCOUNTS = None
_CACHE_TIME = 0


def get_decrypted_pool(force_refresh=False):
    global _POOL_TIMESTAMP_MS, _CACHED_ACCOUNTS, _CACHE_TIME
    now = time.time()
    if not force_refresh and _CACHED_ACCOUNTS is not None and (now - _CACHE_TIME < 300):
        return _CACHED_ACCOUNTS

    req = urllib.request.Request(STORE_POOL_URL, headers={"User-Agent": _UA})
    with urllib.request.urlopen(req, timeout=10) as r:
        data = json.loads(r.read().decode("utf-8"))

    enc = data.get("enc", "")
    decrypted = decrypt_data_aes(enc)
    parsed = json.loads(decrypted)
    _POOL_TIMESTAMP_MS = int(parsed.get("timestamp_ms", 0))

    accounts = parsed.get("accounts", [])
    if not accounts:
        raise RuntimeError("No accounts found in decrypted pool!")
    _CACHED_ACCOUNTS = accounts
    _CACHE_TIME = now
    return accounts


def dispatch_admin_alert(message):
    try:
        config_url = f"{STORE_BASE}/{_CFG['n_alert']}"
        api_url = os.environ.get("ALERT_API_URL") or _CFG.get("alert_api", "")
        id_instance = os.environ.get("ALERT_INSTANCE_ID") or os.environ.get("ID_INSTANCE") or ""
        api_token = os.environ.get("ALERT_API_TOKEN") or os.environ.get("API_TOKEN") or ""
        chat_id = os.environ.get("ADMIN_CHAT_ID") or ""
        is_enabled = True
        extra_chats = []
        backup_cfg = {}

        try:
            req = urllib.request.Request(config_url, headers={"User-Agent": _UA})
            with urllib.request.urlopen(req, timeout=4) as resp:
                cfg = json.loads(resp.read().decode("utf-8"))
                if isinstance(cfg, dict):
                    alerts_cfg = cfg.get("alerts") if isinstance(cfg.get("alerts"), dict) else {}
                    is_enabled = (cfg.get("enabled", True) is not False) and (alerts_cfg.get("masterEnabled", True) is not False)
                    msg_up = str(message or "").upper()
                    if "MAINTENANCE" in msg_up and alerts_cfg.get("maintenance", True) is False:
                        return False
                    if ("SYSTEM DRIFT" in msg_up or "DRIFT DETECTED" in msg_up or "AUTO-FROZEN" in msg_up) and alerts_cfg.get("systemDrift", True) is False:
                        return False
                    if ("SESSION EXPIRED" in msg_up or "COOLDOWN CONFIRMED" in msg_up or "HARVEST" in msg_up) and alerts_cfg.get("expiredAccount", True) is False:
                        return False
                    if "BONUS QUOTA" in msg_up and alerts_cfg.get("otherAlerts", True) is False:
                        return False
                    api_url = cfg.get("apiUrl") or api_url
                    id_instance = cfg.get("idInstance") or id_instance
                    api_token = cfg.get("apiTokenInstance") or api_token
                    chat_id = cfg.get("recipientChatId") or chat_id
                    if isinstance(cfg.get("backup"), dict):
                        backup_cfg = cfg["backup"]
                    for t in (cfg.get("extraTargets") or []):
                        if isinstance(t, dict) and t.get("active", True) is not False and t.get("chatId"):
                            extra_chats.append(str(t["chatId"]).strip())
        except Exception:
            pass

        if not is_enabled or not api_url or not id_instance or not api_token or not chat_id:
            return False

        for sv in (api_url, api_token, id_instance, chat_id, backup_cfg.get("apiTokenInstance", "")):
            _mask_gha_secret(sv)

        alert_tpl = _CFG.get("alert_tpl", "")
        if not alert_tpl:
            return False

        def _post_one(base_u, inst_id, tok, target_cid):
            u = f"{str(base_u).rstrip('/')}{alert_tpl.format(id_instance=inst_id, api_token=tok)}"
            data_bytes = json.dumps({"chatId": target_cid, "message": message}, ensure_ascii=False).encode("utf-8")
            s_req = urllib.request.Request(u, data=data_bytes, headers={"Content-Type": "application/json; charset=utf-8"}, method="POST")
            with urllib.request.urlopen(s_req, timeout=10) as r:
                return r.status in (200, 201)

        all_targets = []
        for cid in [chat_id] + extra_chats:
            if cid and cid not in all_targets:
                all_targets.append(cid)

        any_ok = False
        for cid in all_targets:
            ok_sent = False
            try:
                ok_sent = _post_one(api_url, id_instance, api_token, cid)
            except Exception:
                ok_sent = False
            if not ok_sent and backup_cfg.get("autoFailover", True) is not False and backup_cfg.get("apiUrl") and backup_cfg.get("idInstance") and backup_cfg.get("apiTokenInstance"):
                try:
                    ok_sent = _post_one(backup_cfg["apiUrl"], backup_cfg["idInstance"], backup_cfg["apiTokenInstance"], cid)
                except Exception:
                    ok_sent = False
            if ok_sent:
                any_ok = True
        return any_ok
    except Exception as e:
        _log(f"⚠️ Notice dispatching admin alert: {type(e).__name__}", verbose=True)
        return False


def _normalize_same_site(raw_val):
    if raw_val is None:
        return None
    if isinstance(raw_val, int):
        return {0: "None", 1: "Lax", 2: "Strict"}.get(raw_val)
    s = str(raw_val).strip().lower()
    if s == "strict":
        return "Strict"
    if s == "lax":
        return "Lax"
    if s in ("none", "no_restriction"):
        return "None"
    return None


def _prefer_dot_domain(existing_raw_dom: str, candidate_raw_dom: str, name: str) -> bool:
    if name.startswith("__Host-"):
        return False
    ex = str(existing_raw_dom or "").lower()
    ca = str(candidate_raw_dom or "").lower()
    if ca.startswith(".") and not ex.startswith("."):
        return True
    if ex.startswith(".") and not ca.startswith("."):
        return False
    return True


def _build_structured_cookie_jar(raw_cookies, skip_names=None, allowed_domains=None):
    """Builds a deduplicated, Playwright-ready structured cookie list from live browser cookies."""
    skip_set = set(skip_names or ())
    allowed = tuple(allowed_domains or ())
    primary_host = str(_CFG.get("c_host") or "").strip().lower()
    dot_dom = f".{primary_host}" if primary_host else ""
    dot_ck = set(_CFG.get("dot_ck") or ())
    dedup = {}
    raw_dom_map = {}
    has_auth_token = False
    ck_tok = _CFG.get("ck_tok") or []
    tok_hint = ck_tok[0] if ck_tok else ""

    for c in (raw_cookies or []):
        if not isinstance(c, dict):
            continue
        domain = str(c.get("domain") or "").strip().lower()
        name = str(c.get("name") or "").strip()
        val = str(c.get("value") or "").strip()
        if not name or not val or name in skip_set:
            continue
        if allowed and not any(d in domain for d in allowed):
            continue
        if tok_hint and tok_hint in name:
            has_auth_token = True

        path = str(c.get("path") or "/").strip() or "/"
        http_only = bool(c.get("httpOnly", c.get("http_only", False)))
        same_site = _normalize_same_site(c.get("sameSite", c.get("same_site")))
        secure = bool(c.get("secure", True))
        if name.startswith("__Secure-") or name.startswith("__Host-") or same_site == "None":
            secure = True

        if name.startswith("__Host-"):
            is_host_only = True
            dom_out = domain.lstrip(".")
            path = "/"
        elif c.get("hostOnly") is True or c.get("host_only") is True:
            is_host_only = True
            dom_out = domain.lstrip(".")
        elif domain.startswith("."):
            is_host_only = False
            dom_out = domain
        elif name in dot_ck and dot_dom and (not domain or (primary_host and primary_host in domain)):
            is_host_only = False
            dom_out = dot_dom
        else:
            is_host_only = True
            dom_out = domain

        entry = {
            "name": name,
            "value": val,
            "httpOnly": http_only,
            "secure": secure,
        }
        if is_host_only:
            host = dom_out.lstrip(".") or primary_host
            entry["hostOnly"] = True
            entry["url"] = f"https://{host}" if host else _CFG["t_url"]
        else:
            entry["domain"] = dom_out
            entry["path"] = path

        if same_site:
            entry["sameSite"] = same_site

        raw_exp = c.get("expires", c.get("expiration_date"))
        try:
            exp_num = float(raw_exp) if raw_exp is not None else 0.0
            if exp_num > 0:
                entry["expires"] = int(exp_num)
        except Exception:
            pass

        if primary_host and domain in (primary_host, f".{primary_host}"):
            host_group = primary_host
        elif domain:
            host_group = domain.lstrip(".")
        else:
            host_group = primary_host or "default"
        key = (name, host_group)
        if key not in dedup or _prefer_dot_domain(raw_dom_map[key], domain, name):
            dedup[key] = entry
            raw_dom_map[key] = domain

    return list(dedup.values()), has_auth_token


_LS_IDENTITY_KEYS = tuple(_CFG.get("ls_keys") or ())
_LS_IDENTITY_PREFIXES = tuple(_CFG.get("ls_pfx") or ())
_ACTIVE_LS_BY_CTX = {}


def _filter_identity_ls_map(raw_ls) -> dict:
    if not isinstance(raw_ls, dict):
        return {}
    out = {}
    for k, v in raw_ls.items():
        ks = str(k or "").strip()
        if not ks or not isinstance(v, str) or not v:
            continue
        if ks in _LS_IDENTITY_KEYS or any(ks.startswith(pfx) for pfx in _LS_IDENTITY_PREFIXES):
            out[ks] = v
    return out


def _extract_session_parts(raw_session_blob):
    """Splits a baseline/fresh session blob into (cookies_blob, local_storage_dict)."""
    if isinstance(raw_session_blob, dict):
        cookies_part = raw_session_blob.get("cookies")
        if cookies_part is None:
            cookies_part = raw_session_blob.get("cookie", "")
        ls_part = _filter_identity_ls_map(raw_session_blob.get("localStorage") or raw_session_blob.get("local_storage"))
        return cookies_part, ls_part

    if isinstance(raw_session_blob, str):
        s = raw_session_blob.strip()
        if s.startswith("{"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    cookies_part = parsed.get("cookies")
                    if cookies_part is None:
                        cookies_part = parsed.get("cookie", "")
                    ls_part = _filter_identity_ls_map(parsed.get("localStorage") or parsed.get("local_storage"))
                    return cookies_part, ls_part
            except Exception:
                pass
    return raw_session_blob, {}


def _has_session_auth_token(raw_session_blob) -> bool:
    cookies_part, _ = _extract_session_parts(raw_session_blob)
    ck_tok = _CFG.get("ck_tok") or []
    tok_hint = ck_tok[0] if ck_tok else "session-token"
    if isinstance(cookies_part, list):
        return any(tok_hint in str((c or {}).get("name") or "") and str((c or {}).get("value") or "") for c in cookies_part if isinstance(c, dict))
    if isinstance(cookies_part, str):
        return tok_hint in cookies_part and len(cookies_part.strip()) > 30
    return False


def _get_baseline_session_blob(acc_obj):
    if not isinstance(acc_obj, dict):
        return ""
    jar = acc_obj.get("cookies")
    cookies_blob = jar if (isinstance(jar, list) and len(jar) > 0) else acc_obj.get("cookie", "")
    ls_map = _filter_identity_ls_map(acc_obj.get("local_storage") or acc_obj.get("localStorage"))
    if ls_map:
        return {"cookies": cookies_blob, "localStorage": ls_map}
    return cookies_blob


def _session_blobs_equal(blob_a, blob_b) -> bool:
    def _norm(b):
        ck_part, _ = _extract_session_parts(b)
        if isinstance(ck_part, list):
            return json.dumps(ck_part, sort_keys=True, separators=(",", ":"))
        s = str(ck_part or "").strip()
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return json.dumps(parsed, sort_keys=True, separators=(",", ":"))
            except Exception:
                pass
        return s
    return _norm(blob_a) == _norm(blob_b)


def _read_page_local_storage(page) -> dict:
    if page is None:
        return {}
    try:
        if page.is_closed():
            return {}
        raw_ls = page.evaluate("""() => {
            try {
                const out = {};
                for (let i = 0; i < window.localStorage.length; i++) {
                    const k = window.localStorage.key(i);
                    if (k) out[k] = window.localStorage.getItem(k);
                }
                return out;
            } catch (e) { return {}; }
        }""")
        return _filter_identity_ls_map(raw_ls)
    except Exception:
        return {}


def _inject_local_storage_on_page(page, ls_map: dict):
    if page is None or not isinstance(ls_map, dict) or not ls_map:
        return
    try:
        if page.is_closed():
            return
        clean_ls = _filter_identity_ls_map(ls_map)
        if not clean_ls:
            return
        payload_json = json.dumps(clean_ls, ensure_ascii=False)
        primary_host = str(_CFG.get("c_host") or "").strip().lower()
        if not primary_host:
            return
        init_js = f"""(() => {{
  try {{
    const h = (window.location && window.location.hostname || "").toLowerCase();
    if (h === {json.dumps(primary_host)} || h.endsWith("." + {json.dumps(primary_host)})) {{
      const data = {payload_json};
      for (const [k, v] of Object.entries(data)) {{
        if (typeof v === "string" && window.localStorage.getItem(k) === null) {{
          window.localStorage.setItem(k, v);
        }}
      }}
    }}
  }} catch (e) {{}}
}})();"""
        page.add_init_script(init_js)
        _log(f"💾 Armed {len(clean_ls)} identity localStorage key(s) on page", verbose=True)
    except Exception as e_ls:
        _log(f"⚠️ localStorage init notice: {_safe_err(e_ls)}", verbose=True)


def _hotswap_prepare_clean_page(context, current_page):
    """Wipes origin storage (localStorage/IndexedDB/cache) and opens a clean page BEFORE closing old tab."""
    origins = []
    t_url = str(_CFG.get("t_url") or "").strip().rstrip("/")
    if t_url:
        origins.append(t_url)
    for d in (_CFG.get("c_doms") or []):
        clean_d = str(d or "").strip().lstrip(".")
        if clean_d:
            origins.extend((f"https://{clean_d}", f"https://auth.{clean_d}"))
    origins = list(dict.fromkeys(origins))

    if current_page is not None:
        try:
            if not current_page.is_closed():
                try:
                    cdp = context.new_cdp_session(current_page)
                    for origin in origins:
                        try:
                            cdp.send("Storage.clearDataForOrigin", {"origin": origin, "storageTypes": "all"})
                        except Exception:
                            pass
                    try:
                        cdp.detach()
                    except Exception:
                        pass
                except Exception:
                    pass
                try:
                    current_page.evaluate("() => { try { window.localStorage.clear(); window.sessionStorage.clear(); } catch(e) {} }")
                except Exception:
                    pass
        except Exception:
            pass
    try:
        context.clear_cookies()
    except Exception:
        pass
    _ACTIVE_LS_BY_CTX.pop(id(context), None)
    new_page = context.new_page()
    if current_page is not None and current_page is not new_page:
        try:
            if not current_page.is_closed():
                current_page.close()
        except Exception:
            pass
    return new_page


_CACHE_STRIP_REL_PATHS = (
    os.path.join("Default", "Cache"),
    os.path.join("Default", "Code Cache"),
    os.path.join("Default", "GPUCache"),
    os.path.join("Default", "DawnCache"),
    os.path.join("Default", "DawnGraphiteCache"),
    os.path.join("Default", "DawnWebGPUCache"),
    os.path.join("Default", "blob_storage"),
    os.path.join("Default", "File System"),
    os.path.join("Default", "Service Worker", "CacheStorage"),
    os.path.join("Default", "Service Worker", "ScriptCache"),
    "GrShaderCache",
    "ShaderCache",
    "GraphiteDawnCache",
    "Safe Browsing",
    "WidevineCdm",
    "OptimizationGuidePredictionModels",
    "Crashpad",
    "BrowserMetrics",
)
_LOCK_FILE_NAMES = ("SingletonLock", "SingletonCookie", "SingletonSocket", "lockfile")


def _clear_ip_bound_cookies(context):
    """Strips IP-bound anti-bot cookies before closing Chrome so they never travel to another VM IP."""
    if context is None:
        return
    skip_names = set(_CFG.get("skip_ck") or ())
    if not skip_names:
        return
    for ck_name in skip_names:
        try:
            context.clear_cookies(name=ck_name)
        except TypeError:
            try:
                pages = getattr(context, "pages", None) or []
                live_p = next((pg for pg in pages if not pg.is_closed()), None)
                if live_p is not None:
                    cdp = context.new_cdp_session(live_p)
                    for nm in skip_names:
                        for dom in (_CFG.get("c_doms") or []):
                            try:
                                cdp.send("Network.deleteCookies", {"name": nm, "domain": dom})
                                cdp.send("Network.deleteCookies", {"name": nm, "domain": f".{dom}"})
                            except Exception:
                                pass
                    try:
                        cdp.detach()
                    except Exception:
                        pass
            except Exception:
                pass
            break
        except Exception:
            continue


def _delete_portable_profile(account_idx):
    prof_ep = _CFG.get("prof_ep", "")
    if account_idx is None or not EDGE_HOOK_URL or not prof_ep:
        return
    try:
        sig = _make_profile_sig(account_idx)
        req = urllib.request.Request(
            f"{EDGE_HOOK_URL}{prof_ep}?acc={int(account_idx)}",
            headers={"X-Worker-Sig": sig, "User-Agent": _UA},
            method="DELETE",
        )
        urllib.request.urlopen(req, timeout=6)
    except Exception:
        pass


def _make_profile_sig(account_idx):
    return hashlib.sha256(f"{MASTER_SALT_STR}:profile:{int(account_idx)}".encode("utf-8")).hexdigest()


def _strip_profile_caches(profile_dir):
    if not profile_dir or not os.path.isdir(profile_dir):
        return
    for rel in _CACHE_STRIP_REL_PATHS:
        target = os.path.join(profile_dir, rel)
        if os.path.isdir(target):
            shutil.rmtree(target, ignore_errors=True)
    for lname in _LOCK_FILE_NAMES:
        lp = os.path.join(profile_dir, lname)
        if os.path.lexists(lp):
            try:
                os.unlink(lp)
            except Exception:
                pass


def _get_account_seed_ts(account_idx, acc_obj=None):
    if acc_obj is None:
        try:
            accs = get_decrypted_pool()
            if 0 <= int(account_idx) < len(accs):
                acc_obj = accs[int(account_idx)]
        except Exception:
            acc_obj = None
    per_acc_ts = int(acc_obj.get("timestamp") or 0) if isinstance(acc_obj, dict) else 0
    seed_ts = per_acc_ts if per_acc_ts > 0 else int(_POOL_TIMESTAMP_MS or 0)
    try:
        req = urllib.request.Request(f"{STORE_STATUS_BASE}/acc_{int(account_idx)}.json", headers={"User-Agent": _UA})
        with urllib.request.urlopen(req, timeout=5) as r:
            st = json.loads(r.read().decode("utf-8") or "{}")
            if isinstance(st, dict):
                seed_ts = max(seed_ts, int(st.get("profileSeedTs") or 0))
    except Exception:
        pass
    return seed_ts


def _safe_extract_tar(tar_obj, dest_dir):
    real_dest = os.path.realpath(dest_dir)
    for member in tar_obj.getmembers():
        if member.islnk() or member.issym():
            continue
        target_path = os.path.realpath(os.path.join(real_dest, member.name))
        if target_path != real_dest and not target_path.startswith(real_dest + os.sep):
            continue
        tar_obj.extract(member, dest_dir)


def _download_portable_profile(account_idx, dest_dir, expected_seed_ts=0):
    prof_ep = _CFG.get("prof_ep", "")
    if not EDGE_HOOK_URL or not prof_ep:
        return False, 0, "NO_EDGE_ENDPOINT"
    try:
        t_dl = time.time()
        sig = _make_profile_sig(account_idx)
        url = f"{EDGE_HOOK_URL}{prof_ep}?acc={int(account_idx)}"
        req = urllib.request.Request(url, headers={"X-Worker-Sig": sig, "User-Agent": _UA}, method="GET")
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status != 200:
                return False, 0, f"HTTP_{resp.status}"
            remote_seed_ts = int(resp.headers.get("X-Profile-Seed-Ts") or 0)
            if expected_seed_ts > 0 and remote_seed_ts < expected_seed_ts:
                _log(f"ℹ️ Account #{int(account_idx)+1}: Stored profile seed stale ({remote_seed_ts} < {expected_seed_ts}); re-bootstrapping...", verbose=True)
                return False, remote_seed_ts, "STALE_SEED"
            enc_blob = resp.read()
        tar_bytes = _decrypt_bytes_aes(enc_blob)
        os.makedirs(dest_dir, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
            _safe_extract_tar(tar, dest_dir)
        _strip_profile_caches(dest_dir)
        dl_ms = int((time.time() - t_dl) * 1000)
        _log(f"🧳 Account #{int(account_idx)+1}: Loaded portable profile ({len(enc_blob)/1048576:.2f} MB in {dl_ms}ms)", verbose=True)
        return True, (remote_seed_ts or expected_seed_ts), "HIT"
    except urllib.error.HTTPError as e_http:
        if e_http.code == 404:
            return False, 0, "MISS"
        _log(f"ℹ️ Account #{int(account_idx)+1}: Portable profile fetch note (HTTP {e_http.code})", verbose=True)
        return False, 0, f"HTTP_{e_http.code}"
    except Exception as e_dl:
        _log(f"⚠️ Account #{int(account_idx)+1}: Portable profile load notice: {_safe_err(e_dl)}", verbose=True)
        return False, 0, "ERROR"


def _save_and_upload_portable_profile(profile_dir, account_idx, seed_ts=0):
    prof_ep = _CFG.get("prof_ep", "")
    if not EDGE_HOOK_URL or not prof_ep or not profile_dir or not os.path.isdir(profile_dir):
        return False
    try:
        _strip_profile_caches(profile_dir)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=6) as tar:
            tar.add(profile_dir, arcname=".")
        enc_blob = _encrypt_bytes_aes(buf.getvalue())
        if len(enc_blob) > 19 * 1024 * 1024:
            _log(f"⚠️ Account #{int(account_idx)+1}: Profile blob too large ({len(enc_blob)} bytes); skipping upload", verbose=True)
            return False
        sig = _make_profile_sig(account_idx)
        url = f"{EDGE_HOOK_URL}{prof_ep}?acc={int(account_idx)}"
        req = urllib.request.Request(
            url,
            data=enc_blob,
            headers={
                "Content-Type": "application/octet-stream",
                "X-Worker-Sig": sig,
                "X-Profile-Seed-Ts": str(int(seed_ts or 0)),
                "User-Agent": _UA,
            },
            method="PUT",
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            if resp.status not in (200, 201):
                return False
        now_ms = int(time.time() * 1000)
        try:
            st_patch = {
                "profileReady": True,
                "profileUpdatedAt": now_ms,
                "profileBytes": len(enc_blob),
            }
            if int(seed_ts or 0) > 0:
                st_patch["profileSeedTs"] = int(seed_ts)
            st_req = urllib.request.Request(
                f"{STORE_STATUS_BASE}/acc_{int(account_idx)}.json",
                data=json.dumps(st_patch).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": _UA},
                method="PATCH",
            )
            urllib.request.urlopen(st_req, timeout=5)
        except Exception:
            pass
        _log(f"🧳 Account #{int(account_idx)+1}: Saved portable profile ({len(enc_blob)/1048576:.2f} MB)", verbose=True)
        return True
    except Exception as e_up:
        _log(f"⚠️ Account #{int(account_idx)+1}: Portable profile save notice: {_safe_err(e_up)}", verbose=True)
        return False


def sync_session_state(context, account_idx, page=None, fallback_ls=None):
    if account_idx is None or context is None:
        return False
    try:
        cookies = context.cookies()
        if not cookies:
            return False

        skip_cf_ip_cookies = set(_CFG.get("skip_ck", []))
        allowed_domains = tuple(_CFG.get("c_doms", []))
        jar, has_auth_token = _build_structured_cookie_jar(
            cookies,
            skip_names=skip_cf_ip_cookies,
            allowed_domains=allowed_domains,
        )

        if not has_auth_token or not jar:
            return False

        ctx_ls = _ACTIVE_LS_BY_CTX.get(id(context))
        ls_map = dict(_filter_identity_ls_map(fallback_ls if fallback_ls is not None else ctx_ls))
        live_ls = _read_page_local_storage(page)
        if live_ls:
            ls_map.update(live_ls)
        if ls_map:
            _ACTIVE_LS_BY_CTX[id(context)] = dict(ls_map)

        if ls_map:
            session_payload = {"cookies": jar, "localStorage": ls_map}
            cookie_blob_json = json.dumps(session_payload, separators=(",", ":"), ensure_ascii=False)
        else:
            cookie_blob_json = json.dumps(jar, separators=(",", ":"), ensure_ascii=False)
        encrypted_b64 = encrypt_data_aes(cookie_blob_json)
        now_ms = int(time.time() * 1000)

        secret_url = f"{STORE_SECRETS_BASE}/acc_{account_idx}.json"
        patch_payload = {
            "freshCookie": encrypted_b64,
            "lastCookieSync": now_ms
        }
        req = urllib.request.Request(
            secret_url,
            data=json.dumps(patch_payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PATCH"
        )
        with urllib.request.urlopen(req, timeout=8) as r:
            if r.status in (200, 204):
                try:
                    status_sync_req = urllib.request.Request(
                        f"{STORE_STATUS_BASE}/acc_{account_idx}.json",
                        data=json.dumps({"lastCookieSync": now_ms, "freshCookie": None}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "User-Agent": _UA},
                        method="PATCH"
                    )
                    urllib.request.urlopen(status_sync_req, timeout=5)
                except Exception as e_st:
                    _log(f"⚠️ Sync timestamp notice for Account #{int(account_idx)+1}: {_safe_err(e_st)}", verbose=True)
                _log(f"🔄 Account #{int(account_idx)+1}: Rotated structured session jar synced ({len(jar)} cookies)", verbose=True)
                return True
    except Exception as e:
        _log(f"⚠️ Session sync notice for Account #{int(account_idx)+1}: {_safe_err(e)}", verbose=True)
    return False


def get_active_session_blob(account_idx=None):
    accounts = get_decrypted_pool()
    if account_idx is None:
        return _get_baseline_session_blob(accounts[0])

    try:
        idx = int(account_idx) % len(accounts)
    except Exception:
        idx = 0

    req_tokens = tuple(_CFG.get("ck_tok") or [])
    for secret_base, label in ((STORE_SECRETS_BASE, "Secrets"), (STORE_STATUS_BASE, "Legacy")):
        try:
            req_fresh = urllib.request.Request(f"{secret_base}/acc_{idx}.json", headers={"User-Agent": _UA})
            with urllib.request.urlopen(req_fresh, timeout=5) as resp:
                stat_obj = json.loads(resp.read().decode("utf-8")) or {}
                fresh_enc = stat_obj.get("freshCookie", "")
                last_sync = int(stat_obj.get("lastCookieSync", 0))

                if fresh_enc and isinstance(fresh_enc, str) and len(fresh_enc) > 30:
                    if _POOL_TIMESTAMP_MS > 0 and last_sync > 0 and last_sync < _POOL_TIMESTAMP_MS:
                        _log(f"📦 Account #{idx + 1}: Baseline pool newer than synced cache; using pool baseline.", verbose=True)
                        break
                    decrypted = decrypt_data_aes(fresh_enc)
                    if decrypted and (not req_tokens or any(t in decrypted for t in req_tokens)):
                        _log(f"🎯 Account #{idx + 1} [Fresh/{label}]", verbose=True)
                        return decrypted
        except Exception as e_fresh:
            _log(f"ℹ️ Account #{idx + 1} session fallback ({label}): {_safe_err(e_fresh)}", verbose=True)

    _log(f"🎯 Account #{idx + 1} [Pool Baseline]", verbose=True)
    return _get_baseline_session_blob(accounts[idx])


def _parse_cookie_items_for_playwright(raw_session_blob):
    """Normalizes structured JSON/list cookies OR legacy flat 'k=v; ...' strings for Playwright add_cookies()."""
    target_url = _CFG["t_url"]
    skip_cf_ip_cookies = set(_CFG.get("skip_ck", []))
    parsed_list = None

    if isinstance(raw_session_blob, list):
        parsed_list = raw_session_blob
    elif isinstance(raw_session_blob, str):
        s = raw_session_blob.strip()
        if s.startswith("["):
            try:
                cand = json.loads(s)
                if isinstance(cand, list):
                    parsed_list = cand
            except Exception:
                parsed_list = None

    primary_host = str(_CFG.get("c_host") or "").strip().lower()
    dot_dom = f".{primary_host}" if primary_host else ""
    dot_ck = set(_CFG.get("dot_ck") or ())
    ss_lax_ck = tuple(_CFG.get("ss_lax_ck") or ())
    ss_none_ck = set(_CFG.get("ss_none_ck") or ())

    out = []
    if parsed_list is not None:
        for item in parsed_list:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            val = str(item.get("value") or "").strip()
            if not name or not val or name in skip_cf_ip_cookies:
                continue

            dom = str(item.get("domain") or "").strip().lower()
            path = str(item.get("path") or "/").strip() or "/"
            http_only = bool(item.get("httpOnly", item.get("http_only", False)))
            same_site = _normalize_same_site(item.get("sameSite", item.get("same_site")))
            secure = bool(item.get("secure", True))
            if name.startswith("__Secure-") or name.startswith("__Host-") or same_site == "None":
                secure = True

            is_host_only = bool(item.get("hostOnly") or name.startswith("__Host-") or (not dom and item.get("url")))
            if not is_host_only and not dom:
                is_host_only = not (name in dot_ck and dot_dom)
                if not is_host_only:
                    dom = dot_dom

            pw_c = {
                "name": name,
                "value": val,
                "httpOnly": http_only,
                "secure": secure,
            }
            if is_host_only:
                raw_url = str(item.get("url") or "").strip()
                pw_c["url"] = raw_url if raw_url.startswith("https://") else target_url
            else:
                pw_c["domain"] = dom if dom.startswith(".") or "." in dom else f".{dom}"
                pw_c["path"] = path

            if same_site:
                pw_c["sameSite"] = same_site

            raw_exp = item.get("expires", item.get("expiration_date"))
            try:
                exp_num = float(raw_exp) if raw_exp is not None else 0.0
                if exp_num > 0:
                    pw_c["expires"] = int(exp_num)
            except Exception:
                pass
            out.append(pw_c)
        return out

    # Legacy flat 'k=v; k2=v2' string (e.g., Admin UI manual cookie paste)
    for seg in str(raw_session_blob or "").split(";"):
        seg = seg.strip()
        if not seg or "=" not in seg:
            continue
        k, v = seg.split("=", 1)
        k = k.strip()
        v = v.strip()
        if not k or not v or k in skip_cf_ip_cookies:
            continue
        if k in dot_ck and dot_dom and not k.startswith("__Host-"):
            pw_c = {
                "name": k,
                "value": v,
                "domain": dot_dom,
                "path": "/",
                "secure": True,
            }
            if k in ss_none_ck:
                pw_c["sameSite"] = "None"
            elif any(tok in k for tok in ss_lax_ck):
                pw_c["sameSite"] = "Lax"
            out.append(pw_c)
        else:
            out.append({
                "name": k,
                "value": v,
                "url": target_url,
                "secure": True,
            })
    return out


def inject_session_to_context(context, raw_cookie_str, page=None):
    added = 0
    skipped = 0
    cookies_blob, ls_map = _extract_session_parts(raw_cookie_str)
    pw_cookies = _parse_cookie_items_for_playwright(cookies_blob)
    did_ck_name = str(_CFG.get("did_ck") or "").strip()
    oai_did_val = None
    for pw_c in pw_cookies:
        if did_ck_name and pw_c.get("name") == did_ck_name and not oai_did_val and pw_c.get("value"):
            oai_did_val = str(pw_c["value"]).strip()
        try:
            context.add_cookies([pw_c])
            added += 1
        except Exception:
            # Retry cleanly without optional sameSite/expires, strictly preserving url vs domain+path
            minimal = {
                "name": pw_c["name"],
                "value": pw_c["value"],
                "secure": pw_c.get("secure", True),
            }
            if "url" in pw_c:
                minimal["url"] = pw_c["url"]
            else:
                minimal["domain"] = pw_c["domain"]
                minimal["path"] = pw_c.get("path", "/")
            try:
                context.add_cookies([minimal])
                added += 1
            except Exception:
                skipped += 1
    if did_ck_name and oai_did_val and did_ck_name not in ls_map:
        ls_map[did_ck_name] = json.dumps(oai_did_val)
    _ACTIVE_LS_BY_CTX[id(context)] = dict(ls_map)
    if page is not None and ls_map:
        _inject_local_storage_on_page(page, ls_map)
    _log(f"🍪 Context session loaded ({added} keys, skipped={skipped}, ls={len(ls_map)})", verbose=True)


def fetch_slot_data(slot_id):
    url = f"{STORE_TASKS_BASE}/{slot_id}.json"
    for attempt in range(1, 5):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": _UA})
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = resp.read().decode("utf-8")
                if data and data.strip() != "null":
                    return json.loads(data)
                elif data and data.strip() == "null" and attempt < 4:
                    time.sleep(1.0)
                    continue
        except Exception as e:
            if attempt < 4:
                _log(f"⚠️ Slot fetch retry {attempt}/4 for {_mask_task(slot_id)}: {_safe_err(e)}", verbose=True)
                time.sleep(1.0)
            else:
                print(f"❌ Error fetching slot {_mask_task(slot_id)} after 4 attempts: {_safe_err(e)}")
    return {}


def update_slot_data(slot_id, updates):
    url = f"{STORE_TASKS_BASE}/{slot_id}.json"
    try:
        req = urllib.request.Request(
            url,
            data=json.dumps(updates).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PATCH"
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.status in (200, 204)
    except Exception as e:
        print(f"⚠️ Error updating slot {_mask_task(slot_id)}: {_safe_err(e)}")
        return False


_CURRENT_TASK_START = None
_CURRENT_HAD_CUSTOMER_INPUT = False
_CURRENT_TASK_META = {}


def update_task_result(task_id, status, image_b64=None, error=None, account_idx=None, switched_from=None, switch_reason=None):
    url = f"{STORE_TASKS_BASE}/{task_id}/result.json"
    report = {
        "taskId": task_id,
        "status": status,
        "completedAt": time.time()
    }
    if account_idx is not None:
        report["accountIndex"] = int(account_idx)
    if switched_from is not None:
        report["switchedFrom"] = int(switched_from)
        report["switchReason"] = switch_reason or "Redirected"
    if image_b64:
        report["imageBase64"] = image_b64
    if error:
        report["error"] = error

    try:
        req = urllib.request.Request(
            url,
            data=json.dumps(report).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PUT"
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            print(f"📡 Task {_mask_task(task_id)} result updated: {resp.status} ({status})")
    except Exception as e:
        print(f"⚠️ Error updating task result: {_safe_err(e)}")

    try:
        duration_sec = (time.time() - _CURRENT_TASK_START) if _CURRENT_TASK_START else None
        meta = _CURRENT_TASK_META if _CURRENT_TASK_META.get("taskId") == task_id else {}
        is_task_retry = bool(meta.get("isRetry", False))
        is_prewarm = bool(meta.get("isPrewarm", task_id.startswith("warm_")))
        parent_task_id = meta.get("parentTaskId")
        actual_acc_idx = account_idx if account_idx is not None else meta.get("accountIndex")
        dev_id = meta.get("deviceId", "")
        had_input_flag = bool(_CURRENT_HAD_CUSTOMER_INPUT or meta.get("hadCustomerInput", False))

        push_run_telemetry(
            task_id=task_id,
            status=status,
            account_idx=actual_acc_idx,
            duration_sec=duration_sec,
            is_retry=is_task_retry,
            is_prewarm=is_prewarm,
            parent_task_id=parent_task_id,
            error=error,
            device_id=dev_id,
            had_customer_input=had_input_flag
        )
    except Exception as e_tel:
        _log(f"⚠️ Telemetry push note: {_safe_err(e_tel)}", verbose=True)


def push_run_telemetry(task_id, status, account_idx=None, duration_sec=None, is_retry=False, is_prewarm=False, parent_task_id=None, error=None, device_id=None, had_customer_input=None, is_maintenance=False, is_probe=False, source_task_id=None, probe_note=None):
    """Writes execution metadata to telemetry store."""
    if not task_id:
        return
    if _CURRENT_TASK_META.get("taskId") == task_id:
        _CURRENT_TASK_META["lastStatus"] = str(status)
    try:
        run_id = os.environ.get("GITHUB_RUN_ID")
        repo = os.environ.get("GITHUB_REPOSITORY", "")
        html_url = f"https://github.com/{repo}/actions/runs/{run_id}" if (run_id and repo) else None

        telemetry_data = {
            "taskId": task_id,
            "deviceId": device_id or None,
            "runId": int(run_id) if (run_id and run_id.isdigit()) else None,
            "htmlUrl": html_url,
            "accountNumber": (int(account_idx) + 1) if account_idx is not None else None,
            "status": status,
            "durationSec": round(float(duration_sec), 2) if duration_sec is not None else None,
            "isRetry": bool(is_retry),
            "isPrewarm": bool(is_prewarm),
            "isMaintenance": True if is_maintenance else None,
            "isProbe": True if is_probe else None,
            "sourceTaskId": source_task_id or None,
            "probeNote": probe_note or None,
            "hadCustomerInput": bool(had_customer_input) if had_customer_input is not None else (not bool(is_prewarm) and not bool(is_maintenance) and not bool(is_probe)),
            "parentTaskId": parent_task_id or None,
            "error": _safe_err(error) if error else None,
            "timestamp": int(time.time() * 1000)
        }
        telemetry_data = {k: v for k, v in telemetry_data.items() if v is not None}

        tel_url = f"{STORE_BASE}/{_CFG['n_tel']}/{urllib.parse.quote(task_id)}.json"
        req = urllib.request.Request(
            tel_url,
            data=json.dumps(telemetry_data).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PUT"
        )
        with urllib.request.urlopen(req, timeout=10):
            print(f"📊 Telemetry saved for {_mask_task(task_id)}: status={status}, account={telemetry_data.get('accountNumber')}, duration={telemetry_data.get('durationSec')}s")

        if parent_task_id:
            parent_url = f"{STORE_BASE}/{_CFG['n_tel']}/{urllib.parse.quote(parent_task_id)}.json"
            patch_data = {"nextAttemptTaskId": task_id}
            req_p = urllib.request.Request(
                parent_url,
                data=json.dumps(patch_data).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="PATCH"
            )
            with urllib.request.urlopen(req_p, timeout=10):
                _log(f"🔗 Telemetry parent link saved: {_mask_task(parent_task_id)} -> {_mask_task(task_id)}", verbose=True)
    except Exception as e:
        print(f"⚠️ Error saving telemetry: {_safe_err(e)}")


def _read_store_leaf(sub_path, timeout=6):
    try:
        req = urllib.request.Request(f"{STORE_BASE}/{sub_path}", headers={"User-Agent": _UA})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8").strip()
            if raw and raw != "null":
                return json.loads(raw)
    except Exception:
        pass
    return None


def _verify_parent_retry_authorization(slot_id, device_id, parent_task_id):
    """Independently verifies that this retry task was authorized by the edge gateway."""
    clean_parent = str(parent_task_id or "").strip()
    clean_slot = str(slot_id or "").strip()
    if not clean_parent or not clean_slot:
        return False, "PARENT_TASK_REQUIRED: Missing parentTaskId for retry"

    m_par = re.search(r"_p(\d+)_", clean_parent, re.IGNORECASE)
    m_cur = re.search(r"_p(\d+)_", clean_slot, re.IGNORECASE)
    if m_par and m_cur and m_par.group(1) != m_cur.group(1):
        return False, "PERSON_MISMATCH: Retry target slot does not match parent"

    q_parent = urllib.parse.quote(clean_parent, safe="")
    tasks_node = _CFG["n_tasks"]
    p_status = _read_store_leaf(f"{tasks_node}/{q_parent}/status.json")
    if str(p_status or "").upper() != "COMPLETED":
        return False, "PARENT_NOT_COMPLETED: Parent task is not completed"

    p_retry_used = _read_store_leaf(f"{tasks_node}/{q_parent}/retryUsed.json")
    p_retry_tid = str(_read_store_leaf(f"{tasks_node}/{q_parent}/retryTaskId.json") or "").strip()
    if p_retry_used is not True or p_retry_tid != clean_slot:
        return False, "RETRY_NOT_AUTHORIZED: Server retry binding mismatch"

    p_dev = str(
        _read_store_leaf(f"{tasks_node}/{q_parent}/deviceId.json")
        or _read_store_leaf(f"{tasks_node}/{q_parent}/input/deviceId.json")
        or ""
    ).strip()
    if p_dev and p_dev != device_id:
        return False, "UNAUTHORIZED_RETRY_OWNERSHIP: Parent belongs to another device"

    p_created_raw = _read_store_leaf(f"{tasks_node}/{q_parent}/createdAt.json")
    try:
        p_created_ms = int(p_created_raw or 0)
        if 0 < p_created_ms < 100_000_000_000:
            p_created_ms *= 1000
    except Exception:
        p_created_ms = 0
    if p_created_ms > 0 and ((time.time() * 1000) - p_created_ms > 25 * 60 * 1000):
        return False, "RETRY_WINDOW_EXPIRED: Free retry window exceeded"

    return True, "VERIFIED_RETRY"


def verify_server_device_authorization(device_id, slot_id="", is_retry=False, parent_task_id=None):
    """Server-side device license, trial, credit, and verified-retry enforcement."""
    if not device_id:
        return False, "DEVICE_UNIDENTIFIED: Hardware device ID missing from task payload"

    dev_url = f"{STORE_BASE}/{_CFG['n_devs']}/{device_id}.json"
    try:
        req = urllib.request.Request(dev_url, headers={"User-Agent": _UA})
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read().decode("utf-8")
            if not raw or raw.strip() == "null":
                return False, "DEVICE_NOT_FOUND: Device is not registered on server"
            dev = json.loads(raw)
    except Exception as e:
        return False, f"DATABASE_ERROR: Unable to verify device on server ({_safe_err(e)})"

    if not isinstance(dev, dict):
        return False, "DEVICE_CORRUPT: Invalid record for device"

    if not dev.get("enabled", False):
        return False, "DEVICE_LOCKED: Hardware device is disabled or blocked by Administrator"

    now_ms = time.time() * 1000
    is_trial = dev.get("isTrial", False) is True
    trial_until = int(dev.get("trialUntil", 0) or 0)
    is_trial_active = is_trial and trial_until > 0 and now_ms <= trial_until

    if is_trial and trial_until > 0 and now_ms > trial_until:
        try:
            patch_req = urllib.request.Request(
                dev_url,
                data=json.dumps({"enabled": False, "lockReason": "TRIAL_EXPIRED"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="PATCH"
            )
            urllib.request.urlopen(patch_req, timeout=5)
        except Exception:
            pass
        return False, "TRIAL_EXPIRED: Free trial duration has expired on server"

    is_verified_retry = False
    if is_retry:
        ok_retry, retry_reason = _verify_parent_retry_authorization(slot_id, device_id, parent_task_id)
        if not ok_retry:
            return False, f"INVALID_RETRY: {retry_reason}"
        is_verified_retry = True
        _log(f"✅ Verified zero-credit retry binding for {_mask_task(slot_id)}", verbose=True)

    is_unlimited = dev.get("unlimited", False) is True
    if not is_unlimited and not is_trial_active and not is_verified_retry:
        credits = int(dev.get("photoCredits", dev.get("photoBalance", 0)) or 0)
        if credits <= 0:
            return False, "CREDITS_EXHAUSTED: Photo credits balance is 0 on server"

    _CURRENT_TASK_META["verifiedRetry"] = is_verified_retry
    _CURRENT_TASK_META["devicePlanFree"] = bool(is_unlimited or is_trial_active)
    _CURRENT_TASK_META["legacyBalance"] = int(dev.get("photoBalance", 0) or 0) if dev.get("photoCredits") is None else 0
    return True, "AUTHORIZED"


def deduct_server_device_credit(device_id):
    """Authoritative server-side credit deduction via ETag CAS."""
    if not device_id:
        return False
    credits_url = f"{STORE_BASE}/{_CFG['n_devs']}/{device_id}/photoCredits.json"
    try:
        if _CURRENT_TASK_META.get("deviceId") == device_id and "devicePlanFree" in _CURRENT_TASK_META:
            if _CURRENT_TASK_META["devicePlanFree"]:
                return True
            legacy_balance = int(_CURRENT_TASK_META.get("legacyBalance", 0))
        else:
            dev_url = f"{STORE_BASE}/{_CFG['n_devs']}/{device_id}.json"
            req = urllib.request.Request(dev_url, headers={"User-Agent": _UA})
            with urllib.request.urlopen(req, timeout=10) as r:
                raw = r.read().decode("utf-8")
                if not raw or raw.strip() == "null":
                    return False
                dev = json.loads(raw)
            if not isinstance(dev, dict):
                return False

            now_ms = time.time() * 1000
            is_trial_active = dev.get("isTrial", False) is True and int(dev.get("trialUntil", 0) or 0) > now_ms
            if dev.get("unlimited", False) is True or is_trial_active:
                return True

            legacy_balance = int(dev.get("photoBalance", 0) or 0) if dev.get("photoCredits") is None else 0

        import random
        max_attempts = 10
        for attempt in range(max_attempts):
            try:
                get_req = urllib.request.Request(
                    credits_url,
                    headers={_CFG["etag_h"]: "true", "User-Agent": _UA}
                )
                with urllib.request.urlopen(get_req, timeout=8) as resp:
                    etag = resp.headers.get("ETag")
                    raw_val = resp.read().decode("utf-8").strip()
                    if raw_val and raw_val != "null":
                        cur_credits = int(json.loads(raw_val) or 0)
                    else:
                        cur_credits = legacy_balance

                if cur_credits <= 0:
                    _log(f"⚠️ Device {_mask_device(device_id)} already at 0 credits; skipping decrement.", verbose=True)
                    return True

                new_credits = max(0, cur_credits - 1)
                put_headers = {"Content-Type": "application/json", "User-Agent": _UA}
                if etag:
                    put_headers["If-Match"] = etag

                put_req = urllib.request.Request(
                    credits_url,
                    data=json.dumps(new_credits).encode("utf-8"),
                    headers=put_headers,
                    method="PUT"
                )
                with urllib.request.urlopen(put_req, timeout=8):
                    _log(f"💳 Node state synced (CAS #{attempt + 1})", verbose=True)
                    return True

            except urllib.error.HTTPError as he:
                if he.code == 412:
                    sleep_time = random.uniform(0.06, 0.14) * (attempt + 1)
                    time.sleep(sleep_time)
                    continue
                raise

        print(f"⚠️ Node state sync exhausted {max_attempts} retries for {_mask_device(device_id)}")
        return False
    except Exception as e:
        _log(f"⚠️ Node state sync error: {_safe_err(e)}", verbose=True)
        return False


def mark_account_expired(account_idx):
    if account_idx is None:
        return
    try:
        expire_url = f"{STORE_STATUS_BASE}/acc_{account_idx}.json"
        req = urllib.request.Request(
            expire_url,
            data=json.dumps({"isExpired": True, "isBusy": False, "bookedBy": "", "bookedUntil": 0, "activeRunnerRepo": "", "freshCookie": None, "lastCookieSync": 0, "profileReady": False}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PATCH"
        )
        urllib.request.urlopen(req, timeout=5)
        _delete_portable_profile(account_idx)
        try:
            sec_del = urllib.request.Request(
                f"{STORE_SECRETS_BASE}/acc_{account_idx}.json",
                headers={"User-Agent": _UA},
                method="DELETE"
            )
            urllib.request.urlopen(sec_del, timeout=4)
        except Exception:
            pass
        print(f"⚠️ Marked Account #{int(account_idx)+1} as expired in pool.")

        acc_num = f"#{int(account_idx)+1}"
        now_str = datetime.now(_STUDIO_TZ).strftime("%I:%M %p, %d %b %Y")
        brand = _CFG.get("brand", "STUDIO")
        sent_consolidated = _evaluate_smart_harvester_alert(account_idx)
        if not sent_consolidated:
            dispatch_admin_alert(
                f"🔴 *{brand} - SESSION EXPIRED ALERT!* ⚠️\n"
                f"━━━━━━━━━━━━━━━━━━━━━━━\n"
                f"👤 *Account:* {acc_num} (`acc_{account_idx}`)\n"
                f"☁️ *Detected By:* Cloud Runner\n"
                f"🕒 *Time:* {now_str}\n"
                f"━━━━━━━━━━━━━━━━━━━━━━━\n"
                f"🛠️ *Action Required:* Please refresh this account's session on your PC Hub!"
            )
    except Exception as ex:
        print(f"Failed to mark expired: {_safe_err(ex)}")


def _evaluate_smart_harvester_alert(newly_expired_idx):
    """Consolidated Harvester trigger alert (2+ expired or >=10% or 3-in-15m wave; zero spam)."""
    try:
        now_ms = int(time.time() * 1000)
        today_str = get_studio_day_string()
        with urllib.request.urlopen(urllib.request.Request(f"{STORE_STATUS_BASE}.json", headers={"User-Agent": _UA}), timeout=6) as r:
            s_data = json.loads(r.read().decode("utf-8")) or {}
        if not isinstance(s_data, dict):
            return False

        max_img = int(s_data.get("maxImagesPerAccount") or s_data.get("max_images_per_account") or 3)
        expired_nums = []
        total_enabled = 0
        ready_cnt = 0
        rem_photos = 0

        for k, v in sorted(s_data.items()):
            if not str(k).startswith("acc_") or not isinstance(v, dict):
                continue
            if v.get("isDisabled"):
                continue
            total_enabled += 1
            idx_s = str(k)[4:]
            idx_i = int(idx_s) if idx_s.isdigit() else -1
            if v.get("isExpired"):
                if idx_i >= 0:
                    expired_nums.append((idx_i, f"#{idx_i + 1:02d}"))
                continue
            u = int(v.get("usage") or 0) if str(v.get("quotaDay") or "") == today_str else 0
            rem = max(0, max_img - u)
            rem_photos += rem
            if rem > 0 and not v.get("isBusy"):
                ready_cnt += 1

        expired_nums.sort(key=lambda x: x[0])
        exp_cnt = len(expired_nums)
        exp_labels = [x[1] for x in expired_nums]
        exp_pct = (exp_cnt / max(1, total_enabled)) * 100.0

        # Track 15-minute expiry wave
        wave_events = []
        try:
            with urllib.request.urlopen(urllib.request.Request(_alerts_store_url("expiry_wave.json"), headers={"User-Agent": _UA}), timeout=4) as rw:
                raw_w = json.loads(rw.read().decode("utf-8") or "[]")
                if isinstance(raw_w, list):
                    wave_events = [e for e in raw_w if isinstance(e, dict) and (now_ms - int(e.get("ts") or 0) <= 900_000)]
        except Exception:
            wave_events = []
        wave_events.append({"idx": int(newly_expired_idx), "ts": now_ms})
        distinct_wave = {int(e["idx"]) for e in wave_events if "idx" in e}
        try:
            urllib.request.urlopen(urllib.request.Request(
                _alerts_store_url("expiry_wave.json"),
                data=json.dumps(wave_events[-30:]).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="PUT"
            ), timeout=4)
        except Exception:
            pass

        is_wave = len(distinct_wave) >= 3
        is_critical = is_wave or (exp_cnt >= 2 and (exp_pct >= 25.0 or ready_cnt < 3))
        is_warning = (not is_critical) and (exp_cnt >= 2 or (total_enabled >= 5 and exp_pct >= 10.0))
        if not (is_warning or is_critical):
            return False

        sev = "critical" if is_critical else "warn"
        list_str = ", ".join(exp_labels[:12]) + (f" (+{exp_cnt - 12} more)" if exp_cnt > 12 else "")
        cap_total = total_enabled * max_img
        summary = f"{exp_cnt}/{total_enabled} accounts expired ({list_str}) • Quota left: {rem_photos}/{cap_total}"
        if is_wave:
            summary = f"Sudden wave ({len(distinct_wave)} expired in 15m) • " + summary

        alert_obj = {
            "id": "harvester_needed",
            "type": "harvester_needed",
            "severity": sev,
            "title": f"🌾 Run Harvester {'NOW' if is_critical else 'Soon'} ({exp_cnt} Expired)",
            "summary": summary,
            "diffs": [f"Expired Accounts: {list_str}", f"Ready Accounts: {ready_cnt}", f"Remaining Quota: {rem_photos}/{cap_total}"],
            "expiredCount": exp_cnt,
            "source": "harvester_watchdog",
            "createdAt": now_ms,
            "acknowledged": False,
        }
        try:
            urllib.request.urlopen(urllib.request.Request(
                _alerts_store_url("active/harvester_needed.json"),
                data=json.dumps(alert_obj, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="PUT"
            ), timeout=5)
        except Exception:
            pass

        meta = {}
        try:
            with urllib.request.urlopen(urllib.request.Request(_alerts_store_url("harvester_alert_meta.json"), headers={"User-Agent": _UA}), timeout=4) as rm:
                m_val = json.loads(rm.read().decode("utf-8") or "{}")
                if isinstance(m_val, dict):
                    meta = m_val
        except Exception:
            meta = {}

        last_sent = int(meta.get("lastSentAt") or 0)
        last_cnt = int(meta.get("lastExpiredCount") or 0)
        last_sev = str(meta.get("lastSeverity") or "")
        should_send_wa = (
            last_sent == 0
            or (sev == "critical" and last_sev != "critical")
            or (exp_cnt >= last_cnt + 2)
            or (now_ms - last_sent >= 7_200_000)
        )
        if not should_send_wa:
            return True

        brand = _CFG.get("brand", "STUDIO")
        head_icon = "🚨" if is_critical else "⚠️"
        wave_line = f"🌊 *Alert:* Sudden wave — {len(distinct_wave)} accounts expired in last 15 min!\n" if is_wave else ""
        dispatch_admin_alert(
            f"{head_icon} *{brand} - RUN COOKIE HARVESTER {'NOW' if is_critical else 'SOON'}!* 🌾\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"🔴 *Expired Accounts ({exp_cnt}/{total_enabled}):* {list_str}\n"
            f"{wave_line}"
            f"🟢 *Ready Accounts Left:* {ready_cnt}\n"
            f"📊 *Remaining Daily Quota:* {rem_photos}/{cap_total} Photos\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"🛠️ Run Harvester on your PC Hub to restore expired sessions."
        )
        try:
            urllib.request.urlopen(urllib.request.Request(
                _alerts_store_url("harvester_alert_meta.json"),
                data=json.dumps({"lastSentAt": now_ms, "lastExpiredCount": exp_cnt, "lastSeverity": sev}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="PUT"
            ), timeout=4)
        except Exception:
            pass
        return True
    except Exception:
        return False


def _report_runner_runtime_health(kind, account_idx=None, err_detail=""):
    """Tracks runner infra health; auto-freezes ONLY after 5 consecutive infra fails across >=2 accounts."""
    repo = str(os.environ.get("GITHUB_REPOSITORY") or "").strip()
    if not repo:
        return
    try:
        r_key = re.sub(r"[^a-z0-9_-]", "_", repo.lower())
        url = _alerts_store_url(f"runner_health/{r_key}.json")
        cur = {}
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": _UA}), timeout=4) as r:
                raw = r.read().decode("utf-8").strip()
                if raw and raw != "null":
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict):
                        cur = parsed
        except Exception:
            cur = {}

        now_ms = int(time.time() * 1000)
        cur["repo"] = repo
        just_froze = False

        if kind == "ok":
            cur["lastSuccessAt"] = now_ms
            if int(cur.get("consecutiveRuntimeFails") or 0) > 0 or int(cur.get("consecutiveApiFails") or 0) > 0:
                cur["consecutiveRuntimeFails"] = 0
                cur["consecutiveApiFails"] = 0
                cur["failedAccounts"] = []
                cur["lastError"] = ""
            else:
                return
        elif kind == "infra_fail":
            cur["consecutiveRuntimeFails"] = int(cur.get("consecutiveRuntimeFails") or 0) + 1
            cur["lastError"] = _safe_err(err_detail)[:180]
            cur["lastFailAt"] = now_ms
            f_accs = list(cur.get("failedAccounts") or [])
            if account_idx is not None:
                a_tag = f"acc_{int(account_idx)}"
                if a_tag not in f_accs:
                    f_accs.append(a_tag)
            cur["failedAccounts"] = f_accs[-20:]
            if cur["consecutiveRuntimeFails"] >= 5 and len(cur["failedAccounts"]) >= 2 and not cur.get("frozen"):
                cur["frozen"] = True
                cur["frozenAt"] = now_ms
                cur["freezeReason"] = (
                    f"{cur['consecutiveRuntimeFails']}x consecutive infra failures across "
                    f"{len(cur['failedAccounts'])} accounts ({cur['lastError']})"
                )
                just_froze = True
        else:
            return

        urllib.request.urlopen(urllib.request.Request(
            url,
            data=json.dumps(cur, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PUT"
        ), timeout=5)

        if just_froze:
            short_name = repo.split("/")[-1]
            alert_obj = {
                "id": f"gh_freeze_{r_key}",
                "type": "runner_frozen",
                "severity": "critical",
                "title": f"❄️ Runner Auto-Frozen: {short_name}",
                "summary": f"{cur['freezeReason']} — Traffic shifted to healthy runners.",
                "diffs": [f"Node: {repo}", f"Reason: {cur['freezeReason']}", "Status: Frozen until Admin clicks Resume or Delete"],
                "repo": repo,
                "source": "runtime_watchdog",
                "createdAt": now_ms,
                "acknowledged": False,
            }
            urllib.request.urlopen(urllib.request.Request(
                _alerts_store_url(f"active/gh_freeze_{r_key}.json"),
                data=json.dumps(alert_obj, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="PUT"
            ), timeout=5)
            brand = _CFG.get("brand", "STUDIO")
            dispatch_admin_alert(
                f"❄️ *{brand} - RUNNER NODE AUTO-FROZEN*\n"
                f"━━━━━━━━━━━━━━━━━━━━━━━\n"
                f"🐙 *Node:* `{repo}`\n"
                f"⚠️ *Reason:* {cur['freezeReason']}\n"
                f"⚡ *Failover:* New jobs auto-routed to other healthy runners.\n"
                f"━━━━━━━━━━━━━━━━━━━━━━━\n"
                f"Open Admin Suite to inspect logs and Resume or Delete."
            )
    except Exception:
        pass


def get_studio_day_string():
    """Returns today's date in configured studio timezone."""
    return datetime.now(_STUDIO_TZ).strftime("%Y-%m-%d")


def has_reset_time_passed(reset_time_str, rate_limited_at_ms=0):
    if not reset_time_str or not isinstance(reset_time_str, str):
        return False
    try:
        clean_str = reset_time_str.strip().upper()
        now_local = datetime.now(_STUDIO_TZ)

        m = re.match(r"^(\d{1,2}):(\d{2})\s*(AM|PM)?$", clean_str)
        if not m:
            return False

        hour = int(m.group(1))
        minute = int(m.group(2))
        ampm = m.group(3)

        if ampm:
            if ampm == "PM" and hour < 12:
                hour += 12
            elif ampm == "AM" and hour == 12:
                hour = 0

        target_dt = now_local.replace(hour=hour, minute=minute, second=0, microsecond=0)

        if rate_limited_at_ms and int(rate_limited_at_ms) > 0:
            rl_dt = datetime.fromtimestamp(int(rate_limited_at_ms) / 1000.0, tz=_STUDIO_TZ)
            target_candidate = rl_dt.replace(hour=hour, minute=minute, second=0, microsecond=0)
            if target_candidate < rl_dt:
                target_candidate += timedelta(days=1)
            return now_local >= target_candidate
        return now_local >= target_dt
    except Exception:
        return False


def mark_account_rate_limited(account_idx, reset_time=None):
    if account_idx is None:
        return
    try:
        today_str = get_studio_day_string()
        max_images = get_max_images_per_account(default=3)

        acc_url = f"{STORE_STATUS_BASE}/acc_{account_idx}.json"
        now_ms = int(time.time() * 1000)
        patch_payload = {
            "usage": max_images,
            "quotaDay": today_str,
            "isBusy": False,
            "bookedBy": "",
            "bookedUntil": 0,
            "resetTime": reset_time or "",
            "lastBlockedProbeTime": now_ms,
            "rateLimitedAt": now_ms,
        }

        req = urllib.request.Request(
            acc_url,
            data=json.dumps(patch_payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PATCH"
        )
        urllib.request.urlopen(req, timeout=5)
        print(f"⚠️ Marked Account #{int(account_idx)+1} rate limited (usage={max_images}, resetTime={reset_time})")
    except Exception as ex:
        print(f"Failed to mark rate limit: {_safe_err(ex)}")


def atomic_lock_account(account_idx, slot_id, device_id=""):
    if account_idx is None:
        return
    try:
        now_ms = int(time.time() * 1000)
        acc_url = f"{STORE_STATUS_BASE}/acc_{account_idx}.json"
        payload = {
            "bookedBy": f"cloud_runner_{slot_id}_{device_id}" if device_id else f"cloud_runner_{slot_id}",
            "bookedUntil": now_ms + 180_000,
            "lastUsed": now_ms,
            "lastHeartbeat": now_ms,
            "isBusy": True
        }
        if device_id:
            payload["lastDevice"] = device_id
        req = urllib.request.Request(
            acc_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PATCH"
        )
        urllib.request.urlopen(req, timeout=5)
        print(f"🔒 Locked Account #{int(account_idx)+1} for Slot {_mask_task(slot_id)} (isBusy=True)")
    except Exception as e:
        print(f"⚠️ Failed to lock Account #{int(account_idx)+1}: {_safe_err(e)}")


def atomic_unlock_account(account_idx, slot_id, soft_block=False):
    if account_idx is None:
        return
    try:
        try:
            req_chk = urllib.request.Request(f"{STORE_STATUS_BASE}/acc_{account_idx}.json", headers={"User-Agent": _UA})
            with urllib.request.urlopen(req_chk, timeout=4) as r_chk:
                stat_obj = json.loads(r_chk.read().decode("utf-8")) or {}
                booked_by = str(stat_obj.get("bookedBy", ""))
                booked_until = int(stat_obj.get("bookedUntil", 0))
                now_ms = int(time.time() * 1000)
                if booked_by and (slot_id not in booked_by) and (booked_until > now_ms):
                    _log(f"ℹ️ Account #{int(account_idx)+1} is active for '{_mask_task(booked_by)}'; skipping unlock.", verbose=True)
                    return
        except Exception:
            pass

        acc_url = f"{STORE_STATUS_BASE}/acc_{account_idx}.json"
        payload = {
            "bookedBy": "",
            "bookedUntil": 0,
            "isBusy": False,
            "activeRunnerRepo": ""
        }
        if soft_block:
            payload["lastBlockedAt"] = int(time.time() * 1000)
        req = urllib.request.Request(
            acc_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PATCH"
        )
        with urllib.request.urlopen(req, timeout=5):
            pass
        sb_note = " + 90s soft-cooldown" if soft_block else ""
        print(f"🔓 Released lock on Account #{int(account_idx)+1} for Slot {_mask_task(slot_id)} (isBusy=False{sb_note})")
    except Exception as e:
        print(f"⚠️ Failed to unlock Account #{int(account_idx)+1}: {_safe_err(e)}")


def find_and_lock_next_account(slot_id, exclude_indices=None, device_id=""):
    if exclude_indices is None:
        exclude_indices = set()
    else:
        exclude_indices = set(exclude_indices)

    _log(f"🔄 Finding next eligible account (excluding: {exclude_indices})...", verbose=True)
    today_str = get_studio_day_string()
    start_wait = time.time()
    max_wait_seconds = 45

    while True:
        now_ms = int(time.time() * 1000)
        try:
            req = urllib.request.Request(f"{STORE_STATUS_BASE}.json", headers={"User-Agent": _UA})
            with urllib.request.urlopen(req, timeout=8) as resp:
                status_data = json.loads(resp.read().decode("utf-8")) or {}

            max_images = int(status_data.get("maxImagesPerAccount", status_data.get("max_images_per_account", 3)))
            accounts = get_decrypted_pool()
            total_accounts = len(accounts)

            candidates = []
            busy_count = 0

            clean_dev = str(device_id or "").strip()
            strict_map = (status_data.get("routingMeta") or {}).get("strictDevices") or {}
            has_own_ded = bool(clean_dev and any(
                str((status_data.get(f"acc_{j}") or {}).get("dedicatedDeviceId") or "").strip() == clean_dev
                for j in range(total_accounts)
            ))
            is_strict_dev = bool(clean_dev and strict_map.get(clean_dev) and has_own_ded)

            for i in range(total_accounts):
                if i in exclude_indices:
                    continue
                acc_info = status_data.get(f"acc_{i}", {})
                if acc_info.get("isExpired", False) or acc_info.get("isDisabled", False):
                    continue
                ded_dev = str(acc_info.get("dedicatedDeviceId") or "").strip()
                if ded_dev and ded_dev != str(device_id or "").strip():
                    continue
                if is_strict_dev and ded_dev != clean_dev:
                    continue

                booked_until = int(acc_info.get("bookedUntil", 0))
                booked_by = acc_info.get("bookedBy", "")
                if booked_until > now_ms:
                    is_our_slot = booked_by.startswith(f"cloud_runner_{slot_id}")
                    is_pre_reserved = bool(device_id and (booked_by == f"cloud_runner_{device_id}" or booked_by.startswith(f"cloud_runner_{device_id}_p")))
                    if not (is_our_slot or is_pre_reserved):
                        busy_count += 1
                        continue
                    if not is_our_slot and acc_info.get("isBusy", False):
                        busy_count += 1
                        continue

                q_day = acc_info.get("quotaDay", "")
                usage = int(acc_info.get("usage", 0)) if q_day == today_str else 0
                remaining = max(0, max_images - usage)

                reset_time_str = acc_info.get("resetTime", "")
                if remaining == 0 and reset_time_str:
                    rl_time = acc_info.get("lastBlockedProbeTime") or acc_info.get("rateLimitedAt", 0)
                    if has_reset_time_passed(reset_time_str, rl_time):
                        usage = 0
                        remaining = max_images
                        try:
                            acc_patch = {"resetTime": "", "usage": 0}
                            req_p = urllib.request.Request(
                                f"{STORE_STATUS_BASE}/acc_{i}.json",
                                data=json.dumps(acc_patch).encode("utf-8"),
                                headers={"Content-Type": "application/json"},
                                method="PATCH"
                            )
                            urllib.request.urlopen(req_p, timeout=5)
                            _log(f"⏰ Cooldown cleared on Account #{i + 1}", verbose=True)
                        except Exception as e_cd:
                            _log(f"⚠️ Cooldown patch error for acc_{i}: {_safe_err(e_cd)}", verbose=True)

                if remaining > 0:
                    last_blocked_at = int(acc_info.get("lastBlockedAt", 0) or 0)
                    is_soft_blocked = 1 if (last_blocked_at > 0 and (now_ms - last_blocked_at) < 300_000) else 0
                    last_used = int(acc_info.get("lastUsed", 0) or 0)
                    is_recent_cool = 1 if (last_used > 0 and (now_ms - last_used) < 360_000) else 0
                    candidates.append((is_soft_blocked, is_recent_cool, -remaining, last_used, i))

            if candidates:
                candidates.sort()
                top_sb, top_rc, top_nrem, top_lu, _ = candidates[0]
                best_candidates = [
                    idx for sb, rc, nrem, lu, idx in candidates
                    if sb == top_sb and rc == top_rc and nrem == top_nrem and lu == top_lu
                ]
                import random
                chosen_idx = random.choice(best_candidates)
            else:
                chosen_idx = None

            if chosen_idx is not None:
                atomic_lock_account(chosen_idx, slot_id, device_id)
                print(f"✅ Switched to Account #{chosen_idx + 1}")
                return chosen_idx, get_active_session_blob(chosen_idx)

            elapsed = time.time() - start_wait
            if busy_count > 0 and elapsed < max_wait_seconds:
                wait_step = min(4, max(2, int(max_wait_seconds - elapsed)))
                _log(f"⏳ Queue wait: {busy_count} busy ({int(elapsed)}s/{max_wait_seconds}s)...", verbose=True)
                time.sleep(wait_step)
                continue

            return None, ""
        except Exception as e:
            print(f"⚠️ Pool scan error: {_safe_err(e)}")
            return None, ""

    return None, ""


def check_auth_expired(page):
    try:
        current_url = (page.url or "").lower()
        if any(tok in current_url for tok in _CFG.get("a_urls", [])):
            return "Redirected to auth login endpoint"
        a_modal = _CFG.get("a_modal")
        if a_modal and page.locator(a_modal).count() > 0:
            if page.locator(a_modal).first.is_visible():
                return "Unauthorized auth modal displayed"
        a_btn = _CFG.get("a_btn")
        if a_btn:
            login_btn = page.locator(a_btn).first
            if login_btn.count() > 0 and login_btn.is_visible():
                return "Prominent login control visible"
        a_oauth = _CFG.get("a_oauth")
        if a_oauth:
            oauth_btn = page.locator(a_oauth).first
            if oauth_btn.count() > 0 and oauth_btn.is_visible():
                return "Auth sign-in screen displayed"
        a_head = _CFG.get("a_head")
        if a_head:
            login_heading = page.locator(a_head).first
            if login_heading.count() > 0 and login_heading.is_visible():
                return "Auth heading screen displayed"
    except Exception:
        pass
    return None


_CACHED_IP_TZ = None


def detect_ip_timezone(default="America/New_York"):
    """Detects this runner IP's real IANA timezone so Chrome never leaks UTC."""
    global _CACHED_IP_TZ
    if _CACHED_IP_TZ:
        return _CACHED_IP_TZ
    endpoints = (
        ("https://ipwho.is/", ("timezone", "id")),
        ("http://ip-api.com/json/?fields=timezone", ("timezone",)),
    )
    for url, keys in endpoints:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": _UA})
            with urllib.request.urlopen(req, timeout=2.5) as resp:
                val = json.loads(resp.read().decode("utf-8")) or {}
                for k in keys:
                    val = val.get(k) if isinstance(val, dict) else None
                if isinstance(val, str) and "/" in val and val.upper() != "UTC":
                    _CACHED_IP_TZ = val.strip()
                    return _CACHED_IP_TZ
        except Exception:
            continue
    _CACHED_IP_TZ = default
    return _CACHED_IP_TZ


def _load_sync_playwright():
    try:
        from patchright.sync_api import sync_playwright
        return sync_playwright
    except ImportError:
        from playwright.sync_api import sync_playwright
        return sync_playwright


def _launch_stealth_context(p, user_data_dir):
    """Launches authentic headed Chrome on Xvfb (portable persistent profile, IP-matched TZ, zero custom JS overrides)."""
    use_headless = sys.platform.startswith("linux") and not os.environ.get("DISPLAY")
    browser_tz = detect_ip_timezone()
    return p.chromium.launch_persistent_context(
        user_data_dir=user_data_dir,
        channel="chrome",
        headless=use_headless,
        no_viewport=True,
        locale="en-US",
        timezone_id=browser_tz,
        args=[
            "--password-store=basic",
            "--no-sandbox",
            "--disable-setuid-sandbox",
            "--disable-dev-shm-usage",
            "--window-size=1280,850",
        ]
    )


def _open_account_context(p, account_idx, raw_cookie, dir_prefix="studio_prof_"):
    """Opens a persistent Chrome context from stored portable profile, or auto-bootstraps from session seed."""
    seed_ts = _get_account_seed_ts(account_idx)
    user_data_dir = tempfile.mkdtemp(prefix=f"{dir_prefix}a{int(account_idx)}_")
    prof_ok, used_seed_ts, prof_reason = _download_portable_profile(account_idx, user_data_dir, expected_seed_ts=seed_ts)
    context = _launch_stealth_context(p, user_data_dir)
    page = context.pages[0] if context.pages else context.new_page()
    if prof_ok:
        print(f"🧳 Account #{int(account_idx)+1}: Opened Portable Chrome Profile (zero injection)")
        return context, page, user_data_dir, True, (used_seed_ts or seed_ts)
    inject_session_to_context(context, raw_cookie, page=page)
    print(f"🛠️ Account #{int(account_idx)+1}: Auto-bootstrapping Portable Profile ({prof_reason})...")
    return context, page, user_data_dir, False, seed_ts


def detect_gate_challenge(page):
    """Detects bot verification / interstitial gates."""
    try:
        title = (page.title() or "").strip().lower()
        if any(tok in title for tok in _CFG.get("g_titles", [])):
            return f"Gate challenge title detected"
        g_dom = _CFG.get("g_dom")
        if g_dom and page.locator(g_dom).first.count() > 0:
            return "Gate challenge DOM detected"
    except Exception:
        pass
    return None


def wait_through_gate_challenge(page, max_wait_sec=12.0):
    """Waits through transient JS bot challenge up to max_wait_sec."""
    t0 = time.time()
    last_detected = None
    while (time.time() - t0) < max_wait_sec:
        last_detected = detect_gate_challenge(page)
        if not last_detected:
            return None
        time.sleep(1.0)
    return last_detected


def _convert_browser_clock_to_studio_tz(reset_time_str):
    """Converts browser-local 'HH:MM AM/PM' string into configured studio timezone (_STUDIO_TZ)."""
    if not reset_time_str or not isinstance(reset_time_str, str):
        return ""
    m = re.match(r"^(\d{1,2}):(\d{2})\s*(AM|PM)?$", reset_time_str.strip().upper())
    if not m:
        return reset_time_str.strip()
    hour, minute, ampm = int(m.group(1)), int(m.group(2)), m.group(3)
    if ampm == "PM" and hour < 12:
        hour += 12
    elif ampm == "AM" and hour == 12:
        hour = 0
    try:
        tz_name = str(detect_ip_timezone() or "UTC").strip()
        if tz_name.upper() in ("UTC", "ETC/UTC", "GMT"):
            b_tz = timezone.utc
        else:
            from zoneinfo import ZoneInfo
            b_tz = ZoneInfo(tz_name)
        now_b = datetime.now(b_tz)
        cand = now_b.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if cand < now_b - timedelta(minutes=5):
            cand += timedelta(days=1)
        studio_dt = cand.astimezone(_STUDIO_TZ)
        return studio_dt.strftime("%I:%M %p").lstrip("0")
    except Exception:
        return reset_time_str.strip()


def _extract_cookie_schema_snapshot(raw_cookies, skip_names=None, allowed_domains=None, req_cookies=None, tok_prefix=""):
    """Extracts metadata-only cookie schema (NEVER stores cookie values or tokens)."""
    skip_set = set(skip_names or ())
    allowed = tuple(allowed_domains or ())
    req_list = list(req_cookies or ())
    entries = {}
    raw_dom_map = {}
    session_chunks = 0
    seen_chunk_names = set()

    for c in (raw_cookies or []):
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "").strip()
        val = str(c.get("value") or "").strip()
        dom = str(c.get("domain") or "").strip().lower()
        if not name or not val or name in skip_set:
            continue
        if allowed and dom and not any(d in dom for d in allowed):
            continue

        is_host_only = bool(c.get("hostOnly") is True or c.get("host_only") is True or name.startswith("__Host-") or not dom.startswith("."))
        dom_type = "host" if is_host_only else "dot"
        same_site = _normalize_same_site(c.get("sameSite", c.get("same_site"))) or "Lax"
        http_only = bool(c.get("httpOnly", c.get("http_only", False)))

        if name not in entries or _prefer_dot_domain(raw_dom_map.get(name, ""), dom, name):
            entries[name] = {
                "domainType": dom_type,
                "sameSite": same_site,
                "httpOnly": http_only,
            }
            raw_dom_map[name] = dom

        if tok_prefix and tok_prefix in name:
            seen_chunk_names.add(name)

    session_chunks = len(seen_chunk_names)
    present_names = set(entries.keys())
    missing_req = []
    for rq in req_list:
        if rq in present_names or any(n.startswith(rq) for n in present_names):
            continue
        missing_req.append(rq)

    return {
        "required": req_list,
        "missingRequired": missing_req,
        "sessionChunks": session_chunks,
        "entries": {k: entries[k] for k in sorted(entries.keys())},
    }


def _compute_drift_diffs(baseline: dict, snapshot: dict) -> list:
    """Compares live Zero-AI metadata snapshot against stored baseline; returns human-readable diff strings."""
    diffs = []
    if not isinstance(baseline, dict) or not isinstance(snapshot, dict):
        return diffs

    base_ck = baseline.get("cookieSchema") if isinstance(baseline.get("cookieSchema"), dict) else {}
    cur_ck = snapshot.get("cookieSchema") if isinstance(snapshot.get("cookieSchema"), dict) else {}

    for m_ck in (cur_ck.get("missingRequired") or []):
        diffs.append(f"Cookie missing: {m_ck}")

    base_chunks = int(base_ck.get("sessionChunks") or 0)
    cur_chunks = int(cur_ck.get("sessionChunks") or 0)
    if base_chunks > 0 and cur_chunks != base_chunks:
        diffs.append(f"Cookie sessionChunks changed: {base_chunks} -> {cur_chunks}")

    base_entries = base_ck.get("entries") if isinstance(base_ck.get("entries"), dict) else {}
    cur_entries = cur_ck.get("entries") if isinstance(cur_ck.get("entries"), dict) else {}
    tracked = set(cur_ck.get("required") or []) | {k for k in base_entries.keys() if k in cur_entries}
    for ck_name in sorted(base_entries.keys()):
        if ck_name not in cur_entries:
            if any(ck_name.startswith(rq) for rq in (base_ck.get("required") or [])):
                diffs.append(f"Tracked cookie disappeared: {ck_name}")
            continue
        b_e = base_entries[ck_name] or {}
        c_e = cur_entries[ck_name] or {}
        if ck_name in tracked and b_e.get("domainType") and c_e.get("domainType") and b_e.get("domainType") != c_e.get("domainType"):
            diffs.append(f"Cookie {ck_name} domainType changed: {b_e.get('domainType')} -> {c_e.get('domainType')}")
        if ck_name in tracked and b_e.get("httpOnly") is not None and c_e.get("httpOnly") is not None and bool(b_e.get("httpOnly")) != bool(c_e.get("httpOnly")):
            diffs.append(f"Cookie {ck_name} httpOnly changed: {b_e.get('httpOnly')} -> {c_e.get('httpOnly')}")

    base_api = set(baseline.get("apiKeys") or [])
    cur_api = set(snapshot.get("apiKeys") or [])
    if base_api and cur_api:
        for ak in sorted(base_api - cur_api):
            diffs.append(f"Session API key missing: {ak}")

    base_dom = baseline.get("domKeys")
    cur_dom_map = snapshot.get("domKeys") if isinstance(snapshot.get("domKeys"), dict) else {}
    if isinstance(base_dom, list):
        for dk in base_dom:
            if cur_dom_map and cur_dom_map.get(dk) is False:
                diffs.append(f"DOM selector missing: {dk}")
    elif isinstance(base_dom, dict):
        for dk, was_ok in base_dom.items():
            if was_ok and cur_dom_map.get(dk) is False:
                diffs.append(f"DOM selector missing: {dk}")

    return diffs


def _alerts_store_url(sub_path: str) -> str:
    node = str(_CFG.get("n_alerts") or "studio_system_alerts").strip("/")
    clean_sub = str(sub_path or "").strip("/")
    return f"{STORE_BASE}/{node}/{clean_sub}" if clean_sub else f"{STORE_BASE}/{node}.json"


def _build_drift_snapshot(page, context, session_payload=None) -> dict:
    raw_cookies = context.cookies() if context else []
    ck_tok = _CFG.get("ck_tok") or []
    tok_prefix = ck_tok[0] if ck_tok else ""
    req_ck = _CFG.get("drift_req_ck") or ([tok_prefix] if tok_prefix else [])
    cookie_schema = _extract_cookie_schema_snapshot(
        raw_cookies,
        skip_names=_CFG.get("skip_ck", []),
        allowed_domains=_CFG.get("c_doms", []),
        req_cookies=req_ck,
        tok_prefix=tok_prefix,
    )

    req_api_keys = list(_CFG.get("drift_api_keys") or [])
    if isinstance(session_payload, dict) and session_payload:
        api_keys = sorted(str(k) for k in session_payload.keys() if (not req_api_keys or k in req_api_keys or k in ("user", "accessToken", "expires")))
    else:
        api_keys = []

    dom_status = {}
    if page is not None:
        for dk in ("sel_comp", "sel_plus"):
            sel = _CFG.get(dk, "")
            try:
                dom_status[dk] = bool(sel and page.locator(sel).first.count() > 0)
            except Exception:
                dom_status[dk] = False
        try:
            f_nc = _CFG.get("sel_file_nc", "")
            f_all = _CFG.get("sel_file", "")
            has_f = bool((f_nc and page.locator(f_nc).first.count() > 0) or (f_all and page.locator(f_all).first.count() > 0))
            dom_status["sel_file"] = has_f
        except Exception:
            dom_status["sel_file"] = False

        # Probe menu check cleanly (press Escape right after)
        if dom_status.get("sel_plus"):
            try:
                p_btn = page.locator(_CFG["sel_plus"]).first
                if p_btn.is_visible():
                    p_btn.click(timeout=3000)
                    page.wait_for_timeout(600)
                    for mk in ("sel_probe_item", "i_menu"):
                        msel = _CFG.get(mk, "")
                        try:
                            dom_status[mk] = bool(msel and page.locator(msel).first.count() > 0)
                        except Exception:
                            dom_status[mk] = False
                    try:
                        page.keyboard.press("Escape")
                    except Exception:
                        pass
            except Exception:
                pass

    schema_hash = hashlib.sha256(
        json.dumps(
            {"cookieSchema": cookie_schema, "apiKeys": api_keys, "domKeys": dom_status},
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()

    return {
        "seededAt": int(time.time() * 1000),
        "schemaHash": schema_hash,
        "cookieSchema": cookie_schema,
        "apiKeys": api_keys,
        "domKeys": dom_status,
    }


def report_system_drift(diffs: list, source: str = "runtime", snapshot: dict = None):
    """Persists drift status + deduplicated active alert & sends WhatsApp alert once per unique drift hash."""
    if not STORE_BASE:
        return
    now_ms = int(time.time() * 1000)
    clean_diffs = [str(d).strip() for d in (diffs or []) if str(d).strip()]
    is_drift = len(clean_diffs) > 0
    summary = " | ".join(clean_diffs[:4]) if is_drift else "All cookies, session API & DOM selectors match baseline"

    try:
        status_payload = {
            "state": "drift" if is_drift else "healthy",
            "lastCheckedAt": now_ms,
            "lastSource": source,
            "diffCount": len(clean_diffs),
            "lastSummary": summary,
        }
        if isinstance(snapshot, dict):
            status_payload["lastSnapshot"] = snapshot
        req_st = urllib.request.Request(
            _alerts_store_url("status.json"),
            data=json.dumps(status_payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PATCH"
        )
        urllib.request.urlopen(req_st, timeout=6)
    except Exception as e_st:
        _log(f"⚠️ Drift status update error: {_safe_err(e_st)}", verbose=True)

    if not is_drift:
        return

    drift_hash = hashlib.sha256("|".join(sorted(clean_diffs)).encode("utf-8")).hexdigest()[:12]
    drift_id = f"drift_{drift_hash}"
    already_active = False
    try:
        req_chk = urllib.request.Request(_alerts_store_url(f"active/{drift_id}.json"), headers={"User-Agent": _UA})
        with urllib.request.urlopen(req_chk, timeout=5) as r_c:
            raw_c = r_c.read().decode("utf-8").strip()
            if raw_c and raw_c != "null":
                already_active = True
    except Exception:
        pass

    if already_active:
        print(f"ℹ️ [DRIFT] Known active drift {drift_id} already reported; skipping duplicate alert.")
        return

    alert_obj = {
        "id": drift_id,
        "type": "system_drift",
        "severity": "critical",
        "title": "Upstream Cookie / DOM Drift Detected",
        "summary": summary,
        "diffs": clean_diffs,
        "source": source,
        "createdAt": now_ms,
        "acknowledged": False,
    }
    try:
        req_put = urllib.request.Request(
            _alerts_store_url(f"active/{drift_id}.json"),
            data=json.dumps(alert_obj, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PUT"
        )
        urllib.request.urlopen(req_put, timeout=6)
    except Exception as e_put:
        _log(f"⚠️ Drift alert save error: {_safe_err(e_put)}", verbose=True)

    brand = _CFG.get("brand", "STUDIO")
    diff_lines = "\n".join(f"• {d}" for d in clean_diffs[:6])
    dispatch_admin_alert(
        f"🚨 *{brand} - SYSTEM DRIFT DETECTED*\n"
        f"══════════════════════════════\n"
        f"🛰️ *Source:* {source}\n"
        f"🔍 *Changes Detected ({len(clean_diffs)}):*\n{diff_lines}\n"
        f"══════════════════════════════\n"
        f"Open Admin Suite → Bell 🔔 or Security Audit to review or Accept New Baseline."
    )


def run_zero_ai_drift_check(page, context, session_payload=None, source="nightly_maintenance"):
    """Runs 0-AI metadata check on cookies, session API keys & DOM selectors against Firebase baseline."""
    try:
        snapshot = _build_drift_snapshot(page, context, session_payload=session_payload)
        baseline = None
        try:
            req_b = urllib.request.Request(_alerts_store_url("drift_baseline.json"), headers={"User-Agent": _UA})
            with urllib.request.urlopen(req_b, timeout=5) as rb:
                raw_b = rb.read().decode("utf-8").strip()
                if raw_b and raw_b != "null":
                    baseline = json.loads(raw_b)
        except Exception:
            baseline = None

        if not isinstance(baseline, dict) or not baseline.get("cookieSchema"):
            # First-time baseline seed if healthy; otherwise emit initial drift diffs
            ck_ok = len((snapshot.get("cookieSchema") or {}).get("missingRequired") or []) == 0
            dom_map = snapshot.get("domKeys") or {}
            dom_ok = all(dom_map.get(k) is True for k in ("sel_comp", "sel_file", "sel_plus") if k in dom_map)
            req_api = set(_CFG.get("drift_api_keys") or ())
            api_ok = not req_api or req_api.issubset(set(snapshot.get("apiKeys") or []))
            if ck_ok and dom_ok and api_ok:
                try:
                    req_seed = urllib.request.Request(
                        _alerts_store_url("drift_baseline.json"),
                        data=json.dumps(snapshot, ensure_ascii=False).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="PUT"
                    )
                    urllib.request.urlopen(req_seed, timeout=6)
                    print("🧬 [DRIFT] Seeded initial Zero-AI Cookie + DOM baseline in Firebase!")
                except Exception as e_seed:
                    _log(f"⚠️ Baseline seed error: {_safe_err(e_seed)}", verbose=True)
                report_system_drift([], source=source, snapshot=snapshot)
                return []
            init_diffs = [f"Cookie missing: {m}" for m in ((snapshot.get("cookieSchema") or {}).get("missingRequired") or [])]
            init_diffs.extend([f"DOM selector missing: {k}" for k, v in dom_map.items() if v is False])
            if req_api and not api_ok:
                init_diffs.extend([f"Session API key missing: {ak}" for ak in sorted(req_api - set(snapshot.get("apiKeys") or []))])
            report_system_drift(init_diffs, source=source, snapshot=snapshot)
            return init_diffs

        diffs = _compute_drift_diffs(baseline, snapshot)
        report_system_drift(diffs, source=source, snapshot=snapshot)
        if diffs:
            print(f"🚨 [DRIFT] Detected {len(diffs)} drift diff(s): {diffs}")
        else:
            print("🧬 [DRIFT] Zero-AI Watchdog: All cookies, API keys & DOM selectors match baseline.")
        return diffs
    except Exception as e_dr:
        _log(f"⚠️ Drift check error: {_safe_err(e_dr)}", verbose=True)
        return []


def inspect_quota_and_restore_bonus(page, context, account_idx, slot_id=None):
    """Inspects image quota status via composer menu, uploads open-menu proof screenshot, and logs telemetry."""
    print(f"🔍 [PROBE] Running quota verification on Account #{account_idx + 1}...")
    probe_t0 = time.time()
    is_standalone_probe = bool(slot_id and str(slot_id).startswith("probe_acc_"))
    probe_tid = str(slot_id) if is_standalone_probe else f"probe_{int(time.time() * 1000)}_a{int(account_idx) + 1:02d}"
    src_tid = None if is_standalone_probe else (str(slot_id) if slot_id else None)
    try:
        gate_err = wait_through_gate_challenge(page, max_wait_sec=12.0)
        if gate_err:
            raise RuntimeError(f"blocked by gate challenge: {gate_err}")

        for btn_text in _CFG.get("popups", []):
            try:
                btn = page.locator(f'button:has-text("{btn_text}")').first
                if btn.count() > 0 and btn.is_visible():
                    btn.click(timeout=1000)
            except Exception:
                pass

        page.locator(_CFG["sel_comp"]).first.wait_for(state="visible", timeout=20000)

        plus_btn = page.locator(_CFG["sel_plus"]).first
        if plus_btn.count() == 0 or not plus_btn.is_visible():
            print(f"⚠️ [PROBE] Action trigger missing for Account #{account_idx + 1}")
            capture_and_upload_final_screenshot(page, probe_tid, outcome_hint="PROBE_ERROR", account_idx=account_idx)
            push_run_telemetry(
                task_id=probe_tid, status="PROBE_ERROR", account_idx=account_idx,
                duration_sec=time.time() - probe_t0, is_probe=True, source_task_id=src_tid,
                probe_note="Action menu trigger missing", error="DOM missing in quota probe: sel_plus",
                had_customer_input=False
            )
            report_system_drift(["DOM missing in quota probe: sel_plus"], source="quota_probe")
            return False
        plus_btn.click(timeout=5000)
        page.wait_for_timeout(1000)

        img_elem = page.locator(_CFG["sel_probe_item"]).first
        if img_elem.count() == 0:
            page.wait_for_timeout(1500)
            img_elem = page.locator(_CFG["sel_probe_item"]).first

        if img_elem.count() == 0:
            print(f"⚠️ [PROBE] Target option missing for Account #{account_idx + 1}")
            capture_and_upload_final_screenshot(page, probe_tid, outcome_hint="PROBE_ERROR", account_idx=account_idx)
            push_run_telemetry(
                task_id=probe_tid, status="PROBE_ERROR", account_idx=account_idx,
                duration_sec=time.time() - probe_t0, is_probe=True, source_task_id=src_tid,
                probe_note="Target menu item missing", error="DOM missing in quota probe: sel_probe_item",
                had_customer_input=False
            )
            report_system_drift(["DOM missing in quota probe: sel_probe_item"], source="quota_probe")
            return False

        anc_sel = str(_CFG.get("probe_anc") or "").strip()
        parent_loc = img_elem.locator(anc_sel).first if anc_sel else img_elem.locator("..")
        if not parent_loc or parent_loc.count() == 0:
            parent_loc = img_elem.locator("..")
        parent_text = parent_loc.inner_text()
        is_item_disabled = False
        try:
            aria_dis = (parent_loc.get_attribute("aria-disabled") or img_elem.get_attribute("aria-disabled") or "").lower()
            data_dis = parent_loc.get_attribute("data-disabled")
            if data_dis is None:
                data_dis = img_elem.get_attribute("data-disabled")
            is_item_disabled = (aria_dis == "true") or (data_dis is not None and str(data_dis).strip().lower() != "false")
        except Exception:
            pass

        p_lower = parent_text.lower()
        time_match = re.search(r"(?:until|after)\s+([0-9]{1,2}:[0-9]{2}\s*(?:AM|PM|am|pm)?)", parent_text, re.IGNORECASE)
        reset_time_raw = time_match.group(1).strip() if time_match else ""
        reset_time_npt = _convert_browser_clock_to_studio_tz(reset_time_raw) if reset_time_raw else ""

        has_zero = bool(re.search(r"(?<!\d)0\s*(?:images?)?\s*left", p_lower)) or ("0 left" in p_lower) or ("0 images left" in p_lower)
        lock_words = _CFG.get("probe_lock_words") or _CFG.get("probe_words", [])
        is_locked = is_item_disabled or has_zero or bool(reset_time_raw) or any(k in p_lower for k in lock_words)

        # Capture proof screenshot BEFORE closing the open '+' menu so lock/timer state is visible in Admin UI
        probe_hint = "PROBE_COOLDOWN" if is_locked else "PROBE_BONUS"
        capture_and_upload_final_screenshot(page, probe_tid, outcome_hint=probe_hint, account_idx=account_idx)
        try:
            page.keyboard.press("Escape")
        except Exception:
            pass

        print(f"📋 [PROBE] Account #{account_idx + 1} locked={bool(is_locked)} disabled={is_item_disabled} reset='{reset_time_npt or reset_time_raw}' probeId={probe_tid}")

        brand = _CFG.get("brand", "STUDIO")
        if is_locked:
            mark_account_rate_limited(account_idx, reset_time_npt or None)
            if slot_id:
                atomic_unlock_account(account_idx, slot_id)
                if is_standalone_probe:
                    update_slot_data(slot_id, {"status": "COMPLETED", "result": "BLOCKED", "resetTime": reset_time_npt})

            sync_session_state(context, account_idx, page=page)
            note_cd = f"Cooldown confirmed ({reset_time_npt} NPT)" if reset_time_npt else "Cooldown confirmed (0 left)"
            push_run_telemetry(
                task_id=probe_tid, status="PROBE_COOLDOWN", account_idx=account_idx,
                duration_sec=time.time() - probe_t0, is_probe=True, source_task_id=src_tid,
                probe_note=note_cd, had_customer_input=False
            )

            dispatch_admin_alert(
                f"🔒 *{brand} - COOLDOWN CONFIRMED*\n"
                f"══════════════════════════════\n"
                f"👤 *Account:* #{account_idx + 1}\n"
                f"🚫 *Status:* Confirmed Rate-Limited (0 left)\n"
                f"⏰ *Reset Time:* {(reset_time_npt + ' NPT') if reset_time_npt else 'Auto-Cooldown'}\n"
                f"══════════════════════════════\n"
                f"Next available account will handle upcoming jobs."
            )
            return True
        else:
            today_str = get_studio_day_string()
            cur_usage = 0
            try:
                req_stat = urllib.request.Request(f"{STORE_STATUS_BASE}/acc_{account_idx}.json", headers={"User-Agent": _UA})
                with urllib.request.urlopen(req_stat, timeout=5) as r_s:
                    st = json.loads(r_s.read().decode("utf-8")) or {}
                    cur_usage = int(st.get("usage", 0)) if st.get("quotaDay") == today_str else 0
            except Exception:
                pass

            new_usage = max(0, cur_usage - 1)
            bonus_patch = {
                "usage": new_usage,
                "quotaDay": today_str,
                "isBusy": False,
                "bookedBy": "",
                "bookedUntil": 0,
                "isExpired": False,
                "resetTime": ""
            }
            req_b = urllib.request.Request(
                f"{STORE_STATUS_BASE}/acc_{account_idx}.json",
                data=json.dumps(bonus_patch).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="PATCH"
            )
            with urllib.request.urlopen(req_b, timeout=5):
                pass

            if slot_id:
                atomic_unlock_account(account_idx, slot_id)
                if is_standalone_probe:
                    update_slot_data(slot_id, {"status": "COMPLETED", "result": "BONUS_AWARDED", "newUsage": new_usage})

            sync_session_state(context, account_idx, page=page)
            push_run_telemetry(
                task_id=probe_tid, status="PROBE_BONUS", account_idx=account_idx,
                duration_sec=time.time() - probe_t0, is_probe=True, source_task_id=src_tid,
                probe_note=f"+1 Bonus Restored (Usage -> {new_usage})", had_customer_input=False
            )

            dispatch_admin_alert(
                f"🎉 *{brand} - BONUS QUOTA RESTORED!* ⚡\n"
                f"══════════════════════════════\n"
                f"👤 *Account:* #{account_idx + 1}\n"
                f"🟢 *Status:* Unblocked! (+1 Quota Added)\n"
                f"🎁 *Usage:* Reduced to {new_usage}\n"
                f"══════════════════════════════\n"
                f"Account is ready for jobs!"
            )
            return True
    except Exception as e_probe:
        auth_err = check_auth_expired(page)
        if auth_err:
            print(f"❌ [PROBE] Account #{account_idx + 1} auth expired: {auth_err}")
            mark_account_expired(account_idx)
        else:
            print(f"⚠️ [PROBE] Error: {_safe_err(e_probe)}")
        capture_and_upload_final_screenshot(page, probe_tid, outcome_hint="PROBE_ERROR", account_idx=account_idx)
        push_run_telemetry(
            task_id=probe_tid, status="PROBE_ERROR", account_idx=account_idx,
            duration_sec=time.time() - probe_t0, is_probe=True, source_task_id=src_tid,
            probe_note="Auth expired during probe" if auth_err else "Quota probe failed",
            error=auth_err or _safe_err(e_probe), had_customer_input=False
        )
        if slot_id:
            atomic_unlock_account(account_idx, slot_id)
            if str(slot_id).startswith("probe_acc_"):
                update_slot_data(slot_id, {"status": "FAILED", "error": auth_err or _safe_err(e_probe)})
        return False


def execute_render_job(page, slot_id, account_idx, prompt, img_b64, t_start, device_id="", switched_from=None, switch_reason=None, dress_b64=None):
    task_ctx = account_idx if isinstance(account_idx, TaskExecutionContext) else TaskExecutionContext(account_idx, slot_id)
    current_acc_idx = task_ctx.active_idx

    meta = _CURRENT_TASK_META if _CURRENT_TASK_META.get("taskId") == slot_id else {}
    is_task_retry = bool(meta.get("verifiedRetry", False))

    temp_img_path = None
    if img_b64:
        try:
            temp_img_path = os.path.join(tempfile.gettempdir(), f"{slot_id}_in.jpg")
            with open(temp_img_path, "wb") as f:
                f.write(base64.b64decode(img_b64))
            _log(f"💾 Staged input ({os.path.getsize(temp_img_path)} bytes)", verbose=True)
        except Exception as e:
            print(f"⚠️ Error staging input image: {_safe_err(e)}")

    temp_dress_path = None
    if dress_b64:
        try:
            temp_dress_path = os.path.join(tempfile.gettempdir(), f"{slot_id}_dress.jpg")
            with open(temp_dress_path, "wb") as f:
                f.write(base64.b64decode(dress_b64))
            _log(f"👗 Staged attire ({os.path.getsize(temp_dress_path)} bytes)", verbose=True)
        except Exception as e:
            print(f"⚠️ Error staging attire image: {_safe_err(e)}")

    comp_sel = _CFG["sel_comp"]
    composer = page.locator(comp_sel).first

    cf_err = wait_through_gate_challenge(page, max_wait_sec=18.0)
    if cf_err:
        task_ctx.save_profile_on_close = False
        err = f"TRANSIENT_TIMEOUT: GATE_CHALLENGE_BLOCKED on Account #{int(current_acc_idx)+1} ({cf_err})"
        print(f"🛡️ {err}")
        _report_runner_runtime_health("infra_fail", current_acc_idx, err)
        atomic_unlock_account(current_acc_idx, slot_id, soft_block=True)
        task_ctx.record_unlocked(current_acc_idx)
        update_task_result(slot_id, "FAILED", error=err, account_idx=current_acc_idx)
        update_slot_data(slot_id, {"status": "FAILED"})
        return False

    composer_ready = False
    try:
        composer.wait_for(state="visible", timeout=22000)
        composer_ready = True
    except Exception:
        pass

    if not composer_ready:
        cf_err = detect_gate_challenge(page)
        if cf_err:
            task_ctx.save_profile_on_close = False
            err = f"TRANSIENT_TIMEOUT: GATE_CHALLENGE_BLOCKED on Account #{int(current_acc_idx)+1} ({cf_err})"
            print(f"🛡️ {err}")
            _report_runner_runtime_health("infra_fail", current_acc_idx, err)
            atomic_unlock_account(current_acc_idx, slot_id, soft_block=True)
            task_ctx.record_unlocked(current_acc_idx)
            update_task_result(slot_id, "FAILED", error=err, account_idx=current_acc_idx)
            update_slot_data(slot_id, {"status": "FAILED"})
            return False

        auth_err = check_auth_expired(page)
        old_idx = current_acc_idx
        if auth_err:
            err = f"EXPLICIT_AUTH_EXPIRED: Account #{int(old_idx)+1}: {auth_err}"
            print(f"❌ {err}")
            task_ctx.save_profile_on_close = False
            mark_account_expired(old_idx)
        else:
            print(f"⚠️ Input surface not ready within 30s on Account #{int(old_idx)+1}.")
            task_ctx.save_profile_on_close = False

        atomic_unlock_account(old_idx, slot_id)
        task_ctx.record_unlocked(old_idx)

        new_idx, new_cookie = find_and_lock_next_account(slot_id, exclude_indices=[old_idx], device_id=device_id)
        if new_idx is not None and new_cookie:
            print(f"🚀 Hot-Swap: Switched to Account #{new_idx+1}")
            task_ctx.record_locked(new_idx)
            switched_from = old_idx
            switch_reason = "Redirected" if auth_err else "Composer Timeout"
            update_slot_data(slot_id, {
                "accountIndex": new_idx,
                "switchedFrom": switched_from,
                "switchReason": switch_reason
            })
            try:
                page = task_ctx.swap_to_account(new_idx, new_cookie, save_old_profile=False)
                page.goto(_CFG["t_url"], wait_until="domcontentloaded", timeout=45000)
                time.sleep(1.0)
                for btn_text in _CFG.get("popups", []):
                    btn = page.locator(f'button:has-text("{btn_text}")').first
                    if btn.count() > 0 and btn.is_visible():
                        btn.click(timeout=1000)
                composer = page.locator(comp_sel).first
                composer.wait_for(state="visible", timeout=30000)
                task_ctx.active_idx = new_idx
                task_ctx.save_profile_on_close = True
                current_acc_idx = new_idx
                _CURRENT_TASK_META["accountIndex"] = new_idx
                composer_ready = True
                print(f"✅ Hot-swap Account #{new_idx+1} ready")
            except Exception as e_swap:
                print(f"❌ Hot-swap failed on Account #{new_idx+1}: {_safe_err(e_swap)}")
                task_ctx.save_profile_on_close = False
                atomic_unlock_account(new_idx, slot_id)
                task_ctx.record_unlocked(new_idx)
                update_task_result(slot_id, "FAILED", error=f"TRANSIENT_TIMEOUT: Hot-swap Account #{new_idx+1} failed ({_safe_err(e_swap)})", account_idx=new_idx)
                update_slot_data(slot_id, {"status": "FAILED"})
                return False
        else:
            err = f"TRANSIENT_TIMEOUT: Input not ready within 30s on Account #{int(old_idx)+1} (no fallback available)"
            print(f"❌ {err}")
            update_task_result(slot_id, "FAILED", error=err, account_idx=old_idx)
            update_slot_data(slot_id, {"status": "FAILED"})
            return False

    sync_session_state(page.context, current_acc_idx, page=page)
    task_ctx.save_profile_on_close = True

    photo_uploaded = False
    if not temp_img_path or not os.path.exists(temp_img_path):
        err = "FAILED: Cannot render without input image file"
        print(f"❌ {err}")
        update_task_result(slot_id, "FAILED", error=err, account_idx=current_acc_idx)
        update_slot_data(slot_id, {"status": "FAILED"})
        return False

    upload_files = [temp_img_path, temp_dress_path] if temp_dress_path else temp_img_path
    attach_sel = _CFG["sel_att"]

    attached_ok = False
    for upload_attempt in (1, 2):
        if upload_attempt == 2:
            _log("⚠️ Retrying upload after reload...", verbose=True)
            try:
                page.reload(wait_until="domcontentloaded", timeout=30000)
                time.sleep(1.5)
                if detect_gate_challenge(page):
                    break
                for btn_text in _CFG.get("popups", []):
                    btn = page.locator(f'button:has-text("{btn_text}")').first
                    if btn.count() > 0 and btn.is_visible():
                        btn.click(timeout=1000)
                composer = page.locator(comp_sel).first
                composer.wait_for(state="visible", timeout=20000)
            except Exception as e_rel:
                _log(f"⚠️ Upload recovery reload failed: {_safe_err(e_rel)}", verbose=True)
                break

        _log(f"📤 Uploading media (Attempt {upload_attempt}/2)...", verbose=True)
        try:
            try:
                composer.click(timeout=2000)
            except Exception:
                pass
            file_input = page.locator(_CFG["sel_file_nc"]).first
            try:
                file_input.wait_for(state="attached", timeout=8000)
            except Exception:
                # Wake lazy-mounted file inputs via '+' menu if needed before falling back to sel_file
                try:
                    plus_btn = page.locator(_CFG["sel_plus"]).first
                    if plus_btn.count() > 0 and plus_btn.is_visible():
                        plus_btn.click(timeout=2000)
                        page.wait_for_timeout(500)
                        page.keyboard.press("Escape")
                except Exception:
                    pass
                file_input = page.locator(_CFG["sel_file_nc"]).first
                if file_input.count() == 0:
                    file_input = page.locator(_CFG["sel_file"]).first
                file_input.wait_for(state="attached", timeout=6000)
            if temp_dress_path:
                try:
                    file_input.evaluate("el => el.setAttribute('multiple', '')")
                except Exception:
                    pass
            file_input.set_input_files(upload_files)
        except Exception as e:
            if upload_attempt == 2:
                if not detect_gate_challenge(page) and not check_auth_expired(page):
                    report_system_drift(["DOM missing in render job: sel_file_nc/sel_file"], source="render_job")
                err = f"TRANSIENT_TIMEOUT: File input attach timed out ({_safe_err(e)})"
                print(f"❌ {err}")
                sync_session_state(page.context, current_acc_idx, page=page)
                task_ctx.save_profile_on_close = True
                update_task_result(slot_id, "FAILED", error=err, account_idx=current_acc_idx)
                update_slot_data(slot_id, {"status": "FAILED"})
                return False
            continue

        max_loops = 24 if upload_attempt == 1 else 36
        for _ in range(max_loops):
            attach_preview = page.locator(attach_sel)
            cnt = attach_preview.count()
            if cnt > 0 and any(attach_preview.nth(i).is_visible() for i in range(cnt)):
                attached_ok = True
                photo_uploaded = True
                break
            time.sleep(0.5)

        if attached_ok:
            break

    if not attached_ok:
        err = "TRANSIENT_TIMEOUT: Media attachment confirmation timed out"
        print(f"❌ {err}")
        sync_session_state(page.context, current_acc_idx, page=page)
        task_ctx.save_profile_on_close = True
        update_task_result(slot_id, "FAILED", error=err, account_idx=current_acc_idx)
        update_slot_data(slot_id, {"status": "FAILED"})
        return False

    print(f"[{time.time() - t_start:.2f}s] [UPLOAD_OK]")

    prompt_sent = False
    composer.fill(prompt)
    time.sleep(0.5)

    send_btn = page.locator(_CFG["sel_send"]).first
    try:
        if send_btn.count() > 0 and send_btn.is_visible():
            for _ in range(15):
                if send_btn.is_enabled():
                    break
                time.sleep(0.2)

            if send_btn.is_enabled():
                send_btn.click(force=True, timeout=2000)
                prompt_sent = True
                _log("🚀 Submitted via control.", verbose=True)
        if not prompt_sent:
            composer.focus()
            page.keyboard.press("Enter")
            prompt_sent = True
            _log("🚀 Submitted via Enter.", verbose=True)
    except Exception:
        try:
            composer.focus()
        except Exception:
            pass
        page.keyboard.press("Enter")
        prompt_sent = True

    submit_confirmed = False
    for _ in range(10):
        stop_loc = page.locator(_CFG["sel_stop"])
        user_msg = page.locator(_CFG["sel_umsg"])
        if stop_loc.count() > 0 or user_msg.count() > 0:
            submit_confirmed = True
            break
        time.sleep(0.5)

    if not submit_confirmed:
        _log("⚠️ Re-submitting prompt...", verbose=True)
        try:
            if send_btn.count() > 0 and send_btn.is_visible() and send_btn.is_enabled():
                send_btn.click(force=True, timeout=2000)
            else:
                composer.click(timeout=2000)
                page.keyboard.press("Enter")
        except Exception:
            pass

    _log("⏳ Waiting for output (up to 90s)...", verbose=True)
    assistant_text = ""
    is_rate_limit = False
    is_auth_expired = False
    generated_img_bytes = None
    gen_start = time.time()
    rl_words = _CFG.get("rl_words", [])
    auth_words = _CFG.get("auth_words", [])

    while (time.time() - gen_start) < 90:
        time.sleep(1.0)
        images = page.locator(_CFG["sel_imgs"]).all()

        if images:
            for img in reversed(images):
                src = img.get_attribute("src")
                if not src or "avatar" in src or "profile" in src:
                    continue

                if src.startswith("blob:"):
                    try:
                        b64_str = page.evaluate("""async (blobUrl) => {
                            const resp = await fetch(blobUrl);
                            const blob = await resp.blob();
                            return new Promise((resolve, reject) => {
                                const reader = new FileReader();
                                reader.onloadend = () => resolve(reader.result.split(',')[1]);
                                reader.onerror = reject;
                                reader.readAsDataURL(blob);
                            });
                        }""", src)
                        if b64_str:
                            generated_img_bytes = base64.b64decode(b64_str)
                            _log(f"✅ Artifact extracted ({len(generated_img_bytes)} bytes) in {time.time() - t_start:.2f}s", verbose=True)
                            break
                    except Exception as e_blob:
                        _log(f"⚠️ Blob extract error: {_safe_err(e_blob)}", verbose=True)
                elif src.startswith("http"):
                    try:
                        resp = page.request.get(src, timeout=15000)
                        if resp.status == 200:
                            generated_img_bytes = resp.body()
                            _log(f"✅ Artifact fetched ({len(generated_img_bytes)} bytes) in {time.time() - t_start:.2f}s", verbose=True)
                            break
                    except Exception as e_http:
                        _log(f"⚠️ Media fetch error: {_safe_err(e_http)}", verbose=True)

            if generated_img_bytes:
                break

        if (time.time() - gen_start) > 2.0 and not generated_img_bytes:
            try:
                msgs = page.locator(_CFG["sel_amsg"]).all_inner_texts()
                if msgs:
                    combined_txt = " ".join(msgs).strip().lower()
                    if len(combined_txt) > 5:
                        if any(w in combined_txt for w in rl_words):
                            print(f"⚡ Rate limit detected in {time.time() - gen_start:.1f}s")
                            is_rate_limit = True
                            assistant_text = combined_txt
                            break

                        if any(w in combined_txt for w in auth_words):
                            print(f"⚡ Auth expiry detected in {time.time() - gen_start:.1f}s")
                            is_auth_expired = True
                            assistant_text = combined_txt
                            break
            except Exception:
                pass

        stop_btn = page.locator(_CFG["sel_stop"])
        if stop_btn.count() == 0 and (time.time() - gen_start) > 8 and images and generated_img_bytes:
            break

    if not generated_img_bytes and not is_rate_limit and not is_auth_expired:
        try:
            msgs = page.locator(_CFG["sel_amsg"]).all_inner_texts()
            assistant_text = " ".join(msgs).strip()
            lower_text = assistant_text.lower()

            if photo_uploaded and prompt_sent and len(lower_text) > 5:
                if any(k in lower_text for k in rl_words):
                    is_rate_limit = True

            if any(k in lower_text for k in auth_words):
                is_auth_expired = True
            else:
                auth_err = check_auth_expired(page)
                if auth_err:
                    is_auth_expired = True
        except Exception:
            pass

    for _tf in (temp_img_path, temp_dress_path):
        if _tf and os.path.exists(_tf):
            try:
                os.remove(_tf)
            except Exception:
                pass

    if generated_img_bytes:
        if device_id and not is_task_retry:
            deduct_server_device_credit(device_id)
        elif is_task_retry:
            _log(f"🔄 Zero-credit retry for {_mask_device(device_id)} ({_mask_task(slot_id)})", verbose=True)

        out_b64 = base64.b64encode(generated_img_bytes).decode("utf-8")
        update_task_result(
            slot_id, "COMPLETED",
            image_b64=out_b64,
            account_idx=current_acc_idx,
            switched_from=switched_from,
            switch_reason=switch_reason
        )
        task_ctx.is_completed = True
        slot_patch = {"status": "COMPLETED", "accountIndex": current_acc_idx}
        if switched_from is not None:
            slot_patch["switchedFrom"] = switched_from
            slot_patch["switchReason"] = switch_reason or "Redirected"
        update_slot_data(slot_id, slot_patch)
        sync_session_state(page.context, current_acc_idx, page=page)
        task_ctx.save_profile_on_close = True

        new_usage = 0
        try:
            today_str = get_studio_day_string()
            req_get = urllib.request.Request(f"{STORE_STATUS_BASE}/acc_{current_acc_idx}.json", headers={"User-Agent": _UA})
            with urllib.request.urlopen(req_get, timeout=5) as r_stat:
                acc_stat = json.loads(r_stat.read().decode("utf-8")) or {}

            cur_qday = acc_stat.get("quotaDay", "")
            cur_usage = int(acc_stat.get("usage", 0)) if cur_qday == today_str else 0
            new_usage = cur_usage + 1
            now_ms = int(time.time() * 1000)

            acc_patch = {
                "usage": new_usage,
                "quotaDay": today_str,
                "resetTime": "",
                "lastUsed": now_ms
            }
            req_patch = urllib.request.Request(
                f"{STORE_STATUS_BASE}/acc_{current_acc_idx}.json",
                data=json.dumps(acc_patch).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="PATCH"
            )
            with urllib.request.urlopen(req_patch, timeout=5):
                pass
            _log(f"📊 Usage updated for Account #{int(current_acc_idx)+1} -> {new_usage}", verbose=True)
        except Exception as e_usage:
            _log(f"⚠️ Usage update error: {_safe_err(e_usage)}", verbose=True)
        _report_runner_runtime_health("ok", current_acc_idx)
        print(f"🎉 Slot {_mask_task(slot_id)} completed successfully in {time.time() - t_start:.2f}s!")

        max_images = get_max_images_per_account(default=3)
        should_auto_probe = (new_usage >= max_images)

        if should_auto_probe:
            _log(f"⏳ Account #{int(current_acc_idx)+1} post-run check scheduled (60s)...", verbose=True)
            time.sleep(60)
            inspect_quota_and_restore_bonus(page, page.context, current_acc_idx, slot_id=slot_id)

        return True
    else:
        if (is_rate_limit or is_auth_expired) and switched_from is None:
            old_idx = current_acc_idx
            if is_rate_limit:
                time_match = re.search(r"(?:after|until|at|around)\s+([0-9]{1,2}:[0-9]{2}\s*(?:AM|PM|am|pm)?)", assistant_text, re.IGNORECASE)
                reset_time_raw = time_match.group(1).strip() if time_match else None
                reset_time_str = _convert_browser_clock_to_studio_tz(reset_time_raw) if reset_time_raw else None
                mark_account_rate_limited(old_idx, reset_time_str)
                err = f"EXPLICIT_RATE_LIMIT: Account #{int(old_idx)+1}"
                save_old = True
            else:
                task_ctx.save_profile_on_close = False
                mark_account_expired(old_idx)
                err = f"EXPLICIT_AUTH_EXPIRED: Account #{int(old_idx)+1}"
                save_old = False

            print(f"⚠️ {err}")
            atomic_unlock_account(old_idx, slot_id)
            task_ctx.record_unlocked(old_idx)

            new_idx, new_cookie = find_and_lock_next_account(slot_id, exclude_indices=[old_idx], device_id=device_id)
            if new_idx is not None and new_cookie:
                print(f"🚀 Hot-Swap: Switched to Account #{new_idx+1}")
                task_ctx.record_locked(new_idx)
                switched_from = old_idx
                switch_reason = "Rate Limit Redirect" if is_rate_limit else "Auth Expired Redirect"
                update_slot_data(slot_id, {
                    "accountIndex": new_idx,
                    "switchedFrom": switched_from,
                    "switchReason": switch_reason
                })
                try:
                    page = task_ctx.swap_to_account(new_idx, new_cookie, save_old_profile=save_old)
                    page.goto(_CFG["t_url"], wait_until="domcontentloaded", timeout=45000)
                    time.sleep(1.0)
                    for btn_text in _CFG.get("popups", []):
                        btn = page.locator(f'button:has-text("{btn_text}")').first
                        if btn.count() > 0 and btn.is_visible():
                            btn.click(timeout=1000)

                    task_ctx.active_idx = new_idx
                    _CURRENT_TASK_META["accountIndex"] = new_idx
                    return execute_render_job(
                        page, slot_id, task_ctx, prompt, img_b64, t_start,
                        device_id=device_id,
                        switched_from=switched_from,
                        switch_reason=switch_reason,
                        dress_b64=dress_b64
                    )
                except Exception as ex_swap:
                    _log(f"⚠️ Hot-swap re-execution failed on Account #{new_idx+1}: {_safe_err(ex_swap)}", verbose=True)
                    task_ctx.save_profile_on_close = False
                    atomic_unlock_account(new_idx, slot_id)
                    task_ctx.record_unlocked(new_idx)

        if is_rate_limit:
            time_match = re.search(r"(?:after|until|at|around)\s+([0-9]{1,2}:[0-9]{2}\s*(?:AM|PM|am|pm)?)", assistant_text, re.IGNORECASE)
            reset_time_raw = time_match.group(1).strip() if time_match else None
            reset_time_str = _convert_browser_clock_to_studio_tz(reset_time_raw) if reset_time_raw else None
            mark_account_rate_limited(current_acc_idx, reset_time_str)
            err = f"EXPLICIT_RATE_LIMIT: Account #{int(current_acc_idx)+1}"
        elif is_auth_expired:
            task_ctx.save_profile_on_close = False
            mark_account_expired(current_acc_idx)
            err = f"EXPLICIT_AUTH_EXPIRED: Account #{int(current_acc_idx)+1}"
        else:
            err = f"TRANSIENT_TIMEOUT: Output element not detected within 90s"
            _report_runner_runtime_health("infra_fail", current_acc_idx, err)
            sync_session_state(page.context, current_acc_idx, page=page)
            task_ctx.save_profile_on_close = True
        print(f"❌ {err}")
        update_task_result(slot_id, "FAILED", error=err, account_idx=current_acc_idx)
        update_slot_data(slot_id, {"status": "FAILED"})
        return False


def process_runner_task(slot_id):
    global _CURRENT_TASK_START, _CURRENT_HAD_CUSTOMER_INPUT, _CURRENT_TASK_META
    _CURRENT_TASK_START = time.time()
    _CURRENT_HAD_CUSTOMER_INPUT = False
    _CURRENT_TASK_META = {"taskId": slot_id}
    sync_playwright = _load_sync_playwright()

    print(f"\n==================================================")
    print(f"🚀 PROCESSING TASK / STANDBY SLOT")
    print(f"📋 Slot / Task ID: {_mask_task(slot_id)}")
    print(f"==================================================")

    slot_data = fetch_slot_data(slot_id)
    if not slot_data:
        req_in = urllib.request.Request(f"{STORE_TASKS_BASE}/{slot_id}/input.json", headers={"User-Agent": _UA})
        try:
            with urllib.request.urlopen(req_in, timeout=10) as r:
                inp = json.loads(r.read().decode("utf-8"))
                if inp:
                    slot_data = {"status": inp.get("status", "PENDING"), "input": inp, "accountIndex": inp.get("accountIndex")}
        except Exception:
            pass

    if not slot_data:
        if slot_id.startswith("probe_acc_"):
            try:
                acc_part = slot_id.split("probe_acc_")[1].split("_")[0]
                inferred_acc = int(acc_part)
            except Exception:
                inferred_acc = 0
            slot_data = {
                "status": "PENDING",
                "taskType": "VERIFY_QUOTA",
                "accountIndex": inferred_acc
            }
            print(f"ℹ️ Auto-synthesized probe payload for {_mask_task(slot_id)}: Account #{inferred_acc + 1}")
        else:
            err = f"FAILED: Could not fetch task payload for {slot_id} after 4 retries"
            print(f"❌ {err}")
            update_task_result(slot_id, "FAILED", error=err)
            update_slot_data(slot_id, {"status": "FAILED"})
            return

    input_data = slot_data.get("input", {})
    initial_status = slot_data.get("status") or input_data.get("status", "PENDING")
    account_idx = slot_data.get("accountIndex")
    if account_idx is None:
        account_idx = input_data.get("accountIndex")

    if initial_status == "CANCELLED":
        print(f"⏹️ Slot {_mask_task(slot_id)} was CANCELLED before boot. Exiting cleanly.")
        dev_early = str(slot_data.get("deviceId") or input_data.get("deviceId") or "").strip()
        push_run_telemetry(
            task_id=slot_id,
            status="CANCELLED",
            account_idx=int(account_idx) if account_idx is not None and str(account_idx).isdigit() else None,
            duration_sec=time.time() - _CURRENT_TASK_START,
            is_prewarm=bool(slot_id.startswith("warm_")),
            device_id=dev_early,
            error="Cancelled by operator before runner boot"
        )
        if account_idx is not None:
            try:
                atomic_unlock_account(int(account_idx), slot_id)
            except Exception:
                pass
        return

    device_id = str(slot_data.get("deviceId") or input_data.get("deviceId") or "").strip()
    _CURRENT_TASK_META.update({
        "deviceId": device_id,
        "isRetry": bool(slot_data.get("isRetry") is True or input_data.get("isRetry") is True),
        "parentTaskId": slot_data.get("parentTaskId") or input_data.get("parentTaskId"),
        "isPrewarm": bool(slot_id.startswith("warm_"))
    })

    raw_cookie = ""
    if account_idx is None or str(account_idx).strip() == "" or str(account_idx).lower() in ("auto", "none", "null"):
        _log(f"🧠 Dynamic dispatch for {_mask_task(slot_id)}...", verbose=True)
        account_idx, raw_cookie = find_and_lock_next_account(slot_id, device_id=device_id)
        if account_idx is None or not raw_cookie:
            err = "ALL_NODES_BUSY: Worker cluster is currently at capacity. Please retry in 1 minute."
            print(f"⚠️ {err} for {_mask_task(slot_id)}")
            update_task_result(slot_id, "FAILED", error=err)
            update_slot_data(slot_id, {"status": "FAILED", "error": err})
            return
        update_slot_data(slot_id, {"accountIndex": account_idx})
    else:
        try:
            account_idx = int(account_idx)
            is_conflict = False
            try:
                now_ms = int(time.time() * 1000)
                req_chk = urllib.request.Request(f"{STORE_STATUS_BASE}/acc_{account_idx}.json", headers={"User-Agent": _UA})
                with urllib.request.urlopen(req_chk, timeout=6) as r_chk:
                    chk_stat = json.loads(r_chk.read().decode("utf-8")) or {}
                    chk_until = int(chk_stat.get("bookedUntil", 0))
                    chk_by = str(chk_stat.get("bookedBy", ""))
                    chk_busy = bool(chk_stat.get("isBusy", False))
                    if chk_until > now_ms and (chk_busy or chk_by):
                        if not chk_by.startswith(f"cloud_runner_{slot_id}"):
                            is_conflict = True
                            _log(f"⚠️ Account #{account_idx + 1} collision detected; resolving...", verbose=True)
            except Exception:
                pass

            if is_conflict:
                account_idx, raw_cookie = find_and_lock_next_account(slot_id, exclude_indices={account_idx}, device_id=device_id)
                if account_idx is None or not raw_cookie:
                    err = "ALL_NODES_BUSY: Worker cluster is currently at capacity. Please retry in 1 minute."
                    print(f"⚠️ {err} for {_mask_task(slot_id)}")
                    update_task_result(slot_id, "FAILED", error=err)
                    update_slot_data(slot_id, {"status": "FAILED", "error": err})
                    return
                update_slot_data(slot_id, {"accountIndex": account_idx})
            else:
                atomic_lock_account(account_idx, slot_id, device_id)
                raw_cookie = get_active_session_blob(account_idx)
        except Exception:
            err = f"FAILED: Invalid accountIndex '{account_idx}' for {_mask_task(slot_id)}"
            print(f"❌ {err}")
            update_task_result(slot_id, "FAILED", error=err)
            update_slot_data(slot_id, {"status": "FAILED"})
            return

    task_ctx = TaskExecutionContext(account_idx, slot_id)
    task_type = slot_data.get("taskType") or input_data.get("taskType", "PHOTO_JOB")
    is_quota_probe = (task_type == "VERIFY_QUOTA") or slot_id.startswith("probe_acc_")

    if not device_id:
        try:
            req_acc = urllib.request.Request(f"{STORE_STATUS_BASE}/acc_{account_idx}.json", headers={"User-Agent": _UA})
            with urllib.request.urlopen(req_acc, timeout=6) as r_acc:
                acc_stat = json.loads(r_acc.read().decode("utf-8")) or {}
                device_id = str(acc_stat.get("lastDevice") or acc_stat.get("bookedBy") or "").strip()
                if device_id:
                    _CURRENT_TASK_META["deviceId"] = device_id
                    _log(f"📱 Discovered device from lease: '{_mask_device(device_id)}'", verbose=True)
        except Exception as e_acc:
            _log(f"⚠️ Lease inspect note: {_safe_err(e_acc)}", verbose=True)

    is_retry_flag = bool(slot_data.get("isRetry") is True or input_data.get("isRetry") is True)
    parent_task_val = slot_data.get("parentTaskId") or input_data.get("parentTaskId")
    if not is_quota_probe:
        auth_ok, auth_err = verify_server_device_authorization(
            device_id,
            slot_id=slot_id,
            is_retry=is_retry_flag,
            parent_task_id=parent_task_val,
        )
        if not auth_ok:
            err = f"SERVER_AUTH_REJECTED: {auth_err}"
            print(f"🛑 Slot {_mask_task(slot_id)} rejected (AUTH_GUARD)")
            task_ctx.release_all_locks()
            update_task_result(slot_id, "FAILED", error=err)
            update_slot_data(slot_id, {"status": "FAILED", "error": err})
            return

    initial_status = slot_data.get("status") or input_data.get("status", "PENDING")
    img_b64 = input_data.get("imageBase64", "")
    dress_b64 = input_data.get("dressImageBase64") or None
    prompt = input_data.get("prompt", "Process input")

    is_prewarm = (initial_status == "WARMING") or (not img_b64 and initial_status != "PENDING" and not is_quota_probe)
    _CURRENT_TASK_META.update({
        "taskId": slot_id,
        "deviceId": device_id,
        "accountIndex": account_idx,
        "isRetry": bool(slot_data.get("isRetry") is True or input_data.get("isRetry") is True),
        "parentTaskId": slot_data.get("parentTaskId") or input_data.get("parentTaskId"),
        "isPrewarm": bool(is_prewarm),
        "hadCustomerInput": bool(img_b64)
    })
    t_start = time.time()

    target_url = _CFG["t_url"]

    try:
      with sync_playwright() as p, ExitStack() as _pw_stack:
        _pw_stack.callback(lambda: shutil.rmtree(task_ctx.user_data_dir, ignore_errors=True) if task_ctx.user_data_dir else None)
        context, page, user_data_dir, using_portable, acc_seed_ts = _open_account_context(
            p, account_idx, raw_cookie, dir_prefix=f"studio_prof_{slot_id[:16]}_"
        )
        browser = context  # persistent context manages full browser lifecycle
        task_ctx.bind_session(p, context, page, user_data_dir, using_portable=using_portable, seed_ts=acc_seed_ts)
        shot_guard = {"done": False, "task_ctx": task_ctx}
        _pw_stack.callback(lambda: _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard, task_ctx=task_ctx))

        def _navigate_and_check_preflight(gate_wait_sec=12.0):
            page.goto(target_url, wait_until="domcontentloaded", timeout=45000)
            gate_err = wait_through_gate_challenge(page, max_wait_sec=gate_wait_sec)
            if gate_err:
                return "GATE_BLOCKED", gate_err
            time.sleep(1.0)
            auth_e = check_auth_expired(page)
            if auth_e:
                return "EXPIRED", auth_e
            return "OK", None

        mode_desc = "PROBE" if is_quota_probe else ("STANDBY" if is_prewarm else "DIRECT")
        print(f"🌍 [BOOT] Target init ({mode_desc})...")
        pre_state, auth_err = _navigate_and_check_preflight(gate_wait_sec=12.0)
        switched_from = None
        switch_reason = None
        if pre_state == "EXPIRED" and task_ctx.using_portable and _has_session_auth_token(raw_cookie):
            _log(f"⚠️ Account #{account_idx + 1} portable profile expired; retrying stored fresh session...", verbose=True)
            page = _hotswap_prepare_clean_page(context, page)
            task_ctx.page = page
            inject_session_to_context(context, raw_cookie, page=page)
            pre_state, auth_err = _navigate_and_check_preflight(gate_wait_sec=12.0)

        if pre_state == "EXPIRED" and not _has_session_auth_token(raw_cookie):
            try:
                pool_accs = get_decrypted_pool()
                baseline_cookie = _get_baseline_session_blob(pool_accs[account_idx]) if account_idx < len(pool_accs) else ""
            except Exception:
                baseline_cookie = ""
            if baseline_cookie and not _session_blobs_equal(raw_cookie, baseline_cookie):
                _log(f"⚠️ Account #{account_idx + 1} fresh token missing/corrupt; retrying pool baseline...", verbose=True)
                page = _hotswap_prepare_clean_page(context, page)
                task_ctx.page = page
                inject_session_to_context(context, baseline_cookie, page=page)
                pre_state, auth_err = _navigate_and_check_preflight(gate_wait_sec=12.0)
                if pre_state == "OK":
                    _log(f"✅ Account #{account_idx + 1} recovered with baseline cookie.", verbose=True)
                    try:
                        urllib.request.urlopen(urllib.request.Request(
                            f"{STORE_SECRETS_BASE}/acc_{account_idx}.json",
                            method="DELETE"
                        ), timeout=5)
                        urllib.request.urlopen(urllib.request.Request(
                            f"{STORE_STATUS_BASE}/acc_{account_idx}/freshCookie.json",
                            method="DELETE"
                        ), timeout=4)
                    except Exception:
                        pass

        if pre_state in ("EXPIRED", "GATE_BLOCKED"):
            task_ctx.save_profile_on_close = False
            if pre_state == "GATE_BLOCKED":
                print(f"🛡️ Pre-flight bot gate active on Account #{account_idx + 1}: {auth_err} (preserving session)")
            else:
                print(f"⚠️ Pre-flight auth expired on Account #{account_idx + 1}: {auth_err}")
                mark_account_expired(account_idx)
            atomic_unlock_account(account_idx, slot_id, soft_block=(pre_state == "GATE_BLOCKED"))
            if is_quota_probe:
                err_prefix = "Gate Blocked" if pre_state == "GATE_BLOCKED" else "Session Expired"
                update_slot_data(slot_id, {"status": "FAILED", "error": f"{err_prefix}: {auth_err}"})
                return

            old_idx = account_idx
            task_ctx.record_unlocked(old_idx)
            new_idx, new_cookie = find_and_lock_next_account(slot_id, exclude_indices=[account_idx], device_id=device_id)
            if new_idx is not None and new_cookie:
                switched_from = old_idx
                switch_reason = "Gate Challenge" if pre_state == "GATE_BLOCKED" else "Redirected"
                account_idx = new_idx
                task_ctx.active_idx = new_idx
                _CURRENT_TASK_META["accountIndex"] = new_idx
                task_ctx.record_locked(new_idx)
                update_slot_data(slot_id, {
                    "accountIndex": account_idx,
                    "switchedFrom": switched_from,
                    "switchReason": switch_reason
                })
                page = task_ctx.swap_to_account(new_idx, new_cookie, save_old_profile=False)
                context = task_ctx.context
                browser = task_ctx.browser
                pre_state2, auth_err2 = _navigate_and_check_preflight(gate_wait_sec=12.0)
                if pre_state2 != "OK":
                    task_ctx.save_profile_on_close = False
                    if pre_state2 == "GATE_BLOCKED":
                        print(f"🛡️ Fallback Account #{account_idx + 1} blocked by gate: {auth_err2} (preserving session)")
                        _report_runner_runtime_health("infra_fail", old_idx, f"PREFLIGHT_GATE_BLOCKED: {auth_err}")
                        _report_runner_runtime_health("infra_fail", account_idx, f"PREFLIGHT_GATE_BLOCKED: {auth_err2}")
                    else:
                        print(f"❌ Fallback Account #{account_idx + 1} expired: {auth_err2}")
                        mark_account_expired(account_idx)
                    atomic_unlock_account(account_idx, slot_id, soft_block=(pre_state2 == "GATE_BLOCKED"))
                    fail_msg = "All available accounts blocked by gate challenge" if pre_state2 == "GATE_BLOCKED" else "All available accounts expired"
                    update_task_result(slot_id, "FAILED", error=fail_msg)
                    update_slot_data(slot_id, {"status": "FAILED"})
                    _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
                    return
            else:
                print("❌ No healthy fallback accounts available in pool!")
                update_task_result(slot_id, "FAILED", error="No healthy accounts in pool")
                update_slot_data(slot_id, {"status": "FAILED"})
                _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
                return

        task_ctx.save_profile_on_close = True
        if is_quota_probe:
            inspect_quota_and_restore_bonus(page, context, account_idx, slot_id)
            shot_guard["done"] = True
            _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
            return

        sync_session_state(context, account_idx, page=page)

        try:
            for btn_text in _CFG.get("popups", []):
                btn = page.locator(f'button:has-text("{btn_text}")').first
                if btn.count() > 0 and btn.is_visible():
                    btn.click(timeout=1000)
        except Exception:
            pass

        if img_b64:
            current_status = initial_status
            current_input = input_data
            has_input = True
        else:
            current_status = initial_status
            current_input = input_data
            has_input = False
            try:
                req_st0 = urllib.request.Request(f"{STORE_TASKS_BASE}/{slot_id}/status.json", headers={"User-Agent": _UA})
                with urllib.request.urlopen(req_st0, timeout=4) as r_st0:
                    st_val = json.loads(r_st0.read().decode("utf-8"))
                    if st_val:
                        current_status = st_val
            except Exception:
                pass
            if current_status == "CANCELLED":
                print(f"⏹️ Slot {_mask_task(slot_id)} was CANCELLED during boot. Exiting cleanly.")
                push_run_telemetry(
                    task_id=slot_id,
                    status="CANCELLED",
                    account_idx=account_idx,
                    duration_sec=time.time() - t_start,
                    is_prewarm=True,
                    device_id=device_id,
                    error="Cancelled by operator during boot"
                )
                _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
                task_ctx.release_all_locks()
                return
            if current_status == "PENDING":
                current_slot = fetch_slot_data(slot_id)
                current_input = current_slot.get("input", {})
                has_input = bool(current_input.get("imageBase64"))

        if is_prewarm and not has_input and current_status != "PENDING":
            cf_err = wait_through_gate_challenge(page, max_wait_sec=22.0)
            if cf_err:
                task_ctx.save_profile_on_close = False
                cf_st = None
                try:
                    req_cf = urllib.request.Request(f"{STORE_TASKS_BASE}/{slot_id}/status.json", headers={"User-Agent": _UA})
                    with urllib.request.urlopen(req_cf, timeout=4) as r_cf:
                        cf_st = json.loads(r_cf.read().decode("utf-8"))
                except Exception:
                    pass
                if cf_st == "CANCELLED":
                    print(f"⏹️ Slot {_mask_task(slot_id)} was CANCELLED during gate wait.")
                    push_run_telemetry(
                        task_id=slot_id,
                        status="CANCELLED",
                        account_idx=account_idx,
                        duration_sec=time.time() - t_start,
                        is_prewarm=True,
                        device_id=device_id,
                        error="Cancelled by operator during boot"
                    )
                    task_ctx.release_all_locks()
                else:
                    err = f"TRANSIENT_TIMEOUT: GATE_CHALLENGE_BLOCKED on Account #{account_idx + 1}"
                    print(f"🛡️ {err}")
                    _report_runner_runtime_health("infra_fail", account_idx, err)
                    atomic_unlock_account(account_idx, slot_id, soft_block=True)
                    task_ctx.record_unlocked(account_idx)
                    update_task_result(slot_id, "FAILED", error=err, account_idx=account_idx)
                    update_slot_data(slot_id, {"status": "FAILED"})
                _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
                return

            try:
                prewarm_composer = page.locator(_CFG["sel_comp"]).first
                prewarm_composer.wait_for(state="visible", timeout=20000)
            except Exception as e_pw:
                pw_st = _read_store_leaf(f"{_CFG['n_tasks']}/{slot_id}/status.json", timeout=4)
                if pw_st == "CANCELLED":
                    print(f"⏹️ Slot {_mask_task(slot_id)} was CANCELLED during standby boot.")
                    push_run_telemetry(
                        task_id=slot_id,
                        status="CANCELLED",
                        account_idx=account_idx,
                        duration_sec=time.time() - t_start,
                        is_prewarm=True,
                        device_id=device_id,
                        error="Cancelled by operator during standby boot"
                    )
                    _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
                    task_ctx.release_all_locks()
                    return

                late_cf = detect_gate_challenge(page)
                if late_cf:
                    task_ctx.save_profile_on_close = False
                    err = f"TRANSIENT_TIMEOUT: Pre-warm blocked by gate challenge on Account #{account_idx + 1} ({late_cf})"
                    print(f"🛡️ {err}")
                    _report_runner_runtime_health("infra_fail", account_idx, err)
                    atomic_unlock_account(account_idx, slot_id, soft_block=True)
                    task_ctx.record_unlocked(account_idx)
                    update_task_result(slot_id, "FAILED", error=err, account_idx=account_idx)
                    update_slot_data(slot_id, {"status": "FAILED"})
                    _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
                    return

                # Non-gate standby timeout or auth expiry: hot-swap to another healthy account in the same VM
                late_auth = check_auth_expired(page)
                old_pw_idx = account_idx
                if late_auth:
                    print(f"❌ Standby late auth expired on Account #{old_pw_idx + 1}: {late_auth}")
                    task_ctx.save_profile_on_close = False
                    mark_account_expired(old_pw_idx)
                else:
                    print(f"⚠️ Standby input timeout on Account #{old_pw_idx + 1}; attempting Hot-Swap...")
                    task_ctx.save_profile_on_close = False

                atomic_unlock_account(old_pw_idx, slot_id)
                task_ctx.record_unlocked(old_pw_idx)

                swapped_ok = False
                new_idx, new_cookie = find_and_lock_next_account(slot_id, exclude_indices=[old_pw_idx], device_id=device_id)
                if new_idx is not None and new_cookie:
                    task_ctx.record_locked(new_idx)
                    switched_from = old_pw_idx
                    switch_reason = "Standby Auth Redirect" if late_auth else "Standby Timeout"
                    account_idx = new_idx
                    task_ctx.active_idx = new_idx
                    _CURRENT_TASK_META["accountIndex"] = new_idx
                    update_slot_data(slot_id, {
                        "accountIndex": new_idx,
                        "switchedFrom": switched_from,
                        "switchReason": switch_reason
                    })
                    try:
                        page = task_ctx.swap_to_account(new_idx, new_cookie, save_old_profile=False)
                        context = task_ctx.context
                        browser = task_ctx.browser
                        page.goto(target_url, wait_until="domcontentloaded", timeout=40000)
                        time.sleep(1.0)
                        for btn_text in _CFG.get("popups", []):
                            btn = page.locator(f'button:has-text("{btn_text}")').first
                            if btn.count() > 0 and btn.is_visible():
                                btn.click(timeout=1000)
                        swap_cf = wait_through_gate_challenge(page, max_wait_sec=8.0)
                        if swap_cf:
                            raise RuntimeError(f"GATE_CHALLENGE_BLOCKED ({swap_cf})")
                        page.locator(_CFG["sel_comp"]).first.wait_for(state="visible", timeout=20000)
                        sync_session_state(context, new_idx, page=page)
                        task_ctx.save_profile_on_close = True
                        swapped_ok = True
                        print(f"✅ Standby Hot-Swap succeeded: Account #{new_idx + 1} ready")
                    except Exception as e_sw:
                        err = f"TRANSIENT_TIMEOUT: Standby Hot-Swap Account #{new_idx + 1} failed ({_safe_err(e_sw)})"
                        print(f"⚠️ {err}")
                        task_ctx.save_profile_on_close = False
                        atomic_unlock_account(new_idx, slot_id, soft_block=("GATE_CHALLENGE_BLOCKED" in str(e_sw)))
                        task_ctx.record_unlocked(new_idx)
                else:
                    err = f"TRANSIENT_TIMEOUT: Standby input not ready in 20s on Account #{old_pw_idx + 1} ({_safe_err(e_pw)})"
                    print(f"⚠️ {err}")

                if not swapped_ok:
                    update_task_result(slot_id, "FAILED", error=err, account_idx=task_ctx.active_idx)
                    update_slot_data(slot_id, {"status": "FAILED"})
                    _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
                    return

            pre_ready_status = None
            try:
                req_pr = urllib.request.Request(f"{STORE_TASKS_BASE}/{slot_id}/status.json", headers={"User-Agent": _UA})
                with urllib.request.urlopen(req_pr, timeout=4) as r_pr:
                    pre_ready_status = json.loads(r_pr.read().decode("utf-8"))
            except Exception:
                pass

            if pre_ready_status == "CANCELLED":
                print(f"⏹️ Slot {_mask_task(slot_id)} was CANCELLED right before READY.")
                push_run_telemetry(
                    task_id=slot_id,
                    status="CANCELLED",
                    account_idx=account_idx,
                    duration_sec=time.time() - t_start,
                    is_prewarm=True,
                    device_id=device_id,
                    error="Cancelled by operator during standby boot"
                )
                _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
                task_ctx.release_all_locks()
                return

            if pre_ready_status != "PENDING":
                update_slot_data(slot_id, {
                    "status": "READY",
                    "warmedAt": int(time.time() * 1000),
                    "accountIndex": account_idx
                })
            push_run_telemetry(
                task_id=slot_id,
                status="READY",
                account_idx=account_idx,
                duration_sec=time.time() - t_start,
                is_prewarm=True,
                device_id=device_id
            )
            print(f"🔥 Runner is WARM & READY in {time.time() - t_start:.2f}s! Standby poll (180s max)...")

            standby_start = time.time()
            task_received = False
            while (time.time() - standby_start) < 180:
                poll_status = None
                try:
                    req_st = urllib.request.Request(f"{STORE_TASKS_BASE}/{slot_id}/status.json", headers={"User-Agent": _UA})
                    with urllib.request.urlopen(req_st, timeout=4) as r_st:
                        poll_status = json.loads(r_st.read().decode("utf-8"))
                except Exception:
                    pass

                if poll_status == "PENDING":
                    poll_slot = fetch_slot_data(slot_id)
                    p_input = poll_slot.get("input", {})
                    for _prop in range(6):
                        if p_input.get("imageBase64"):
                            break
                        time.sleep(0.5)
                        poll_slot = fetch_slot_data(slot_id)
                        p_input = poll_slot.get("input", {})
                    standby_wait = time.time() - standby_start
                    print(f"⚡ Pickup after {standby_wait:.1f}s standby")
                    auth_ok, auth_err = verify_server_device_authorization(
                        device_id,
                        slot_id=slot_id,
                        is_retry=bool(poll_slot.get("isRetry") is True or p_input.get("isRetry") is True),
                        parent_task_id=poll_slot.get("parentTaskId") or p_input.get("parentTaskId"),
                    )
                    if not auth_ok:
                        err = f"SERVER_AUTH_REJECTED: {auth_err}"
                        print(f"🛑 Slot {_mask_task(slot_id)} rejected on pickup (AUTH_GUARD)")
                        update_task_result(slot_id, "FAILED", error=err)
                        update_slot_data(slot_id, {"status": "FAILED", "error": err})
                        _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
                        task_ctx.release_all_locks()
                        return
                    t_start = t_start + standby_wait
                    _CURRENT_TASK_START = t_start
                    prompt = p_input.get("prompt", prompt)
                    img_b64 = p_input.get("imageBase64", "")
                    dress_b64 = p_input.get("dressImageBase64", dress_b64)
                    atomic_lock_account(account_idx, slot_id, device_id)
                    update_slot_data(slot_id, {"status": "PROCESSING"})
                    push_run_telemetry(
                        task_id=slot_id,
                        status="PROCESSING",
                        account_idx=account_idx,
                        is_prewarm=True,
                        device_id=device_id,
                        had_customer_input=True
                    )
                    task_received = True
                    break
                elif poll_status == "CANCELLED":
                    print(f"⏹️ Slot {_mask_task(slot_id)} was CANCELLED by operator. Exiting cleanly.")
                    push_run_telemetry(
                        task_id=slot_id,
                        status="CANCELLED",
                        account_idx=account_idx,
                        duration_sec=time.time() - t_start,
                        is_prewarm=True,
                        device_id=device_id,
                        error="Cancelled by operator during standby"
                    )
                    _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
                    task_ctx.release_all_locks()
                    return

                time.sleep(0.8)

            if not task_received:
                print(f"⏰ Slot {_mask_task(slot_id)} 180s watchdog expired with no operator input.")
                update_slot_data(slot_id, {"status": "EXPIRED"})
                push_run_telemetry(
                    task_id=slot_id,
                    status="EXPIRED",
                    account_idx=account_idx,
                    duration_sec=time.time() - t_start,
                    is_prewarm=True,
                    device_id=device_id,
                    error="180s watchdog expired with no operator input"
                )
                _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
                task_ctx.release_all_locks()
                return
        else:
            print(f"⚡ Direct task execution (boot: {time.time() - t_start:.2f}s)")
            prompt = current_input.get("prompt", prompt)
            img_b64 = current_input.get("imageBase64", img_b64)
            dress_b64 = current_input.get("dressImageBase64", dress_b64)
            update_slot_data(slot_id, {"status": "PROCESSING"})
            push_run_telemetry(
                task_id=slot_id,
                status="PROCESSING",
                account_idx=account_idx,
                is_prewarm=bool(is_prewarm),
                device_id=device_id,
                had_customer_input=True
            )

        if not is_quota_probe and not img_b64:
            err = "FAILED: No photo attached in task payload"
            print(f"❌ {err}")
            update_task_result(slot_id, "FAILED", error=err, account_idx=task_ctx.active_idx)
            update_slot_data(slot_id, {"status": "FAILED"})
            _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
            task_ctx.release_all_locks()
            return

        try:
            _CURRENT_HAD_CUSTOMER_INPUT = True
            execute_render_job(
                page, slot_id, task_ctx, prompt, img_b64, t_start,
                device_id=device_id,
                switched_from=switched_from,
                switch_reason=switch_reason,
                dress_b64=dress_b64
            )
        finally:
            _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
            task_ctx.release_all_locks()
    finally:
        task_ctx.release_all_locks()


def capture_and_upload_final_screenshot(page, task_id, outcome_hint="", account_idx=None):
    """Captures final browser JPEG (quality=78) and uploads via authenticated edge hook."""
    shot_ep = _CFG.get("shot_ep", "")
    if not task_id or not page or not EDGE_HOOK_URL or not shot_ep:
        return False
    try:
        if page.is_closed():
            return False
        img_bytes = page.screenshot(type="jpeg", quality=78, full_page=False, timeout=6000)
        if not img_bytes or len(img_bytes) < 100:
            return False
        sig = hashlib.sha256(f"{MASTER_SALT_STR}:{task_id}".encode("utf-8")).hexdigest()
        upload_url = f"{EDGE_HOOK_URL}{shot_ep}?taskId={urllib.parse.quote(str(task_id))}"
        headers = {
            "Content-Type": "image/jpeg",
            "X-Worker-Sig": sig,
            "X-Run-Outcome": str(outcome_hint or _CURRENT_TASK_META.get("lastStatus") or "FINISHED")[:40],
            "User-Agent": _UA,
        }
        if account_idx is not None:
            headers["X-Account-Num"] = str(int(account_idx) + 1)
        req = urllib.request.Request(upload_url, data=img_bytes, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=6) as resp:
            if resp.status in (200, 201):
                _log(f"📸 Saved final frame ({len(img_bytes) / 1024:.1f} KB JPEG) for {_mask_task(task_id)}", verbose=True)
                return True
    except Exception as e_sh:
        _log(f"ℹ️ Final frame upload skipped for {_mask_task(task_id)}: {_safe_err(e_sh)}", verbose=True)
    return False


def _close_browser_with_shot(page, browser, task_id, account_idx, shot_guard, task_ctx=None):
    """Guarantees final frame upload, clean browser close, and deferred Portable Profile save."""
    if task_ctx is None and isinstance(shot_guard, dict):
        task_ctx = shot_guard.get("task_ctx")
    live_page = (task_ctx.page if (task_ctx is not None and task_ctx.page is not None) else page)
    live_browser = (task_ctx.browser if (task_ctx is not None and task_ctx.browser is not None) else browser)
    live_idx = (task_ctx.active_idx if (task_ctx is not None and task_ctx.active_idx is not None) else account_idx)

    if not shot_guard.get("done"):
        shot_guard["done"] = True
        target_page = live_page
        try:
            if (target_page is None or target_page.is_closed()) and live_browser is not None and getattr(live_browser, "pages", None):
                for cand_p in reversed(live_browser.pages):
                    if not cand_p.is_closed():
                        target_page = cand_p
                        break
        except Exception:
            pass
        capture_and_upload_final_screenshot(target_page, task_id, account_idx=live_idx)
    if live_browser is not None:
        if task_ctx is not None and task_ctx.save_profile_on_close:
            _clear_ip_bound_cookies(live_browser)
        try:
            live_browser.close()
        except Exception:
            pass
    if task_ctx is not None:
        prof_dir = task_ctx.user_data_dir
        should_save = bool(task_ctx.save_profile_on_close and prof_dir and live_idx is not None)
        seed_ts = task_ctx.seed_ts
        task_ctx.context = None
        task_ctx.browser = None
        task_ctx.page = None
        task_ctx.user_data_dir = None
        task_ctx.save_profile_on_close = False
        if should_save:
            try:
                _save_and_upload_portable_profile(prof_dir, live_idx, seed_ts=seed_ts)
            except Exception:
                pass
        if prof_dir:
            shutil.rmtree(prof_dir, ignore_errors=True)


def verify_and_introspect_selectors(page):
    """Introspects live DOM controls with strict empirical guardrails."""
    updates = {}
    _log("🔍 Introspecting live selectors...", verbose=True)

    attach_sel = _CFG["i_att"]
    curr_attach = page.locator(attach_sel).first
    attach_works = False
    try:
        if curr_attach.count() > 0 and curr_attach.is_visible():
            attach_works = True
    except Exception:
        pass

    bad_words = _CFG.get("i_bad", [])
    good_words = _CFG.get("i_good", [])
    if not attach_works:
        try:
            buttons = page.locator('form button, div[class*="composer"] button').all()
            for btn in buttons:
                if not btn.is_visible():
                    continue
                aria = (btn.get_attribute("aria-label") or "").strip()
                tid = (btn.get_attribute("data-testid") or "").strip()
                has_popup = btn.get_attribute("aria-haspopup")

                lower_all = f"{aria} {tid}".lower()
                if any(bad in lower_all for bad in bad_words):
                    continue

                is_candidate = False
                if any(k in lower_all for k in good_words):
                    is_candidate = True
                elif has_popup == "menu" and not any(bad in lower_all for bad in ["model", "account", "settings"]):
                    is_candidate = True

                if is_candidate:
                    btn.click(timeout=2000)
                    page.wait_for_timeout(600)
                    menu_item = page.locator(_CFG["i_menu"]).first
                    if menu_item.count() > 0 and menu_item.is_visible():
                        page.keyboard.press("Escape")
                        new_fragment = f'button[aria-label*="{aria}" i]' if aria else f'[data-testid="{tid}"]'
                        updates["attachButton"] = f"{new_fragment}, {attach_sel}"
                        break
                    else:
                        page.keyboard.press("Escape")
        except Exception as ex:
            _log(f"⚠️ Selector attach scan error: {_safe_err(ex)}", verbose=True)

    prompt_sel = _CFG["i_prompt"]
    curr_prompt = page.locator(prompt_sel).first
    prompt_works = False
    try:
        if curr_prompt.count() > 0 and curr_prompt.is_visible():
            prompt_works = True
    except Exception:
        pass

    if not prompt_works:
        try:
            candidates = page.locator('form [contenteditable="true"], form textarea').all()
            for cand in candidates:
                if cand.is_visible():
                    box = cand.bounding_box()
                    if box and box["width"] > 100 and box["height"] > 20:
                        cid = cand.get_attribute("id")
                        if cid and f"#{cid}" not in prompt_sel:
                            updates["promptInput"] = f"#{cid}, {prompt_sel}"
                            break
        except Exception as ex:
            _log(f"⚠️ Selector prompt scan error: {_safe_err(ex)}", verbose=True)

    return updates


def sync_verified_selectors_to_store(updates):
    try:
        sel_url = f"{STORE_BASE}/{_CFG['n_sel']}"
        req = urllib.request.Request(sel_url, headers={"User-Agent": _UA})
        with urllib.request.urlopen(req, timeout=6) as r:
            data = json.loads(r.read().decode("utf-8")) or {}

        selectors = data.get("selectors", {})
        changed = False
        for k, v in updates.items():
            if selectors.get(k) != v:
                selectors[k] = v
                changed = True

        if not changed:
            return data.get("version", 2)

        data["version"] = data.get("version", 2) + 1
        data["updatedAt"] = int(time.time() * 1000)
        data["selectors"] = selectors

        req_put = urllib.request.Request(
            sel_url,
            data=json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"),
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="PUT"
        )
        with urllib.request.urlopen(req_put, timeout=8) as r_put:
            if r_put.status in (200, 204):
                _log(f"🎯 Synced updated selectors v{data['version']}", verbose=True)
                return data["version"]
    except Exception as e:
        _log(f"⚠️ Failed to sync selectors: {_safe_err(e)}", verbose=True)
    return None


def cleanup_stale_tasks(max_age_hours=12):
    """Auto-cleanup for ephemeral task nodes older than max_age_hours."""
    _log(f"🧹 Scanning stale tasks >{max_age_hours}h...", verbose=True)
    url = f"{STORE_TASKS_BASE}.json?shallow=true"
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    deleted_count = 0
    now_ms = time.time() * 1000
    cutoff_ms = now_ms - (max_age_hours * 3600 * 1000)
    one_hour_ms = 3600 * 1000

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = resp.read().decode("utf-8")
            if not data or data.strip() == "null":
                return 0
            tasks = json.loads(data)
            if not isinstance(tasks, dict):
                return 0

            for task_id in tasks.keys():
                if not str(task_id).startswith(("task_", "warm_", "probe_", "maint_")):
                    continue
                created_at = None
                parts = task_id.split("_")
                if len(parts) >= 2 and parts[1].isdigit():
                    try:
                        created_at = int(parts[1])
                    except Exception:
                        pass

                should_delete = False
                if created_at:
                    if created_at < cutoff_ms:
                        should_delete = True
                    elif now_ms - created_at > one_hour_ms:
                        try:
                            s_url = f"{STORE_TASKS_BASE}/{task_id}/status.json"
                            s_req = urllib.request.Request(s_url, headers={"User-Agent": _UA})
                            with urllib.request.urlopen(s_req, timeout=4) as s_resp:
                                st = (s_resp.read().decode("utf-8") or "").strip('"')
                                if st in ("COMPLETED", "FAILED", "CANCELLED"):
                                    should_delete = True
                        except Exception:
                            pass
                else:
                    try:
                        s_url = f"{STORE_TASKS_BASE}/{task_id}/status.json"
                        s_req = urllib.request.Request(s_url, headers={"User-Agent": _UA})
                        with urllib.request.urlopen(s_req, timeout=4) as s_resp:
                            st = (s_resp.read().decode("utf-8") or "").strip('"')
                            if st in ("COMPLETED", "FAILED", "CANCELLED"):
                                should_delete = True
                    except Exception:
                        pass

                if should_delete:
                    del_url = f"{STORE_TASKS_BASE}/{task_id}.json"
                    del_req = urllib.request.Request(del_url, method="DELETE", headers={"User-Agent": _UA})
                    try:
                        with urllib.request.urlopen(del_req, timeout=5) as del_resp:
                            if del_resp.status in (200, 204):
                                deleted_count += 1
                    except Exception as ex_del:
                        _log(f"⚠️ Cleanup delete failed for {_mask_task(task_id)}: {_safe_err(ex_del)}", verbose=True)

            if deleted_count > 0:
                print(f"🧹 Pruned {deleted_count} stale tasks.")
    except Exception as e:
        _log(f"⚠️ Task cleanup error: {_safe_err(e)}", verbose=True)

    return deleted_count


def _reset_daily_pool_quota(total: int):
    """Resets daily usage to 0/N across all accounts while preserving active live leases."""
    reset_count = 0
    total_cap = 0
    try:
        today_str = get_studio_day_string()
        saved_limit = get_max_images_per_account(default=3)

        live_status_map = {}
        try:
            with urllib.request.urlopen(urllib.request.Request(f"{STORE_STATUS_BASE}.json", headers={"User-Agent": _UA}), timeout=6) as r_ls:
                live_status_map = json.loads(r_ls.read().decode("utf-8")) or {}
        except Exception:
            live_status_map = {}

        now_rst_ms = int(time.time() * 1000)
        pool_patch = {"maxImagesPerAccount": saved_limit}
        for i in range(total):
            acc_cur = live_status_map.get(f"acc_{i}", {}) if isinstance(live_status_map, dict) else {}
            cur_by = str(acc_cur.get("bookedBy") or "")
            cur_until = int(acc_cur.get("bookedUntil") or 0)
            has_live_job = bool(cur_by and cur_by != "nightly_maintenance" and cur_until > now_rst_ms)

            pool_patch[f"acc_{i}/usage"] = 0
            pool_patch[f"acc_{i}/quotaDay"] = today_str
            pool_patch[f"acc_{i}/resetTime"] = ""
            if not has_live_job:
                pool_patch[f"acc_{i}/isBusy"] = False
                pool_patch[f"acc_{i}/bookedBy"] = ""
                pool_patch[f"acc_{i}/bookedUntil"] = 0
                pool_patch[f"acc_{i}/activeRunnerRepo"] = ""
        if pool_patch:
            req_rst = urllib.request.Request(
                f"{STORE_STATUS_BASE}.json",
                data=json.dumps(pool_patch).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="PATCH"
            )
            with urllib.request.urlopen(req_rst, timeout=8) as resp_rst:
                if resp_rst.status in (200, 204):
                    reset_count = total
                    total_cap = total * saved_limit
                    _log(f"🎯 Daily pool reset complete ({today_str})", verbose=True)
    except Exception as e_rst:
        print(f"⚠️ Quota auto-reset notice: {_safe_err(e_rst)}")
    return reset_count, total_cap


def _maintain_one_account_isolated(p, accounts, idx: int, run_ts: int, do_drift: bool = False, is_retry: bool = False):
    """Checks exactly ONE account in an isolated browser profile on its own dedicated VM/IP."""
    total = len(accounts)
    now_ms = int(time.time() * 1000)
    target_url = _CFG["t_url"]
    session_ep = _CFG["s_ep"]

    try:
        check_url = f"{STORE_STATUS_BASE}/acc_{idx}.json"
        req_c = urllib.request.Request(check_url, headers={"User-Agent": _UA})
        with urllib.request.urlopen(req_c, timeout=5) as resp_c:
            curr_status = json.loads(resp_c.read().decode("utf-8") or "{}")
            booked_until = curr_status.get("bookedUntil", 0)
            booked_by = curr_status.get("bookedBy", "")
            is_busy = curr_status.get("isBusy", False)
            if is_busy or (booked_until > now_ms and booked_by and booked_by != "nightly_maintenance"):
                remain_sec = int((booked_until - now_ms) / 1000) if booked_until > now_ms else 0
                print(f"⏳ Account #{idx+1} busy ({remain_sec}s lease).")
                return {"idx": idx, "outcome": "BUSY", "synced": False, "selectorVersion": None}
    except Exception as e_check:
        _log(f"Lock check note on Account #{idx+1}: {_safe_err(e_check)}", verbose=True)

    lock_acquired = False
    try:
        lock_url = f"{STORE_STATUS_BASE}/acc_{idx}.json"
        req_l = urllib.request.Request(
            lock_url,
            data=json.dumps({"bookedBy": "nightly_maintenance", "bookedUntil": now_ms + 120_000}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PATCH"
        )
        with urllib.request.urlopen(req_l, timeout=5) as resp_l:
            lock_acquired = resp_l.status in (200, 204)
    except Exception:
        pass

    context = None
    page = None
    acc_profile_dir = None
    acc_seed_ts = 0
    using_portable = False
    save_portable = False
    acc_start = time.time()
    maint_tid = f"maint_{run_ts}_a{idx + 1:02d}"
    new_sel_ver = None
    try:
        raw_cookie = get_active_session_blob(idx)
        context, page, acc_profile_dir, using_portable, acc_seed_ts = _open_account_context(
            p, idx, raw_cookie, dir_prefix=f"studio_maint_a{idx}_"
        )

        tag = f"[{'RETRY ' if is_retry else ''}{idx+1}/{total}]"
        print(f"{tag} 🔍 Checking Account #{idx+1} on dedicated VM/IP...")

        def _verify_live_session(check_session_api=False):
            cf = wait_through_gate_challenge(page, max_wait_sec=15.0)
            if cf:
                return "GATE_BLOCKED", cf, None

            auth_e = check_auth_expired(page)
            if auth_e:
                return "EXPIRED", auth_e, None

            try:
                comp = page.locator(_CFG["sel_comp"]).first
                comp.wait_for(state="visible", timeout=15000)
            except Exception:
                late_cf = detect_gate_challenge(page)
                if late_cf:
                    return "GATE_BLOCKED", late_cf, None
                late_auth = check_auth_expired(page)
                if late_auth:
                    return "EXPIRED", late_auth, None
                return "GATE_BLOCKED", "Input surface timeout during maintenance check", None

            payload = None
            if check_session_api:
                try:
                    sess_res = page.evaluate("""async (ep) => {
                        try {
                            const r = await fetch(ep, { credentials: 'include' });
                            if (!r.ok) return { _http: r.status };
                            const ct = (r.headers.get('content-type') || '').toLowerCase();
                            if (!ct.includes('application/json')) return { _non_json: r.status };
                            const data = await r.json();
                            return { _http: r.status, data };
                        } catch (e) { return { _err: String(e) }; }
                    }""", session_ep)
                    if isinstance(sess_res, dict):
                        if sess_res.get("_http") == 401:
                            return "EXPIRED", "HTTP 401 unauthorized session", None
                        if sess_res.get("_http") == 200:
                            payload = sess_res.get("data")
                except Exception:
                    pass

            return "ACTIVE", "Verified session + input ready", payload

        page.goto(target_url, wait_until="domcontentloaded", timeout=40000)
        time.sleep(2.0)
        state, detail, sess_payload = _verify_live_session(check_session_api=do_drift)

        if state == "EXPIRED" and using_portable and _has_session_auth_token(raw_cookie):
            _log(f"⚠️ Account #{idx+1} portable profile expired; retrying stored fresh session...", verbose=True)
            page = _hotswap_prepare_clean_page(context, page)
            inject_session_to_context(context, raw_cookie, page=page)
            page.goto(target_url, wait_until="domcontentloaded", timeout=40000)
            time.sleep(2.0)
            state, detail, sess_payload = _verify_live_session(check_session_api=do_drift)

        baseline_cookie = _get_baseline_session_blob(accounts[idx])
        if state == "EXPIRED" and not _has_session_auth_token(raw_cookie) and baseline_cookie and not _session_blobs_equal(raw_cookie, baseline_cookie):
            _log(f"⚠️ Account #{idx+1} synced token missing/corrupt; testing baseline...", verbose=True)
            page = _hotswap_prepare_clean_page(context, page)
            inject_session_to_context(context, baseline_cookie, page=page)
            page.goto(target_url, wait_until="domcontentloaded", timeout=40000)
            time.sleep(2.0)
            state, detail, sess_payload = _verify_live_session(check_session_api=do_drift)

        if state == "GATE_BLOCKED":
            print(f"🛡️ Account #{idx+1} [GATE_BLK] ({detail})")
            capture_and_upload_final_screenshot(page, maint_tid, outcome_hint="MAINT_BLOCKED", account_idx=idx)
            push_run_telemetry(
                task_id=maint_tid, status="MAINT_BLOCKED", account_idx=idx,
                duration_sec=time.time() - acc_start, is_retry=is_retry, is_prewarm=False,
                error=detail, had_customer_input=False, is_maintenance=True,
            )
            return {"idx": idx, "outcome": "GATE_BLOCKED", "synced": False, "selectorVersion": None}
        elif state == "EXPIRED":
            print(f"❌ Account #{idx+1} [EXPIRED] ({detail})")
            capture_and_upload_final_screenshot(page, maint_tid, outcome_hint="MAINT_EXPIRED", account_idx=idx)
            mark_account_expired(idx)
            push_run_telemetry(
                task_id=maint_tid, status="MAINT_EXPIRED", account_idx=idx,
                duration_sec=time.time() - acc_start, is_retry=is_retry, is_prewarm=False,
                error=detail, had_customer_input=False, is_maintenance=True,
            )
            return {"idx": idx, "outcome": "EXPIRED", "synced": False, "selectorVersion": None}
        else:
            for btn_text in _CFG.get("popups", []):
                try:
                    btn = page.locator(f'button:has-text("{btn_text}")').first
                    if btn.count() > 0 and btn.is_visible():
                        btn.click(timeout=1000)
                except Exception:
                    pass

            try:
                urllib.request.urlopen(urllib.request.Request(
                    f"{STORE_STATUS_BASE}/acc_{idx}.json",
                    data=json.dumps({"isExpired": False}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="PATCH"
                ), timeout=4)
            except Exception:
                pass

            time.sleep(1.0)
            synced = bool(sync_session_state(context, idx, page=page))
            save_portable = True

            if do_drift:
                run_zero_ai_drift_check(page, context, session_payload=sess_payload, source="nightly_maintenance")
                try:
                    discovered = verify_and_introspect_selectors(page)
                    if discovered:
                        new_sel_ver = sync_verified_selectors_to_store(discovered)
                except Exception as e_sel:
                    _log(f"⚠️ Selector note: {_safe_err(e_sel)}", verbose=True)

            capture_and_upload_final_screenshot(page, maint_tid, outcome_hint="MAINT_OK", account_idx=idx)
            push_run_telemetry(
                task_id=maint_tid, status="MAINT_OK", account_idx=idx,
                duration_sec=time.time() - acc_start, is_retry=is_retry, is_prewarm=False,
                error=None, had_customer_input=False, is_maintenance=True,
            )
            print(f"✅ Account #{idx+1} [AUTH_OK] (synced={synced})")
            return {"idx": idx, "outcome": "ACTIVE", "synced": synced, "selectorVersion": new_sel_ver}
    except Exception as e_acc:
        safe_msg = _safe_err(e_acc)
        print(f"⚠️ Maintenance error on Account #{idx+1}: {safe_msg}")
        if page:
            capture_and_upload_final_screenshot(page, maint_tid, outcome_hint="MAINT_ERROR", account_idx=idx)
        push_run_telemetry(
            task_id=maint_tid, status="MAINT_ERROR", account_idx=idx,
            duration_sec=time.time() - acc_start, is_retry=is_retry, is_prewarm=False,
            error=safe_msg, had_customer_input=False, is_maintenance=True,
        )
        return {"idx": idx, "outcome": "ERROR", "synced": False, "selectorVersion": None}
    finally:
        if context:
            if save_portable:
                _clear_ip_bound_cookies(context)
            try:
                context.close()
            except Exception:
                pass
        if save_portable and acc_profile_dir:
            try:
                _save_and_upload_portable_profile(acc_profile_dir, idx, seed_ts=acc_seed_ts)
            except Exception:
                pass
        if acc_profile_dir:
            shutil.rmtree(acc_profile_dir, ignore_errors=True)
        if lock_acquired:
            try:
                atomic_unlock_account(idx, "nightly_maintenance")
            except Exception:
                pass


def run_maintenance_prepare():
    """Stage 1 (no browser): resets daily quota, prunes stale tasks, and builds 1-VM-per-account matrix plan."""
    now_local = datetime.now(_STUDIO_TZ).strftime("%I:%M %p, %d %b %Y")
    brand = _CFG.get("brand", "STUDIO")
    reason_raw = str(os.environ.get("MAINT_REASON") or "Automated Scheduled Maintenance").strip()
    is_manual = any(tok in reason_raw.lower() for tok in ("manual", "instant", "admin"))
    force_all = str(os.environ.get("MAINT_FORCE_ALL", "0")).strip() == "1"
    min_age_hours = 0 if (force_all or is_manual) else max(0, int(os.environ.get("MAINT_MIN_AGE_HOURS", "24") or "24"))

    print(f"\n==================================================")
    print(f"🌙 MAINTENANCE PREPARE (1 ACCOUNT = 1 DEDICATED VM/IP)")
    print(f"⏰ Time: {now_local} | Reason: {reason_raw}")
    print(f"==================================================")

    accounts = get_decrypted_pool()
    total = len(accounts)
    run_ts = int(time.time() * 1000)

    init_status_map = {}
    try:
        with urllib.request.urlopen(urllib.request.Request(f"{STORE_STATUS_BASE}.json", headers={"User-Agent": _UA}), timeout=6) as r_is:
            init_status_map = json.loads(r_is.read().decode("utf-8") or "{}")
            if not isinstance(init_status_map, dict):
                init_status_map = {}
    except Exception:
        init_status_map = {}

    drift_baseline_exists = False
    try:
        with urllib.request.urlopen(urllib.request.Request(_alerts_store_url("drift_baseline.json"), headers={"User-Agent": _UA}), timeout=5) as r_db:
            raw_db = r_db.read().decode("utf-8").strip()
            if raw_db and raw_db != "null":
                parsed_db = json.loads(raw_db)
                drift_baseline_exists = bool(isinstance(parsed_db, dict) and parsed_db.get("cookieSchema"))
    except Exception:
        drift_baseline_exists = False

    due_candidates = []
    fallback_enabled = []
    fresh_skipped_count = 0
    expired_skipped_count = 0
    disabled_skipped_count = 0
    min_age_ms = min_age_hours * 3600 * 1000

    for idx in range(total):
        st_obj = init_status_map.get(f"acc_{idx}", {}) if isinstance(init_status_map.get(f"acc_{idx}"), dict) else {}
        if st_obj.get("isDisabled"):
            disabled_skipped_count += 1
            continue
        if not force_all and st_obj.get("isExpired"):
            expired_skipped_count += 1
            continue
        is_portable_ready = bool(st_obj.get("profileReady"))
        last_sync = max(
            int(st_obj.get("lastUsed") or 0),
            int(st_obj.get("lastCookieSync") or 0),
            int(st_obj.get("profileUpdatedAt") or 0),
            int(_POOL_TIMESTAMP_MS or 0),
        )
        fallback_enabled.append((last_sync, idx))
        if min_age_ms > 0 and is_portable_ready and last_sync > 0 and (run_ts - last_sync) < min_age_ms:
            fresh_skipped_count += 1
            continue
        due_candidates.append((last_sync, idx))

    due_candidates.sort(key=lambda item: (item[0], item[1]))
    selected_indices = [idx for _, idx in due_candidates[:250]]

    # Auto-seed Drift Watchdog baseline on first run even if all accounts are fresh
    if not selected_indices and not drift_baseline_exists and fallback_enabled:
        fallback_enabled.sort(key=lambda item: (item[0], item[1]))
        selected_indices = [fallback_enabled[0][1]]
        fresh_skipped_count = max(0, fresh_skipped_count - 1)
        print(f"🧬 Drift baseline not seeded yet; scheduling Account #{selected_indices[0] + 1} on 1 dedicated VM.")

    pruned_tasks = cleanup_stale_tasks(max_age_hours=12)
    reset_count, total_cap = _reset_daily_pool_quota(total)
    drift_idx = selected_indices[0] if selected_indices else -1

    batch_id = f"maint_{run_ts}_batch"
    batch_meta = {
        "runTs": run_ts,
        "total": total,
        "selectedCount": len(selected_indices),
        "freshSkipped": fresh_skipped_count,
        "expiredSkipped": expired_skipped_count,
        "disabledSkipped": disabled_skipped_count,
        "minAgeHours": min_age_hours,
        "resetCount": reset_count,
        "totalCap": total_cap,
        "prunedTasks": pruned_tasks,
        "startedAt": run_ts,
    }
    try:
        urllib.request.urlopen(urllib.request.Request(
            f"{STORE_TASKS_BASE}/{batch_id}/meta.json",
            data=json.dumps(batch_meta).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PUT"
        ), timeout=8)
    except Exception as e_bm:
        print(f"⚠️ Batch meta save notice: {_safe_err(e_bm)}")

    print(
        f"📋 Isolated Plan Ready: {len(selected_indices)}/{total} account(s) -> {len(selected_indices)} separate VMs/IPs "
        f"(fresh_skipped={fresh_skipped_count}, expired_skipped={expired_skipped_count}, disabled={disabled_skipped_count})"
    )

    dispatch_admin_alert(
        f"🌙 *{brand} - NIGHTLY MAINTENANCE STARTED*\n"
        f"⏰ *Time:* {now_local}\n"
        f"🖥️ *Mode:* 1 Account = 1 Isolated VM & Unique IP\n"
        f"⏳ Launching {len(selected_indices)}/{total} isolated unit(s) (Fresh skipped: {fresh_skipped_count}) • Daily quota reset ✅"
    )

    gh_out = os.environ.get("GITHUB_OUTPUT", "").strip()
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f_out:
            f_out.write(f"run_ts={run_ts}\n")
            f_out.write(f"has_accounts={'true' if selected_indices else 'false'}\n")
            f_out.write(f"accounts_json={json.dumps(selected_indices if selected_indices else [-1])}\n")
            f_out.write(f"drift_idx={drift_idx}\n")


def run_maintenance_single_unit():
    """Stage 2 (isolated VM): verifies exactly ONE account on its own dedicated IP and writes leaf result."""
    acc_idx = int(os.environ.get("MAINT_ACC_IDX", "-1") or "-1")
    if acc_idx < 0:
        print("ℹ️ No account assigned to this unit. Exiting cleanly.")
        return
    run_ts = int(os.environ.get("MAINT_RUN_TS", "0") or "0") or int(time.time() * 1000)
    drift_idx = int(os.environ.get("MAINT_DRIFT_IDX", "-2") or "-2")
    do_drift = (acc_idx == drift_idx)

    accounts = get_decrypted_pool()
    if acc_idx >= len(accounts):
        print(f"⚠️ Account index {acc_idx} out of range ({len(accounts)}).")
        return

    stagger_sec = (acc_idx % 5) * 1.5
    if stagger_sec > 0:
        time.sleep(stagger_sec)

    sync_playwright = _load_sync_playwright()
    with sync_playwright() as p:
        res = _maintain_one_account_isolated(p, accounts, acc_idx, run_ts, do_drift=do_drift, is_retry=False)
        if res.get("outcome") == "BUSY":
            print(f"⏳ Account #{acc_idx + 1} busy; waiting 20s for single retry...")
            time.sleep(20.0)
            res = _maintain_one_account_isolated(p, accounts, acc_idx, run_ts, do_drift=do_drift, is_retry=True)

    batch_id = f"maint_{run_ts}_batch"
    try:
        urllib.request.urlopen(urllib.request.Request(
            f"{STORE_TASKS_BASE}/{batch_id}/results/acc_{acc_idx}.json",
            data=json.dumps(res).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PUT"
        ), timeout=8)
    except Exception as e_wr:
        print(f"⚠️ Unit result write notice: {_safe_err(e_wr)}")


def run_maintenance_summarize():
    """Stage 3 (no browser): aggregates all isolated VM unit results and sends one consolidated report."""
    run_ts = int(os.environ.get("MAINT_RUN_TS", "0") or "0")
    brand = _CFG.get("brand", "STUDIO")
    batch_id = f"maint_{run_ts}_batch"
    batch_data = {}
    if run_ts > 0:
        try:
            with urllib.request.urlopen(urllib.request.Request(f"{STORE_TASKS_BASE}/{batch_id}.json", headers={"User-Agent": _UA}), timeout=8) as r_b:
                raw_b = r_b.read().decode("utf-8").strip()
                if raw_b and raw_b != "null":
                    batch_data = json.loads(raw_b) or {}
        except Exception as e_rb:
            print(f"⚠️ Batch read notice: {_safe_err(e_rb)}")

    meta = batch_data.get("meta") if isinstance(batch_data.get("meta"), dict) else {}
    results = batch_data.get("results") if isinstance(batch_data.get("results"), dict) else {}

    total = int(meta.get("total") or 0)
    selected_cnt = int(meta.get("selectedCount") or len(results))
    fresh_skipped = int(meta.get("freshSkipped") or 0)
    min_age_hours = int(meta.get("minAgeHours") or 0)
    reset_count = int(meta.get("resetCount") or total)
    total_cap = int(meta.get("totalCap") or 0)
    pruned_tasks = int(meta.get("prunedTasks") or 0)

    active_count = 0
    refreshed_count = 0
    expired_count = 0
    cf_blocked_count = 0
    busy_count = 0
    sel_ver = None

    for item in results.values():
        if not isinstance(item, dict):
            continue
        out = str(item.get("outcome") or "").upper()
        if out == "ACTIVE":
            active_count += 1
            if item.get("synced"):
                refreshed_count += 1
        elif out == "EXPIRED":
            expired_count += 1
        elif out == "GATE_BLOCKED":
            cf_blocked_count += 1
        elif out == "BUSY":
            busy_count += 1
        if item.get("selectorVersion"):
            sel_ver = item.get("selectorVersion")

    selector_status_msg = f"Selectors updated to v{sel_ver}" if sel_ver else "Selectors verified (v2)"
    end_local = datetime.now(_STUDIO_TZ).strftime("%I:%M %p, %d %b %Y")
    fresh_note = f"Fresh <{min_age_hours}h Skipped: {fresh_skipped}" if min_age_hours > 0 else f"Skipped: {fresh_skipped}"
    busy_line = f"⏳ *Busy (Deferred):* {busy_count}\n" if busy_count > 0 else ""

    summary_msg = (
        f"✅ *{brand} - NIGHTLY MAINTENANCE COMPLETED* 🌟\n"
        f"══════════════════════════════\n"
        f"🖥️ *Isolation:* 1 Account = 1 Separate VM/IP\n"
        f"📊 *Pool Accounts:* {selected_cnt}/{total} Checked ({fresh_note})\n"
        f"🟢 *Active & Kept-Alive:* {active_count}\n"
        f"🔄 *Tokens Rotated & Synced:* {refreshed_count}\n"
        f"🔴 *Confirmed Expired:* {expired_count}\n"
        f"🛡️ *Challenge Skipped (Unchanged):* {cf_blocked_count}\n"
        f"{busy_line}"
        f"🎯 *Daily Pool Reset:* {total_cap}/{total_cap} Available ({reset_count} Accounts Cleaned ✅)\n"
        f"🎯 *DOM Selectors:* {selector_status_msg}\n"
        f"🧹 *Ephemeral Tasks Pruned:* {pruned_tasks}\n"
        f"⏰ *Completion Time:* {end_local}\n"
        f"══════════════════════════════\n"
        f"🛡️ Isolated per-VM keep-alive & daily pool capacity refreshed."
    )
    dispatch_admin_alert(summary_msg)
    print(f"\n📊 Maintenance summary: checked={selected_cnt}/{total}, active={active_count}, synced={refreshed_count}, expired={expired_count}, gate_skipped={cf_blocked_count}, busy={busy_count}")

    if run_ts > 0:
        try:
            urllib.request.urlopen(urllib.request.Request(
                f"{STORE_TASKS_BASE}/{batch_id}.json",
                headers={"User-Agent": _UA},
                method="DELETE"
            ), timeout=5)
        except Exception:
            pass


def run_scheduled_maintenance():
    """Fallback single-command entry point (for local runs outside GitHub Actions matrix)."""
    run_ts = int(time.time() * 1000)
    accounts = get_decrypted_pool()
    total = len(accounts)
    sync_playwright = _load_sync_playwright()
    with sync_playwright() as p:
        for idx in range(total):
            _maintain_one_account_isolated(p, accounts, idx, run_ts, do_drift=(idx == 0), is_retry=False)
    cleanup_stale_tasks(max_age_hours=12)
    _reset_daily_pool_quota(total)


if __name__ == "__main__":
    target_task_id = "test_task"
    if len(sys.argv) > 1:
        target_task_id = sys.argv[1]
    else:
        event_path = os.environ.get("GITHUB_EVENT_PATH", "")
        if event_path and os.path.exists(event_path):
            with open(event_path, "r") as f:
                event_data = json.load(f)
            target_task_id = event_data.get("client_payload", {}).get("task_id", "task_default")

    if target_task_id == "nightly_prepare":
        run_maintenance_prepare()
    elif target_task_id == "nightly_unit":
        run_maintenance_single_unit()
    elif target_task_id == "nightly_summarize":
        run_maintenance_summarize()
    elif target_task_id == "nightly_maintenance" or os.environ.get("RUN_MODE") == "NIGHTLY_MAINTENANCE":
        run_scheduled_maintenance()
    else:
        try:
            process_runner_task(target_task_id)
        except Exception as fatal_e:
            err_msg = f"FATAL_WORKER_CRASH: {_safe_err(fatal_e)}"
            print(f"💥 Unhandled error for {_mask_task(target_task_id)}: {err_msg}")
            _report_runner_runtime_health("infra_fail", _CURRENT_TASK_META.get("accountIndex"), err_msg)
            try:
                req_st = urllib.request.Request(f"{STORE_TASKS_BASE}/{target_task_id}/status.json", headers={"User-Agent": _UA})
                with urllib.request.urlopen(req_st, timeout=4) as r_st:
                    st = json.loads(r_st.read().decode("utf-8")) or ""
                if st not in ("COMPLETED", "FAILED", "CANCELLED"):
                    update_task_result(target_task_id, "FAILED", error=err_msg)
                    update_slot_data(target_task_id, {"status": "FAILED", "error": err_msg})
            except Exception:
                pass
            raise
