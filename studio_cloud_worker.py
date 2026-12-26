import base64
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import io
import json
import math
import os
import random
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


_AEAD_MAGIC = b"GCM1"
_AEAD_AAD = b"s-v1"


def _encrypt_bytes_aes(raw_bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = _get_cipher_key()
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, raw_bytes, _AEAD_AAD)
    return _AEAD_MAGIC + nonce + ct


def _decrypt_bytes_aes(enc_bytes):
    key = _get_cipher_key()
    if enc_bytes.startswith(_AEAD_MAGIC) and len(enc_bytes) >= 32:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce, ct = enc_bytes[4:16], enc_bytes[16:]
        return AESGCM(key).decrypt(nonce, ct, _AEAD_AAD)

    # Backward-compatible reader for legacy archives encrypted before GCM1
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding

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
_TZ_OFFSET = timedelta(minutes=int(_CFG.get("tz_min", 0)))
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
                    a_kw = list(_CFG.get("a_kw") or ())
                    if len(a_kw) >= 8:
                        if a_kw[0] in msg_up and alerts_cfg.get("maintenance", True) is False:
                            return False
                        if (a_kw[1] in msg_up or a_kw[2] in msg_up or a_kw[3] in msg_up) and alerts_cfg.get("systemDrift", True) is False:
                            return False
                        if (a_kw[4] in msg_up or a_kw[5] in msg_up or a_kw[6] in msg_up) and alerts_cfg.get("expiredAccount", True) is False:
                            return False
                        if a_kw[7] in msg_up and alerts_cfg.get("otherAlerts", True) is False:
                            return False
                    a_fk = list(_CFG.get("a_fk") or ())
                    if len(a_fk) < 4:
                        return False
                    k_inst, k_tok, k_rcpt, k_cid = a_fk[0], a_fk[1], a_fk[2], a_fk[3]
                    api_url = cfg.get("apiUrl") or api_url
                    id_instance = cfg.get(k_inst) or id_instance
                    api_token = cfg.get(k_tok) or api_token
                    chat_id = cfg.get(k_rcpt) or chat_id
                    if isinstance(cfg.get("backup"), dict):
                        backup_cfg = cfg["backup"]
                    for t in (cfg.get("extraTargets") or []):
                        if isinstance(t, dict) and t.get("active", True) is not False and t.get(k_cid):
                            extra_chats.append(str(t[k_cid]).strip())
        except Exception:
            pass

        if not is_enabled or not api_url or not id_instance or not api_token or not chat_id:
            return False

        a_fk = list(_CFG.get("a_fk") or ())
        if len(a_fk) < 4:
            return False
        k_inst, k_tok, k_cid = a_fk[0], a_fk[1], a_fk[3]

        for sv in (api_url, api_token, id_instance, chat_id, backup_cfg.get(k_tok, "")):
            _mask_gha_secret(sv)

        alert_tpl = _CFG.get("alert_tpl", "")
        if not alert_tpl:
            return False

        def _post_one(base_u, inst_id, tok, target_cid):
            u = f"{str(base_u).rstrip('/')}{alert_tpl.format(id_instance=inst_id, api_token=tok)}"
            data_bytes = json.dumps({k_cid: target_cid, "message": message}, ensure_ascii=False).encode("utf-8")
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
            if not ok_sent and backup_cfg.get("autoFailover", True) is not False and backup_cfg.get("apiUrl") and backup_cfg.get(k_inst) and backup_cfg.get(k_tok):
                try:
                    ok_sent = _post_one(backup_cfg["apiUrl"], backup_cfg[k_inst], backup_cfg[k_tok], cid)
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


_ALLOWED_ROOT_FILES = {"Local State", "First Run"}
_ALLOWED_PROFILE_ROOTS = {"Default", "Profile 1"}
_ALLOWED_PROFILE_FILES = {
    "Preferences",
    "Secure Preferences",
    "Cookies",
    "Cookies-journal",
    "Web Data",
    "Web Data-journal",
    "Account Web Data",
    "Account Web Data-journal",
    "DIPS",
    "DIPS-wal",
    "DIPS-shm",
    "SharedStorage",
    "SharedStorage-wal",
}
_ALLOWED_PROFILE_DIRS = {
    "Network",
    "Local Storage",
    "Session Storage",
    "IndexedDB",
    "WebStorage",
    "databases",
}
_LOCK_FILE_NAMES = ("SingletonLock", "SingletonCookie", "SingletonSocket", "lockfile", "LOCK")


def _is_whitelisted_profile_path(ti_name: str) -> bool:
    rel = str(ti_name or "").replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    if rel in ("", "."):
        return True
    parts = [p for p in rel.split("/") if p]
    if not parts:
        return True
    base = parts[-1]
    if base in _LOCK_FILE_NAMES or base.startswith("Singleton"):
        return False
    if len(parts) == 1:
        return parts[0] in _ALLOWED_ROOT_FILES or parts[0] in _ALLOWED_PROFILE_ROOTS
    if parts[0] not in _ALLOWED_PROFILE_ROOTS:
        return False
    if len(parts) == 2:
        return parts[1] in _ALLOWED_PROFILE_FILES or parts[1] in _ALLOWED_PROFILE_DIRS
    return parts[1] in _ALLOWED_PROFILE_DIRS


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
            headers={"X-Worker-Hmac": sig, "User-Agent": _UA},
            method="DELETE",
        )
        urllib.request.urlopen(req, timeout=6)
    except Exception:
        pass


def _make_worker_sig(subject):
    return hmac.new(MASTER_SALT, str(subject).encode("utf-8"), hashlib.sha256).hexdigest()


def _make_profile_sig(account_idx):
    return _make_worker_sig(f"profile:{int(account_idx)}")


def _strip_profile_caches(profile_dir):
    if not profile_dir or not os.path.isdir(profile_dir):
        return
    for lname in _LOCK_FILE_NAMES:
        lp = os.path.join(profile_dir, lname)
        if os.path.lexists(lp):
            try:
                os.unlink(lp)
            except Exception:
                pass


def _get_account_seed_ts(account_idx, acc_obj=None):
    try:
        req = urllib.request.Request(f"{STORE_STATUS_BASE}/acc_{int(account_idx)}.json", headers={"User-Agent": _UA})
        with urllib.request.urlopen(req, timeout=5) as r:
            st = json.loads(r.read().decode("utf-8") or "{}")
            if isinstance(st, dict):
                pts = int(st.get("profileSeedTs") or 0)
                if pts > 0:
                    return pts
    except Exception:
        pass
    if acc_obj is None:
        try:
            accs = get_decrypted_pool()
            if 0 <= int(account_idx) < len(accs):
                acc_obj = accs[int(account_idx)]
        except Exception:
            acc_obj = None
    per_acc_ts = int(acc_obj.get("timestamp") or 0) if isinstance(acc_obj, dict) else 0
    return per_acc_ts if per_acc_ts > 0 else int(_POOL_TIMESTAMP_MS or 0)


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
        req = urllib.request.Request(url, headers={"X-Worker-Hmac": sig, "User-Agent": _UA}, method="GET")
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
        time.sleep(1.0)
        _strip_profile_caches(profile_dir)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=6) as tar:
            tar.add(
                profile_dir,
                arcname=".",
                filter=lambda ti: ti if _is_whitelisted_profile_path(ti.name) else None,
            )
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
                "X-Worker-Hmac": sig,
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
                "lastCookieSync": now_ms,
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
    """No-op: Remote profile archive is saved directly on browser close."""
    return bool(account_idx is not None and context is not None)


def _discover_account_indices(status_data=None):
    """Discovers active numeric acc_* indices from status store (falls back to pool)."""
    if status_data is None:
        try:
            req = urllib.request.Request(f"{STORE_STATUS_BASE}.json", headers={"User-Agent": _UA})
            with urllib.request.urlopen(req, timeout=8) as r:
                status_data = json.loads(r.read().decode("utf-8") or "{}")
        except Exception:
            status_data = {}
    if isinstance(status_data, dict):
        idxs = sorted(
            int(k[4:]) for k, v in status_data.items()
            if str(k).startswith("acc_") and str(k)[4:].isdigit() and isinstance(v, dict)
        )
        if idxs:
            return idxs
    try:
        return list(range(len(get_decrypted_pool())))
    except Exception:
        return []


def get_active_session_blob(account_idx=None):
    idx = int(account_idx) if account_idx is not None else 0
    try:
        req_st = urllib.request.Request(f"{STORE_STATUS_BASE}/acc_{idx}.json", headers={"User-Agent": _UA})
        with urllib.request.urlopen(req_st, timeout=5) as r_st:
            st_obj = json.loads(r_st.read().decode("utf-8") or "{}")
            if isinstance(st_obj, dict) and st_obj.get("profileReady"):
                _log(f"🎯 Account #{idx + 1} [Remote Profile]", verbose=True)
                return "REMOTE_PROFILE"
    except Exception:
        pass

    req_tokens = tuple(_CFG.get("ck_tok") or [])
    for secret_base, label in ((STORE_SECRETS_BASE, "Secrets"), (STORE_STATUS_BASE, "Legacy")):
        try:
            req_fresh = urllib.request.Request(f"{secret_base}/acc_{idx}.json", headers={"User-Agent": _UA})
            with urllib.request.urlopen(req_fresh, timeout=5) as resp:
                stat_obj = json.loads(resp.read().decode("utf-8")) or {}
                fresh_enc = stat_obj.get("freshCookie", "")
                if fresh_enc and isinstance(fresh_enc, str) and len(fresh_enc) > 30:
                    decrypted = decrypt_data_aes(fresh_enc)
                    if decrypted and (not req_tokens or any(t in decrypted for t in req_tokens)):
                        _log(f"🎯 Account #{idx + 1} [Fresh/{label}]", verbose=True)
                        return decrypted
        except Exception:
            pass

    try:
        accounts = get_decrypted_pool()
        if 0 <= idx < len(accounts):
            _log(f"🎯 Account #{idx + 1} [Pool Baseline]", verbose=True)
            return _get_baseline_session_blob(accounts[idx])
    except Exception:
        pass
    return "REMOTE_PROFILE"


def _parse_cookie_items_for_playwright(raw_session_blob):
    """Normalizes structured JSON/list cookies OR legacy flat 'k=v; ...' strings for Playwright add_cookies()."""
    target_url = _CFG["t_url"]
    skip_ephemeral_keys = set(_CFG.get("skip_ck", []))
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
            if not name or not val or name in skip_ephemeral_keys:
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
        if not k or not v or k in skip_ephemeral_keys:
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
    dev_ck_val = None
    for pw_c in pw_cookies:
        if did_ck_name and pw_c.get("name") == did_ck_name and not dev_ck_val and pw_c.get("value"):
            dev_ck_val = str(pw_c["value"]).strip()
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
    if did_ck_name and dev_ck_val and did_ck_name not in ls_map:
        ls_map[did_ck_name] = json.dumps(dev_ck_val)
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
    _CURRENT_TASK_META["photoRate"] = round(float(dev.get("photoRate", 10) or 10), 2)
    return True, "AUTHORIZED"


def deduct_server_device_credit(device_id, slot_id="", bill_key=""):
    """Authoritative, idempotent server-side credit deduction + immutable ledger entry."""
    if not device_id:
        return False
    credits_url = f"{STORE_BASE}/{_CFG['n_devs']}/{device_id}/photoCredits.json"
    ledger_node = str(_CFG.get("n_ledgers") or "").strip()
    if not ledger_node:
        return False
    claimed_ledger_url = None
    try:
        if _CURRENT_TASK_META.get("deviceId") == device_id and "devicePlanFree" in _CURRENT_TASK_META:
            if _CURRENT_TASK_META["devicePlanFree"]:
                return True
            legacy_balance = int(_CURRENT_TASK_META.get("legacyBalance", 0))
            unit_rate = round(float(_CURRENT_TASK_META.get("photoRate", 10.0) or 10.0), 2)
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
            unit_rate = round(float(dev.get("photoRate", 10.0) or 10.0), 2)

        # 1. Atomic Idempotency Lock: 1 Person (billKey) can NEVER be billed twice even if two VMs race
        raw_bk = str(bill_key or slot_id or f"t_{int(time.time() * 1000)}").strip()
        clean_bk = re.sub(r"[^a-zA-Z0-9_-]", "", raw_bk)[:64]
        txn_id = f"{_CFG.get('tx_pfx', 'TX_')}{clean_bk}"
        ledger_url = f"{STORE_BASE}/{ledger_node}/{device_id}/{txn_id}.json"
        now_ms = int(time.time() * 1000)
        try:
            claim_req = urllib.request.Request(
                ledger_url,
                data=json.dumps({
                    "id": txn_id,
                    "deviceId": device_id,
                    "type": "PHOTO_DEBIT",
                    "status": "PENDING",
                    "taskId": str(slot_id or ""),
                    "billKey": clean_bk,
                    "timestamp": now_ms,
                }).encode("utf-8"),
                headers={"Content-Type": "application/json", "If-None-Match": "*", "User-Agent": _UA},
                method="PUT"
            )
            with urllib.request.urlopen(claim_req, timeout=8):
                claimed_ledger_url = ledger_url
        except urllib.error.HTTPError as he_claim:
            if he_claim.code == 412:
                print(f"🛡️ Duplicate billing blocked for {txn_id} (already billed by another VM)")
                return True
            raise

        # 2. Atomic ETag CAS decrement on photoCredits.json
        import random
        max_attempts = 10
        deducted_prev = None
        deducted_new = None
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
                    if claimed_ledger_url:
                        try:
                            urllib.request.urlopen(urllib.request.Request(claimed_ledger_url, method="DELETE"), timeout=5)
                        except Exception:
                            pass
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
                    deducted_prev = cur_credits
                    deducted_new = new_credits
                    _log(f"💳 Node state synced (CAS #{attempt + 1})", verbose=True)
                    break

            except urllib.error.HTTPError as he:
                if he.code == 412:
                    time.sleep(random.uniform(0.06, 0.14) * (attempt + 1))
                    continue
                raise

        if deducted_new is None:
            if claimed_ledger_url:
                try:
                    urllib.request.urlopen(urllib.request.Request(claimed_ledger_url, method="DELETE"), timeout=5)
                except Exception:
                    pass
            print(f"⚠️ Node state sync exhausted {max_attempts} retries for {_mask_device(device_id)}")
            return False

        # 3. Finalize immutable PHOTO_DEBIT ledger entry (100% Passbook reconciliation)
        try:
            dt_str = datetime.now(_STUDIO_TZ).strftime("%d %b %Y, %I:%M %p")
            final_entry = {
                "id": txn_id,
                "deviceId": device_id,
                "type": "PHOTO_DEBIT",
                "status": "CONFIRMED",
                "creditsDelta": -1,
                "rate": unit_rate,
                "amount": -unit_rate,
                "paymentMode": str(_CFG.get("tx_mode") or "CLOUD_TASK"),
                "txnRef": str(slot_id or clean_bk),
                "taskId": str(slot_id or ""),
                "billKey": clean_bk,
                "remarks": str(_CFG.get("tx_note") or "Cloud Task (Server Verified)"),
                "previousBalance": deducted_prev,
                "closingBalance": deducted_new,
                "dateString": dt_str,
                "timestamp": int(time.time() * 1000),
                "recordedBy": "CLOUD_WORKER",
            }
            fin_req = urllib.request.Request(
                ledger_url,
                data=json.dumps(final_entry, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": _UA},
                method="PUT"
            )
            urllib.request.urlopen(fin_req, timeout=8)
        except Exception as e_led:
            _log(f"⚠️ Ledger finalize note: {_safe_err(e_led)}", verbose=True)
        return True
    except Exception as e:
        if claimed_ledger_url:
            try:
                urllib.request.urlopen(urllib.request.Request(claimed_ledger_url, method="DELETE"), timeout=5)
            except Exception:
                pass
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
        hub_lbl = str(_CFG.get("m_hub") or "local console")
        sent_consolidated = _evaluate_sync_alert(account_idx)
        if not sent_consolidated:
            dispatch_admin_alert(
                f"🔴 *{brand} - SESSION EXPIRED ALERT!* ⚠️\n"
                f"━━━━━━━━━━━━━━━━━━━━━━━\n"
                f"👤 *Account:* {acc_num} (`acc_{account_idx}`)\n"
                f"☁️ *Detected By:* Cloud Runner\n"
                f"🕒 *Time:* {now_str}\n"
                f"━━━━━━━━━━━━━━━━━━━━━━━\n"
                f"🛠️ *Action Required:* Please refresh this account's session on your {hub_lbl}!"
            )
    except Exception as ex:
        print(f"Failed to mark expired: {_safe_err(ex)}")


def _evaluate_sync_alert(newly_expired_idx):
    """Consolidated session-sync trigger alert (2+ expired or >=10% or 3-in-15m wave; zero spam)."""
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

        sync_id = str(_CFG.get("m_sync_id") or "sync_needed")
        sync_src = str(_CFG.get("m_sync_src") or "sync_watchdog")
        sync_short = str(_CFG.get("m_sync_s") or "Sync")
        sync_full = str(_CFG.get("m_sync") or "SESSION SYNC")
        sync_meta = str(_CFG.get("m_sync_meta") or "sync_alert_meta.json")
        hub_lbl = str(_CFG.get("m_hub") or "local console")

        alert_obj = {
            "id": sync_id,
            "type": sync_id,
            "severity": sev,
            "title": f"🌾 Run {sync_short} {'NOW' if is_critical else 'Soon'} ({exp_cnt} Expired)",
            "summary": summary,
            "diffs": [f"Expired Accounts: {list_str}", f"Ready Accounts: {ready_cnt}", f"Remaining Quota: {rem_photos}/{cap_total}"],
            "expiredCount": exp_cnt,
            "source": sync_src,
            "createdAt": now_ms,
            "acknowledged": False,
        }
        try:
            urllib.request.urlopen(urllib.request.Request(
                _alerts_store_url(f"active/{sync_id}.json"),
                data=json.dumps(alert_obj, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="PUT"
            ), timeout=5)
        except Exception:
            pass

        meta = {}
        try:
            with urllib.request.urlopen(urllib.request.Request(_alerts_store_url(sync_meta), headers={"User-Agent": _UA}), timeout=4) as rm:
                m_val = json.loads(rm.read().decode("utf-8") or "{}")
                if isinstance(m_val, dict):
                    meta = m_val
        except Exception:
            meta = {}

        last_sent = int(meta.get("lastSentAt") or 0)
        last_cnt = int(meta.get("lastExpiredCount") or 0)
        last_sev = str(meta.get("lastSeverity") or "")
        should_send_alert = (
            last_sent == 0
            or (sev == "critical" and last_sev != "critical")
            or (exp_cnt >= last_cnt + 2)
            or (now_ms - last_sent >= 7_200_000)
        )
        if not should_send_alert:
            return True

        brand = _CFG.get("brand", "STUDIO")
        head_icon = "🚨" if is_critical else "⚠️"
        wave_line = f"🌊 *Alert:* Sudden wave — {len(distinct_wave)} accounts expired in last 15 min!\n" if is_wave else ""
        dispatch_admin_alert(
            f"{head_icon} *{brand} - RUN {sync_full} {'NOW' if is_critical else 'SOON'}!* 🌾\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"🔴 *Expired Accounts ({exp_cnt}/{total_enabled}):* {list_str}\n"
            f"{wave_line}"
            f"🟢 *Ready Accounts Left:* {ready_cnt}\n"
            f"📊 *Remaining Daily Quota:* {rem_photos}/{cap_total} Photos\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"🛠️ Run {sync_short} on your {hub_lbl} to restore expired sessions."
        )
        try:
            urllib.request.urlopen(urllib.request.Request(
                _alerts_store_url(sync_meta),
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
            "activeRunnerRepo": "",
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
            acc_indices = _discover_account_indices(status_data)

            candidates = []
            busy_count = 0

            clean_dev = str(device_id or "").strip()
            strict_map = (status_data.get("routingMeta") or {}).get("strictDevices") or {}
            has_own_ded = bool(clean_dev and any(
                str((status_data.get(f"acc_{j}") or {}).get("dedicatedDeviceId") or "").strip() == clean_dev
                for j in acc_indices
            ))
            is_strict_dev = bool(clean_dev and strict_map.get(clean_dev) and has_own_ded)

            for i in acc_indices:
                if i in exclude_indices:
                    continue
                acc_info = status_data.get(f"acc_{i}", {})
                if acc_info.get("isExpired", False) or acc_info.get("isDisabled", False) or not acc_info.get("profileReady", False):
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
    """Detects this runner VM IP's real IANA timezone so Chrome never leaks UTC."""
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
            with urllib.request.urlopen(req, timeout=4.0) as resp:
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


def _launch_browser_context(p, user_data_dir):
    """Launches authentic headed Chrome on Xvfb (portable persistent profile, IP-matched TZ)."""
    use_headless = sys.platform.startswith("linux") and not os.environ.get("DISPLAY")
    browser_tz = detect_ip_timezone()
    args = [
        "--password-store=basic",
        "--no-sandbox",
        "--disable-setuid-sandbox",
        "--disable-dev-shm-usage",
        "--window-size=1280,850",
    ]
    return p.chromium.launch_persistent_context(
        user_data_dir=user_data_dir,
        channel="chrome",
        headless=use_headless,
        no_viewport=True,
        locale="en-US",
        timezone_id=browser_tz,
        args=args,
    )


def _open_account_context(p, account_idx, raw_cookie, dir_prefix="studio_prof_"):
    """Opens a persistent browser context directly from remote profile store."""
    seed_ts = _get_account_seed_ts(account_idx)
    user_data_dir = tempfile.mkdtemp(prefix=f"{dir_prefix}a{int(account_idx)}_")
    prof_ok, used_seed_ts, prof_reason = _download_portable_profile(account_idx, user_data_dir, expected_seed_ts=seed_ts)
    context = _launch_browser_context(p, user_data_dir)
    page = context.pages[0] if context.pages else context.new_page()
    if prof_ok:
        print(f"🧳 Account #{int(account_idx)+1}: Opened Portable Chrome Profile (zero injection)")
        return context, page, user_data_dir, True, (used_seed_ts or seed_ts)
    if raw_cookie and raw_cookie != "REMOTE_PROFILE":
        inject_session_to_context(context, raw_cookie, page=page)
        print(f"🛠️ Account #{int(account_idx)+1}: Auto-bootstrapping Portable Profile ({prof_reason})...")
    else:
        print(f"⚠️ Account #{int(account_idx)+1}: Remote profile unavailable ({prof_reason})")
    return context, page, user_data_dir, False, seed_ts


def _human_move_and_click(page, tx, ty):
    """Natural Bezier mouse movement + realistic press/release for checkbox verification."""
    try:
        vp = page.viewport_size or {"width": 1280, "height": 850}
        vw, vh = float(vp.get("width", 1280)), float(vp.get("height", 850))
        sx = random.uniform(vw * 0.22, vw * 0.68)
        sy = random.uniform(vh * 0.22, vh * 0.65)
        tx = max(6.0, min(vw - 6.0, float(tx) + random.uniform(-2.5, 2.5)))
        ty = max(6.0, min(vh - 6.0, float(ty) + random.uniform(-2.0, 2.0)))
        cx = (sx + tx) / 2.0 + random.uniform(-65.0, 65.0)
        cy = (sy + ty) / 2.0 + random.uniform(-45.0, 45.0)
        steps = random.randint(14, 24)
        page.mouse.move(sx, sy)
        for i in range(1, steps + 1):
            t = i / steps
            u = t * t * (3.0 - 2.0 * t)
            mt = 1.0 - u
            nx = (mt * mt) * sx + 2.0 * mt * u * cx + (u * u) * tx + random.uniform(-1.0, 1.0)
            ny = (mt * mt) * sy + 2.0 * mt * u * cy + (u * u) * ty + random.uniform(-1.0, 1.0)
            page.mouse.move(max(4.0, min(vw - 4.0, nx)), max(4.0, min(vh - 4.0, ny)))
            time.sleep(random.uniform(0.008, 0.018))
        page.mouse.move(tx, ty)
        time.sleep(random.uniform(0.06, 0.14))
        page.mouse.down()
        time.sleep(random.uniform(0.055, 0.125))
        page.mouse.up()
        return True
    except Exception:
        return False


def _find_gate_click_target(page):
    """Locates the interactive checkbox coordinates inside a bot-verification widget/iframe."""
    def _box_to_point(box):
        if not box or box.get("width", 0) < 20 or box.get("height", 0) < 20:
            return None
        w = float(box["width"])
        h = float(box["height"])
        if w > 120.0:
            return (float(box["x"]) + random.uniform(26.0, 36.0), float(box["y"]) + h * random.uniform(0.45, 0.55))
        return (float(box["x"]) + w * 0.5, float(box["y"]) + h * 0.5)

    for sel in (_CFG.get("g_click") or ()):
        try:
            loc = page.locator(sel)
            cnt = min(loc.count(), 4)
            for i in range(cnt):
                item = loc.nth(i)
                if item.is_visible():
                    pt = _box_to_point(item.bounding_box())
                    if pt:
                        return pt
        except Exception:
            continue

    g_routes = tuple(_CFG.get("g_routes") or ())
    if g_routes:
        try:
            for fr in page.frames:
                f_url = (fr.url or "").lower()
                if any(tok in f_url for tok in g_routes):
                    try:
                        fe = fr.frame_element()
                        pt = _box_to_point(fe.bounding_box())
                        if pt:
                            return pt
                    except Exception:
                        continue
        except Exception:
            pass
    return None


def detect_gate_challenge(page):
    """Detects bot verification / interstitial gates."""
    try:
        title = (page.title() or "").strip().lower()
        if any(tok in title for tok in _CFG.get("g_titles", [])):
            return "Gate challenge title detected"
        g_dom = _CFG.get("g_dom")
        if g_dom:
            loc = page.locator(g_dom)
            if loc.count() > 0:
                try:
                    if loc.first.is_visible():
                        return "Gate challenge DOM detected"
                except Exception:
                    return "Gate challenge DOM detected"
        g_texts = _CFG.get("g_texts") or []
        if g_texts:
            comp_vis = False
            try:
                comp_vis = page.locator(_CFG["sel_comp"]).first.is_visible()
            except Exception:
                comp_vis = False
            if not comp_vis:
                body_txt = (page.evaluate("() => (document.body && document.body.innerText || '').slice(0, 1200)") or "").lower()
                if any(t in body_txt for t in g_texts):
                    return "Gate verification prompt detected"
    except Exception:
        pass
    return None


def wait_through_gate_challenge(page, max_wait_sec=18.0, max_clicks=3):
    """Waits briefly for auto-pass, then attempts up to max_clicks human clicks on verification checkbox."""
    last_detected = detect_gate_challenge(page)
    if not last_detected:
        return None

    t0 = time.time()
    while (time.time() - t0) < min(2.5, max_wait_sec):
        time.sleep(0.5)
        last_detected = detect_gate_challenge(page)
        if not last_detected:
            return None

    clicks_done = 0
    while (time.time() - t0) < max_wait_sec and clicks_done < max_clicks:
        last_detected = detect_gate_challenge(page)
        if not last_detected:
            return None

        pt = _find_gate_click_target(page)
        if pt:
            clicks_done += 1
            print(f"🖱️ Gate check click attempt {clicks_done}/{max_clicks}...")
            _human_move_and_click(page, pt[0], pt[1])
            wait_end = min(time.time() + 4.0, t0 + max_wait_sec)
            while time.time() < wait_end:
                time.sleep(0.5)
                last_detected = detect_gate_challenge(page)
                if not last_detected:
                    print(f"✅ Gate verification cleared after click #{clicks_done}")
                    return None
                try:
                    if page.locator(_CFG["sel_comp"]).first.is_visible():
                        print(f"✅ Gate cleared & composer visible after click #{clicks_done}")
                        return None
                except Exception:
                    pass
        else:
            time.sleep(0.8)

    return detect_gate_challenge(page)


def dismiss_ui_overlays(page):
    """Dismisses in-page non-auth modals/popups (Pricing, Upgrade, Promo) via X/close buttons or Escape."""
    if page is None or check_auth_expired(page):
        return False
    dismissed = False
    ov_dialog = _CFG.get("ov_dialog") or '[role="dialog"], [aria-modal="true"]'
    ov_close = _CFG.get("ov_close") or 'button[aria-label*="Close" i], button[aria-label*="Dismiss" i]'
    pop_texts = _CFG.get("popups") or []

    try:
        dialogs = page.locator(ov_dialog)
        d_cnt = min(dialogs.count(), 4)
        for i in range(d_cnt):
            dlg = dialogs.nth(i)
            try:
                if not dlg.is_visible():
                    continue
            except Exception:
                continue
            if check_auth_expired(page):
                return False

            closed_this = False
            # 1. Explicit Cross (×) / Close icon button inside the dialog
            try:
                c_btns = dlg.locator(ov_close)
                for j in range(min(c_btns.count(), 4)):
                    cb = c_btns.nth(j)
                    if cb.is_visible():
                        cb.click(timeout=1200)
                        closed_this = True
                        dismissed = True
                        page.wait_for_timeout(300)
                        break
            except Exception:
                pass

            # 2. Safe dismiss text buttons inside the dialog
            if not closed_this:
                for txt in pop_texts:
                    try:
                        tb = dlg.locator(f'button:has-text("{txt}")').first
                        if tb.count() > 0 and tb.is_visible():
                            tb.click(timeout=1200)
                            closed_this = True
                            dismissed = True
                            page.wait_for_timeout(300)
                            break
                    except Exception:
                        continue

            # 3. Unlabeled top-right small SVG cross button inside the dialog
            if not closed_this:
                try:
                    dbox = dlg.bounding_box()
                    if dbox and dbox.get("width", 0) > 120:
                        svg_btns = dlg.locator("button:has(svg)")
                        for j in range(min(svg_btns.count(), 8)):
                            sb = svg_btns.nth(j)
                            if not sb.is_visible():
                                continue
                            sbox = sb.bounding_box()
                            if not sbox:
                                continue
                            in_top = (sbox["y"] - dbox["y"]) < 85
                            in_right = ((dbox["x"] + dbox["width"]) - (sbox["x"] + sbox["width"])) < 85
                            is_small = sbox["width"] <= 52 and sbox["height"] <= 52
                            if in_top and in_right and is_small:
                                sb.click(timeout=1200)
                                closed_this = True
                                dismissed = True
                                page.wait_for_timeout(300)
                                break
                except Exception:
                    pass

            # 4. Escape key fallback for stubborn non-auth dialogs
            if not closed_this:
                try:
                    if dlg.is_visible() and not check_auth_expired(page):
                        page.keyboard.press("Escape")
                        dismissed = True
                        page.wait_for_timeout(300)
                except Exception:
                    pass
    except Exception:
        pass

    # Standalone non-modal dismiss banners
    if not check_auth_expired(page):
        for txt in pop_texts:
            try:
                btn = page.locator(f'button:has-text("{txt}")').first
                if btn.count() > 0 and btn.is_visible():
                    btn.click(timeout=1000)
                    dismissed = True
                    page.wait_for_timeout(200)
            except Exception:
                continue

    if dismissed:
        _log("🧹 Dismissed in-page overlay/popup", verbose=True)
    return dismissed


def wait_for_composer_smart(page, timeout_sec=18.0, gate_max_clicks=3):
    """Smart readiness loop: checks composer, auth expiry, gate auto-click (3x), and overlay X-dismiss."""
    t0 = time.time()
    comp_loc = page.locator(_CFG["sel_comp"]).first
    ov_dialog = _CFG.get("ov_dialog") or '[role="dialog"], [aria-modal="true"]'
    gate_tried = False

    while (time.time() - t0) < timeout_sec:
        auth_err = check_auth_expired(page)
        if auth_err:
            return "EXPIRED", auth_err

        if detect_gate_challenge(page):
            if not gate_tried:
                gate_tried = True
                rem = max(8.0, min(16.0, timeout_sec - (time.time() - t0) + 6.0))
                gate_err = wait_through_gate_challenge(page, max_wait_sec=rem, max_clicks=gate_max_clicks)
                if gate_err:
                    return "GATE_BLOCKED", gate_err
                continue
            return "GATE_BLOCKED", detect_gate_challenge(page)

        # Clear any non-auth popup even if composer is dimly visible behind it
        has_modal = False
        try:
            dlgs = page.locator(ov_dialog)
            for i in range(min(dlgs.count(), 3)):
                if dlgs.nth(i).is_visible():
                    has_modal = True
                    break
        except Exception:
            pass
        if has_modal:
            dismiss_ui_overlays(page)
            time.sleep(0.35)
            continue

        try:
            if comp_loc.is_visible():
                return "READY", None
        except Exception:
            pass

        dismiss_ui_overlays(page)
        time.sleep(0.6)

    auth_err = check_auth_expired(page)
    if auth_err:
        return "EXPIRED", auth_err
    gate_err = detect_gate_challenge(page)
    if gate_err:
        return "GATE_BLOCKED", gate_err
    return "TIMEOUT", f"Input surface not ready within {int(timeout_sec)}s"


def _relay_to_fresh_vm(
    page, task_ctx, slot_id, old_idx, reason,
    shot_guard=None, device_id="", soft_block=False,
    is_expired=False, is_rate_limit=False, reset_time=None,
    err_detail="", t_start=None, is_prewarm=False
):
    """Strictly enforces 1 VM = 1 Account: releases current account & triggers a brand-new VM on next repo."""
    requeue_ep = _CFG.get("requeue_ep", "")
    if not slot_id or not EDGE_HOOK_URL or not requeue_ep or str(slot_id).startswith("probe_acc_"):
        return "NO_RELAY"

    # Never relay if operator already cancelled
    st_now = _read_store_leaf(f"{_CFG['n_tasks']}/{slot_id}/status.json", timeout=4)
    if str(st_now or "").upper() == "CANCELLED":
        return "CANCELLED"

    # For active render jobs (non-standby), skip relay if too close to mobile's 120s poll timeout
    if not is_prewarm and t_start is not None and (time.time() - t_start) > 55.0:
        return "NO_RELAY"

    cur_relay = int(_read_store_leaf(f"{_CFG['n_tasks']}/{slot_id}/relayCount.json", timeout=4) or 0)
    if cur_relay >= 2:
        return "NO_RELAY"

    # Save this failed VM's screenshot + telemetry under an isolated relay sub-ID so VM #2 keeps primary slot_id
    relay_tel_id = f"{slot_id}_r{cur_relay}"
    if page is not None:
        capture_and_upload_final_screenshot(page, relay_tel_id, outcome_hint="RELAYED_FAIL", account_idx=old_idx)
        if isinstance(shot_guard, dict):
            shot_guard["done"] = True
    push_run_telemetry(
        task_id=relay_tel_id,
        status="FAILED",
        account_idx=old_idx,
        duration_sec=(time.time() - t_start) if t_start else None,
        is_retry=bool(_CURRENT_TASK_META.get("isRetry", False)),
        is_prewarm=bool(is_prewarm),
        error=err_detail or reason,
        device_id=device_id,
        had_customer_input=bool(_CURRENT_HAD_CUSTOMER_INPUT)
    )

    # Update & unlock old account BEFORE spawning fresh VM
    if is_expired:
        task_ctx.save_profile_on_close = False
        mark_account_expired(old_idx)
    elif is_rate_limit:
        mark_account_rate_limited(old_idx, reset_time)
    else:
        task_ctx.save_profile_on_close = False
    atomic_unlock_account(old_idx, slot_id, soft_block=soft_block)
    task_ctx.record_unlocked(old_idx)

    cur_repo = str(os.environ.get("GITHUB_REPOSITORY") or "").strip()
    sig = _make_worker_sig(f"requeue:{slot_id}")
    payload = {
        "taskId": slot_id,
        "deviceId": device_id,
        "excludeAccounts": [int(old_idx)] if old_idx is not None else [],
        "avoidRunnerRepo": cur_repo,
        "reason": reason,
        "switchedFrom": int(old_idx) if old_idx is not None else None,
        "allowSameAccountOnGate": bool(soft_block and not is_expired and not is_rate_limit),
    }
    try:
        req = urllib.request.Request(
            f"{EDGE_HOOK_URL}{requeue_ep}",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-Worker-Hmac": sig,
                "User-Agent": _UA,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=12) as resp:
            res = json.loads(resp.read().decode("utf-8") or "{}")
            if resp.status == 200 and res.get("ok"):
                print(
                    f"🚀 Fresh-VM Relay #{res.get('relayCount')}: Dispatched Account #{int(res.get('accountIndex', 0)) + 1} "
                    f"on new VM ({res.get('runnerRepo')}) — closing this VM cleanly."
                )
                return "RELAYED"
            print(f"⚠️ Fresh-VM Relay declined: {res.get('error') or res.get('reason')}")
    except Exception as e_rq:
        print(f"⚠️ Fresh-VM Relay error: {_safe_err(e_rq)}")
    return "NO_RELAY"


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


def _alerts_store_url(sub_path: str) -> str:
    node = str(_CFG["n_alerts"]).strip("/")
    clean_sub = str(sub_path or "").strip("/")
    return f"{STORE_BASE}/{node}/{clean_sub}" if clean_sub else f"{STORE_BASE}/{node}.json"


def report_system_drift(diffs: list, source: str = "runtime", snapshot: dict = None):
    """Persists drift status + deduplicated active alert & dispatches admin alert once per unique drift hash."""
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


def _close_image_viewer_panel(page):
    """Closes any open side media-viewer panel before probing the main composer."""
    if page is None:
        return False
    viewer_close_sel = str(_CFG.get("sel_viewer_close") or "").strip()
    if not viewer_close_sel:
        return False
    try:
        close_btn = page.locator(viewer_close_sel).first
        if close_btn.count() > 0 and close_btn.is_visible():
            close_btn.click(timeout=2000)
            page.wait_for_timeout(450)
            _log("🖼️ Closed side viewer panel.", verbose=True)
            return True
    except Exception:
        pass
    return False


def _find_composer_plus_button(page):
    """Locates the active composer action trigger while skipping excluded sidebar controls."""
    priority_sels = list(_CFG.get("sel_plus_list") or ())
    if _CFG.get("sel_plus"):
        priority_sels.append(_CFG["sel_plus"])
    skip_tokens = tuple(str(t).lower() for t in (_CFG.get("sel_plus_skip") or ()))
    for sel in priority_sels:
        if not sel:
            continue
        try:
            loc = page.locator(sel)
            cnt = min(loc.count(), 6)
            for i in range(cnt):
                cand = loc.nth(i)
                if not cand.is_visible():
                    continue
                aria = (cand.get_attribute("aria-label") or "").strip().lower()
                if skip_tokens and any(tok in aria for tok in skip_tokens):
                    continue
                return cand
        except Exception:
            continue
    return None


def _is_composer_menu_open(page, plus_btn=None):
    """Checks whether the composer floating action menu is currently open."""
    try:
        if plus_btn is not None:
            exp = (plus_btn.get_attribute("aria-expanded") or "").strip().lower()
            st = (plus_btn.get_attribute("data-state") or "").strip().lower()
            if exp == "true" or st == "open":
                return True
    except Exception:
        pass
    menu_sel = str(_CFG.get("sel_menu_open") or "").strip()
    if menu_sel:
        try:
            menu_loc = page.locator(menu_sel)
            if menu_loc.count() > 0 and menu_loc.first.is_visible():
                return True
        except Exception:
            pass
    return False


def _close_composer_menu(page, plus_btn=None):
    """Closes the floating action menu cleanly by toggling the trigger button."""
    if not _is_composer_menu_open(page, plus_btn):
        return
    try:
        if plus_btn is not None and plus_btn.count() > 0 and plus_btn.is_visible():
            plus_btn.click(timeout=2000)
            page.wait_for_timeout(250)
    except Exception:
        pass
    if _is_composer_menu_open(page, plus_btn):
        try:
            page.keyboard.press("Escape")
        except Exception:
            pass


def _find_primary_action(page):
    """Locates the target probe option inside the open action menu."""
    item_sels = list(_CFG.get("sel_probe_list") or ())
    if _CFG.get("sel_probe_item"):
        item_sels.append(_CFG["sel_probe_item"])
    for sel in item_sels:
        if not sel:
            continue
        try:
            loc = page.locator(sel)
            cnt = min(loc.count(), 4)
            for i in range(cnt):
                cand = loc.nth(i)
                if cand.is_visible():
                    return cand
        except Exception:
            continue
    return None


def inspect_quota_and_restore_bonus(page, context, account_idx, slot_id=None, task_ctx=None):
    """Inspects image quota status via composer menu, uploads open-menu proof screenshot, and logs telemetry."""
    print(f"🔍 [PROBE] Running quota verification on Account #{account_idx + 1}...")
    probe_t0 = time.time()
    is_standalone_probe = bool(slot_id and str(slot_id).startswith("probe_acc_"))
    probe_tid = str(slot_id) if is_standalone_probe else f"probe_{int(time.time() * 1000)}_a{int(account_idx) + 1:02d}"
    src_tid = None if is_standalone_probe else (str(slot_id) if slot_id else None)
    try:
        def _prepare_clean_probe_surface(force_home=False):
            if force_home:
                page.goto(_CFG["t_url"], wait_until="domcontentloaded", timeout=45000)
            gate_err = wait_through_gate_challenge(page, max_wait_sec=12.0)
            if gate_err:
                raise RuntimeError(f"blocked by gate challenge: {gate_err}")
            _close_image_viewer_panel(page)
            dismiss_ui_overlays(page)
            page.locator(_CFG["sel_comp"]).first.wait_for(state="visible", timeout=20000)

        used_home = False
        _prepare_clean_probe_surface(force_home=False)

        plus_btn = _find_composer_plus_button(page)
        if plus_btn is None:
            used_home = True
            _prepare_clean_probe_surface(force_home=True)
            plus_btn = _find_composer_plus_button(page)

        if plus_btn is None:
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

        def _open_menu_and_find_item(btn):
            if not _is_composer_menu_open(page, btn):
                btn.click(timeout=5000)
                page.wait_for_timeout(900)
            found = _find_primary_action(page)
            if found is None:
                if not _is_composer_menu_open(page, btn):
                    _close_image_viewer_panel(page)
                    dismiss_ui_overlays(page)
                    btn.click(timeout=5000)
                    page.wait_for_timeout(1200)
                else:
                    page.wait_for_timeout(1200)
                found = _find_primary_action(page)
            return found

        img_elem = _open_menu_and_find_item(plus_btn)

        if img_elem is None and not used_home:
            used_home = True
            _log("🔄 [PROBE] Retrying quota menu on clean homepage...", verbose=True)
            _prepare_clean_probe_surface(force_home=True)
            plus_btn = _find_composer_plus_button(page)
            if plus_btn is not None:
                img_elem = _open_menu_and_find_item(plus_btn)

        if img_elem is None:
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
        parent_loc = img_elem.locator(anc_sel).first if anc_sel else img_elem
        if not parent_loc or parent_loc.count() == 0:
            parent_loc = img_elem
        parent_text = parent_loc.inner_text()
        is_item_disabled = False
        try:
            aria_dis = (parent_loc.get_attribute("aria-disabled") or img_elem.get_attribute("aria-disabled") or "").lower()
            data_dis = parent_loc.get_attribute("data-disabled")
            if data_dis is None:
                data_dis = img_elem.get_attribute("data-disabled")
            native_dis = False
            try:
                native_dis = bool(parent_loc.is_disabled() or img_elem.is_disabled())
            except Exception:
                native_dis = (parent_loc.get_attribute("disabled") is not None) or (img_elem.get_attribute("disabled") is not None)
            is_item_disabled = native_dis or (aria_dis == "true") or (data_dis is not None and str(data_dis).strip().lower() != "false")
        except Exception:
            pass

        p_lower = parent_text.lower()
        time_match = re.search(r"(?:until|after)\s+([0-9]{1,2}:[0-9]{2}\s*(?:AM|PM|am|pm)?)", parent_text, re.IGNORECASE)
        reset_time_raw = time_match.group(1).strip() if time_match else ""
        reset_time_tz = _convert_browser_clock_to_studio_tz(reset_time_raw) if reset_time_raw else ""

        z_pat = str(_CFG.get("z_pat") or "")
        z_words = [str(w).lower() for w in (_CFG.get("z_words") or ())]
        has_zero = (bool(re.search(z_pat, p_lower)) if z_pat else False) or any(w in p_lower for w in z_words)
        lock_words = _CFG.get("probe_lock_words") or _CFG.get("probe_words", [])
        is_locked = is_item_disabled or has_zero or bool(reset_time_raw) or any(k in p_lower for k in lock_words)

        # Capture proof screenshot BEFORE closing the open '+' menu so lock/timer state is visible in Admin UI
        probe_hint = "PROBE_COOLDOWN" if is_locked else "PROBE_BONUS"
        capture_and_upload_final_screenshot(page, probe_tid, outcome_hint=probe_hint, account_idx=account_idx)
        _close_composer_menu(page, plus_btn)

        tz_lbl = str(_CFG.get("tz_lbl") or "TZ")
        print(f"📋 [PROBE] Account #{account_idx + 1} locked={bool(is_locked)} disabled={is_item_disabled} reset='{reset_time_tz or reset_time_raw}' probeId={probe_tid}")

        brand = _CFG.get("brand", "STUDIO")
        if is_locked:
            mark_account_rate_limited(account_idx, reset_time_tz or None)
            if slot_id:
                atomic_unlock_account(account_idx, slot_id)
                if is_standalone_probe:
                    update_slot_data(slot_id, {"status": "COMPLETED", "result": "BLOCKED", "resetTime": reset_time_tz})

            sync_session_state(context, account_idx, page=page)
            note_cd = f"Cooldown confirmed ({reset_time_tz} {tz_lbl})" if reset_time_tz else "Cooldown confirmed (quota exhausted)"
            push_run_telemetry(
                task_id=probe_tid, status="PROBE_COOLDOWN", account_idx=account_idx,
                duration_sec=time.time() - probe_t0, is_probe=True, source_task_id=src_tid,
                probe_note=note_cd, had_customer_input=False
            )

            dispatch_admin_alert(
                f"🔒 *{brand} - COOLDOWN CONFIRMED*\n"
                f"══════════════════════════════\n"
                f"👤 *Account:* #{account_idx + 1}\n"
                f"🚫 *Status:* Confirmed Rate-Limited (quota exhausted)\n"
                f"⏰ *Reset Time:* {(reset_time_tz + ' ' + tz_lbl) if reset_time_tz else 'Auto-Cooldown'}\n"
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
            if task_ctx is not None:
                task_ctx.save_profile_on_close = False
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


def execute_render_job(page, slot_id, account_idx, prompt, img_b64, t_start, device_id="", switched_from=None, switch_reason=None, dress_b64=None, shot_guard=None):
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

    ready_state, ready_err = wait_for_composer_smart(page, timeout_sec=18.0)
    if ready_state != "READY":
        old_idx = current_acc_idx
        task_ctx.save_profile_on_close = False
        is_gate = (ready_state == "GATE_BLOCKED")
        is_exp = (ready_state == "EXPIRED")
        if is_gate:
            err = f"TRANSIENT_TIMEOUT: GATE_CHALLENGE_BLOCKED on Account #{int(old_idx)+1} ({ready_err})"
            print(f"🛡️ {err}")
            _report_runner_runtime_health("infra_fail", old_idx, err)
            rel_reason = "Gate Challenge"
        elif is_exp:
            err = f"EXPLICIT_AUTH_EXPIRED: Account #{int(old_idx)+1}: {ready_err}"
            print(f"❌ {err}")
            rel_reason = "Auth Redirect"
        else:
            err = f"TRANSIENT_TIMEOUT: Input not ready on Account #{int(old_idx)+1} ({ready_err})"
            print(f"⚠️ {err}")
            rel_reason = "Composer Timeout"

        relay_res = _relay_to_fresh_vm(
            page, task_ctx, slot_id, old_idx, rel_reason,
            shot_guard=shot_guard, device_id=device_id,
            soft_block=is_gate, is_expired=is_exp,
            err_detail=err, t_start=t_start, is_prewarm=False
        )
        if relay_res in ("RELAYED", "CANCELLED"):
            return False

        if is_exp:
            mark_account_expired(old_idx)
        atomic_unlock_account(old_idx, slot_id, soft_block=is_gate)
        task_ctx.record_unlocked(old_idx)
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
                dismiss_ui_overlays(page)
                composer = page.locator(comp_sel).first
                st_rel, _ = wait_for_composer_smart(page, timeout_sec=16.0)
                if st_rel != "READY":
                    break
            except Exception as e_rel:
                _log(f"⚠️ Upload recovery reload failed: {_safe_err(e_rel)}", verbose=True)
                break

        _log(f"📤 Uploading media (Attempt {upload_attempt}/2)...", verbose=True)
        pre_att_cnt = 0
        try:
            _pre_loc = page.locator(attach_sel)
            pre_att_cnt = sum(1 for i in range(min(_pre_loc.count(), 12)) if _pre_loc.nth(i).is_visible())
        except Exception:
            pre_att_cnt = 0

        try:
            try:
                composer.click(timeout=2000)
            except Exception:
                pass
            sel_form_in = _CFG.get("sel_file_form") or 'form input[type="file"]:not([capture])'
            file_input = page.locator(sel_form_in).first
            if file_input.count() == 0:
                file_input = page.locator(_CFG["sel_file_nc"]).first
            try:
                file_input.wait_for(state="attached", timeout=8000)
            except Exception:
                # Wake lazy-mounted file inputs via '+' menu if needed before falling back to sel_file
                try:
                    plus_btn = _find_composer_plus_button(page)
                    if plus_btn is not None:
                        plus_btn.click(timeout=2000)
                        page.wait_for_timeout(500)
                        _close_composer_menu(page, plus_btn)
                except Exception:
                    pass
                file_input = page.locator(sel_form_in).first
                if file_input.count() == 0:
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
            cnt = min(attach_preview.count(), 12)
            vis_cnt = sum(1 for i in range(cnt) if attach_preview.nth(i).is_visible())
            if vis_cnt > pre_att_cnt:
                attached_ok = True
                photo_uploaded = True
                break
            time.sleep(0.5)

        if attached_ok:
            # Brief settle so thumbnail & upload request register in React state before typing prompt
            time.sleep(0.8)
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

    mode_sel = _CFG.get("sel_mode", "")
    if mode_sel:
        try:
            mode_btn = page.locator(mode_sel).first
            if mode_btn.count() > 0 and mode_btn.is_visible():
                mode_state = (mode_btn.get_attribute("aria-pressed") or "").strip().lower()
                if mode_state == "false":
                    mode_btn.click(timeout=2500)
                    for _ in range(6):
                        time.sleep(0.2)
                        if (mode_btn.get_attribute("aria-pressed") or "").strip().lower() == "true":
                            break
                    _log("⚙️ [MODE_ON]", verbose=True)
                else:
                    _log("⚙️ [MODE_OK]", verbose=True)
        except Exception:
            pass

    send_btn = page.locator(_CFG["sel_send"]).first
    try:
        if send_btn.count() > 0 and send_btn.is_visible():
            # Wait up to 18s for media upload to finish (Send stays disabled while image uploads)
            for _ in range(60):
                if send_btn.is_enabled():
                    break
                time.sleep(0.3)

            if send_btn.is_enabled():
                send_btn.click(timeout=3000)
                prompt_sent = True
                _log("🚀 Submitted via control.", verbose=True)
            else:
                _log("⚠️ Send control remained disabled after 18s upload wait; retrying submit...", verbose=True)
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
    is_missing_upload = False
    generated_img_bytes = None
    gen_start = time.time()
    rl_words = _CFG.get("rl_words", [])
    auth_words = _CFG.get("auth_words", [])
    no_img_words = _CFG.get("no_img_words", [])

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

                        if (time.time() - gen_start) > 4.0 and page.locator(_CFG["sel_stop"]).count() == 0:
                            if no_img_words and any(w in combined_txt for w in no_img_words):
                                print(f"⚡ Missing attachment reply detected in {time.time() - gen_start:.1f}s")
                                is_missing_upload = True
                                assistant_text = combined_txt
                                break
            except Exception:
                pass

        stop_btn = page.locator(_CFG["sel_stop"])
        if stop_btn.count() == 0 and (time.time() - gen_start) > 8 and images and generated_img_bytes:
            break

    if not generated_img_bytes and not is_rate_limit and not is_auth_expired and not is_missing_upload:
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
        live_slot_st = str(_read_store_leaf(f"{_CFG['n_tasks']}/{slot_id}/status.json", timeout=4) or "").upper()
        if live_slot_st == "CANCELLED":
            print(f"⏹️ Slot {_mask_task(slot_id)} was CANCELLED by mobile before completion — skipping credit cut & output write.")
            sync_session_state(page.context, current_acc_idx, page=page)
            task_ctx.save_profile_on_close = True
            push_run_telemetry(
                task_id=slot_id, status="CANCELLED", account_idx=current_acc_idx,
                duration_sec=time.time() - t_start, is_retry=is_task_retry,
                is_prewarm=bool(meta.get("isPrewarm", False)),
                error="Cancelled by client before completion (0 credit billed)",
                device_id=device_id, had_customer_input=True
            )
            return False

        if device_id and not is_task_retry:
            deduct_server_device_credit(device_id, slot_id=slot_id, bill_key=meta.get("billKey", ""))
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
            inspect_quota_and_restore_bonus(page, page.context, current_acc_idx, slot_id=slot_id, task_ctx=task_ctx)

        return True
    else:
        if is_missing_upload:
            old_idx = current_acc_idx
            err = f"TRANSIENT_TIMEOUT: Media attachment dropped before submit on Account #{int(old_idx)+1}"
            print(f"⚠️ {err}")
            relay_res = _relay_to_fresh_vm(
                page, task_ctx, slot_id, old_idx, "Upload Dropped Relay",
                shot_guard=shot_guard, device_id=device_id,
                soft_block=False, err_detail=err,
                t_start=t_start, is_prewarm=False
            )
            if relay_res in ("RELAYED", "CANCELLED"):
                return False
            update_task_result(slot_id, "FAILED", error=err, account_idx=old_idx)
            update_slot_data(slot_id, {"status": "FAILED"})
            return False

        if is_rate_limit or is_auth_expired:
            old_idx = current_acc_idx
            reset_time_str = None
            if is_rate_limit:
                time_match = re.search(r"(?:after|until|at|around)\s+([0-9]{1,2}:[0-9]{2}\s*(?:AM|PM|am|pm)?)", assistant_text, re.IGNORECASE)
                reset_time_raw = time_match.group(1).strip() if time_match else None
                reset_time_str = _convert_browser_clock_to_studio_tz(reset_time_raw) if reset_time_raw else None
                err = f"EXPLICIT_RATE_LIMIT: Account #{int(old_idx)+1}"
                rel_reason = "Rate Limit Redirect"
            else:
                task_ctx.save_profile_on_close = False
                err = f"EXPLICIT_AUTH_EXPIRED: Account #{int(old_idx)+1}"
                rel_reason = "Auth Expired Redirect"

            print(f"⚠️ {err}")
            relay_res = _relay_to_fresh_vm(
                page, task_ctx, slot_id, old_idx, rel_reason,
                shot_guard=shot_guard, device_id=device_id,
                is_expired=is_auth_expired, is_rate_limit=is_rate_limit,
                reset_time=reset_time_str, err_detail=err,
                t_start=t_start, is_prewarm=False
            )
            if relay_res in ("RELAYED", "CANCELLED"):
                return False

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
        "billKey": str(slot_data.get("billKey") or input_data.get("billKey") or "").strip(),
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

        def _navigate_and_check_preflight(gate_wait_sec=16.0):
            page.goto(target_url, wait_until="domcontentloaded", timeout=45000)
            gate_err = wait_through_gate_challenge(page, max_wait_sec=gate_wait_sec, max_clicks=3)
            if gate_err:
                return "GATE_BLOCKED", gate_err
            time.sleep(0.8)
            auth_e = check_auth_expired(page)
            if auth_e:
                return "EXPIRED", auth_e
            dismiss_ui_overlays(page)
            return "OK", None

        mode_desc = "PROBE" if is_quota_probe else ("STANDBY" if is_prewarm else "DIRECT")
        print(f"🌍 [BOOT] Target init ({mode_desc})...")
        pre_state, auth_err = _navigate_and_check_preflight(gate_wait_sec=16.0)
        switched_from = slot_data.get("switchedFrom")
        switch_reason = slot_data.get("switchReason")
        if pre_state in ("EXPIRED", "GATE_BLOCKED"):
            task_ctx.save_profile_on_close = False
            is_gate = (pre_state == "GATE_BLOCKED")
            is_exp = (pre_state == "EXPIRED")
            if is_gate:
                err_msg = f"TRANSIENT_TIMEOUT: GATE_CHALLENGE_BLOCKED on Account #{account_idx + 1} ({auth_err})"
                print(f"🛡️ {err_msg} (preserving session)")
                _report_runner_runtime_health("infra_fail", account_idx, err_msg)
            else:
                err_msg = f"EXPLICIT_AUTH_EXPIRED: Account #{account_idx + 1}: {auth_err}"
                print(f"⚠️ {err_msg}")

            if is_quota_probe:
                if is_exp:
                    mark_account_expired(account_idx)
                atomic_unlock_account(account_idx, slot_id, soft_block=is_gate)
                task_ctx.record_unlocked(account_idx)
                err_prefix = "Gate Blocked" if is_gate else "Session Expired"
                update_slot_data(slot_id, {"status": "FAILED", "error": f"{err_prefix}: {auth_err}"})
                _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
                return

            relay_res = _relay_to_fresh_vm(
                page, task_ctx, slot_id, account_idx,
                "Gate Challenge" if is_gate else "Auth Redirect",
                shot_guard=shot_guard, device_id=device_id,
                soft_block=is_gate, is_expired=is_exp,
                err_detail=err_msg, t_start=t_start, is_prewarm=is_prewarm
            )
            if relay_res in ("RELAYED", "CANCELLED"):
                _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
                return

            if is_exp:
                mark_account_expired(account_idx)
            atomic_unlock_account(account_idx, slot_id, soft_block=is_gate)
            task_ctx.record_unlocked(account_idx)
            update_task_result(slot_id, "FAILED", error=err_msg, account_idx=account_idx)
            update_slot_data(slot_id, {"status": "FAILED"})
            _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
            return

        task_ctx.save_profile_on_close = True
        if is_quota_probe:
            inspect_quota_and_restore_bonus(page, context, account_idx, slot_id, task_ctx=task_ctx)
            shot_guard["done"] = True
            _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
            return

        sync_session_state(context, account_idx, page=page)
        dismiss_ui_overlays(page)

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
            pw_state, pw_err = wait_for_composer_smart(page, timeout_sec=18.0)
            if pw_state != "READY":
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

                task_ctx.save_profile_on_close = False
                is_gate = (pw_state == "GATE_BLOCKED")
                is_exp = (pw_state == "EXPIRED")
                if is_gate:
                    err = f"TRANSIENT_TIMEOUT: Pre-warm blocked by gate challenge on Account #{account_idx + 1} ({pw_err})"
                    print(f"🛡️ {err}")
                    _report_runner_runtime_health("infra_fail", account_idx, err)
                    rel_reason = "Standby Gate Challenge"
                elif is_exp:
                    err = f"EXPLICIT_AUTH_EXPIRED: Standby auth expired on Account #{account_idx + 1}: {pw_err}"
                    print(f"❌ {err}")
                    rel_reason = "Standby Auth Redirect"
                else:
                    err = f"TRANSIENT_TIMEOUT: Standby input not ready on Account #{account_idx + 1} ({pw_err})"
                    print(f"⚠️ {err}")
                    rel_reason = "Standby Timeout"

                relay_res = _relay_to_fresh_vm(
                    page, task_ctx, slot_id, account_idx, rel_reason,
                    shot_guard=shot_guard, device_id=device_id,
                    soft_block=is_gate, is_expired=is_exp,
                    err_detail=err, t_start=t_start, is_prewarm=True
                )
                if relay_res in ("RELAYED", "CANCELLED"):
                    _close_browser_with_shot(page, browser, slot_id, task_ctx.active_idx, shot_guard)
                    return

                if is_exp:
                    mark_account_expired(account_idx)
                atomic_unlock_account(account_idx, slot_id, soft_block=is_gate)
                task_ctx.record_unlocked(account_idx)
                update_task_result(slot_id, "FAILED", error=err, account_idx=account_idx)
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
                    _CURRENT_TASK_META["billKey"] = str(poll_slot.get("billKey") or p_input.get("billKey") or _CURRENT_TASK_META.get("billKey") or "").strip()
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
            _CURRENT_TASK_META["billKey"] = str(current_input.get("billKey") or _CURRENT_TASK_META.get("billKey") or "").strip()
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
                dress_b64=dress_b64,
                shot_guard=shot_guard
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
        sig = _make_worker_sig(task_id)
        upload_url = f"{EDGE_HOOK_URL}{shot_ep}?taskId={urllib.parse.quote(str(task_id))}"
        headers = {
            "Content-Type": "image/jpeg",
            "X-Worker-Hmac": sig,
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
