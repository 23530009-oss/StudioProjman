#!/usr/bin/env python3
"""
Isolated Session Sync Worker (Zero Hardcoded Endpoints).
"""

import argparse
import base64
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
import urllib.request
from cryptography.hazmat.primitives import padding as crypto_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from patchright.sync_api import sync_playwright

if sys.platform.startswith("win"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

MASTER_SALT_STR = (os.environ.get("MASTER_SALT") or "").strip()
ENC_CFG_RAW = (os.environ.get("WORKER_CFG_ENC") or "").strip()
if not MASTER_SALT_STR or not ENC_CFG_RAW:
    raise RuntimeError("CRITICAL: MASTER_SALT and WORKER_CFG_ENC secrets are required!")
MASTER_SALT_BYTES = MASTER_SALT_STR.encode("utf-8")


def _mask_secret(val: str) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true" and val:
        s = str(val).strip()
        if len(s) >= 4:
            print(f"::add-mask::{s}", flush=True)


_AEAD_MAGIC = b"GCM1"
_AEAD_AAD = b"s-v1"


def _aes_encrypt_bytes(raw_bytes: bytes) -> bytes:
    """Matches studio_cloud_worker.py _encrypt_bytes_aes() byte-for-byte (GCM1 AEAD)."""
    key = hashlib.sha256(MASTER_SALT_BYTES).digest()
    nonce = os.urandom(12)
    return _AEAD_MAGIC + nonce + AESGCM(key).encrypt(nonce, raw_bytes, _AEAD_AAD)


def _aes_decrypt_bytes(enc_bytes: bytes) -> bytes:
    """Matches studio_cloud_worker.py _decrypt_bytes_aes() (GCM1 + legacy CBC)."""
    key = hashlib.sha256(MASTER_SALT_BYTES).digest()
    if enc_bytes.startswith(_AEAD_MAGIC) and len(enc_bytes) >= 32:
        nonce, ct = enc_bytes[4:16], enc_bytes[16:]
        return AESGCM(key).decrypt(nonce, ct, _AEAD_AAD)
    iv, ct = enc_bytes[:16], enc_bytes[16:]
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpadder = crypto_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


_CFG = json.loads(_aes_decrypt_bytes(base64.b64decode(ENC_CFG_RAW)).decode("utf-8"))
_UA = str(_CFG.get("ua") or "TaskWorker/1.0")
STORE_BASE = str(_CFG.get("sb") or "").strip().rstrip("/")
STORE_AUTH = str(_CFG.get("sa") or "").strip()
EDGE_BASE = str(_CFG.get("eh") or "").strip().rstrip("/")
TARGET_URL = str(_CFG["t_url"]).strip().rstrip("/") + "/"
PROF_EP = str(_CFG["prof_ep"]).strip()
STATUS_NODE = str(_CFG["n_status"]).strip("/")
SECRETS_NODE = str(_CFG["n_secrets"]).strip("/")
BRIDGE_NODE = str(_CFG["n_bridge"]).strip("/")
SKIP_EDGE_COOKIES = tuple(_CFG.get("skip_ck") or ())
TOK_PREFIX = str((_CFG.get("ck_tok") or [""])[0])
SEL_COMPOSER = str(_CFG["sel_comp"])
QUIET_LOGS = str(os.environ.get("QUIET_LOGS", "1")).strip() == "1"

VIEWPORT_W, VIEWPORT_H = 1280, 800

for _s in (STORE_BASE, STORE_AUTH, EDGE_BASE, TARGET_URL, MASTER_SALT_STR):
    _mask_secret(_s)

# Exact Whitelist matching studio_cloud_worker.py (~0.05-0.30 MB)
_ALLOWED_ROOT_FILES = {"Local State", "First Run"}
_ALLOWED_PROFILE_ROOTS = {"Default", "Profile 1"}
_ALLOWED_PROFILE_FILES = {
    "Preferences", "Secure Preferences", "Cookies", "Cookies-journal",
    "Web Data", "Web Data-journal", "Account Web Data", "Account Web Data-journal",
    "DIPS", "DIPS-wal", "DIPS-shm", "SharedStorage", "SharedStorage-wal",
}
_ALLOWED_PROFILE_DIRS = {
    "Network", "Local Storage", "Session Storage", "IndexedDB", "WebStorage", "databases",
}
_LOCK_FILE_NAMES = {"SingletonLock", "SingletonCookie", "SingletonSocket", "lockfile", "LOCK"}


def _is_whitelisted_path(ti_name: str) -> bool:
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


def _st_url(sub_path: str) -> str:
    clean = sub_path.lstrip("/")
    return f"{STORE_BASE}/{clean}?auth={STORE_AUTH}" if STORE_AUTH else f"{STORE_BASE}/{clean}"


def _st_req(sub_path: str, method: str = "GET", payload=None, timeout: float = 12.0):
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    hdr = {"User-Agent": _UA}
    if data is not None:
        hdr["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(_st_url(sub_path), data=data, headers=hdr, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read().decode("utf-8", errors="ignore").strip()
        return json.loads(raw) if raw and raw != "null" else None


def _e2ee_seal(key_bytes: bytes, obj: dict, aad: bytes) -> dict:
    nonce = os.urandom(12)
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ct = AESGCM(key_bytes).encrypt(nonce, raw, aad)
    return {
        "n": base64.b64encode(nonce).decode("ascii"),
        "c": base64.b64encode(ct).decode("ascii"),
    }


def _e2ee_open(key_bytes: bytes, env_obj: dict, aad: bytes) -> dict:
    nonce = base64.b64decode(env_obj["n"])
    ct = base64.b64decode(env_obj["c"])
    raw = AESGCM(key_bytes).decrypt(nonce, ct, aad)
    return json.loads(raw.decode("utf-8"))


def _safe_run_key(run_label: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "", str(run_label or ""))[:80]


def cleanup_bridge_node(run_label: str) -> None:
    rk = _safe_run_key(run_label)
    if not rk:
        return
    try:
        _st_req(f"{BRIDGE_NODE}/{rk}.json", method="DELETE", timeout=8.0)
    except Exception:
        pass


def fetch_and_burn_bridge_info(run_label: str, acc_idx: int) -> dict:
    """Reads encrypted bridge handshake from data store, verifies acc_idx, then immediately deletes it."""
    rk = _safe_run_key(run_label)
    master_key = hashlib.sha256(MASTER_SALT_BYTES).digest()
    aad = f"sync-hs:{rk}".encode("utf-8")

    for _ in range(12):
        try:
            raw_env = _st_req(f"{BRIDGE_NODE}/{rk}.json", method="GET", timeout=10.0)
            if isinstance(raw_env, dict) and raw_env.get("n") and raw_env.get("c"):
                info = _e2ee_open(master_key, raw_env, aad)
                if info.get("run_label") == run_label and int(info.get("acc_idx", -1)) == int(acc_idx):
                    cleanup_bridge_node(run_label)  # Burn-after-reading!
                    _mask_secret(info.get("bridge_url", ""))
                    _mask_secret(info.get("bridge_token", ""))
                    _mask_secret(info.get("session_key_b64", ""))
                    return info
        except Exception:
            pass
        time.sleep(2.0)
    raise RuntimeError("Encrypted bridge handshake not found or invalid!")


class E2EEBridgeClient:
    def __init__(self, bridge_url: str, bridge_token: str, session_key_b64: str, run_label: str, acc_idx: int):
        self.url = bridge_url.rstrip("/") + "/e2ee"
        self.token = bridge_token
        self.key = base64.b64decode(session_key_b64)
        self.run_label = run_label
        self.acc_idx = int(acc_idx)
        self.seq = 0

    def exchange(self, payload: dict) -> dict:
        self.seq += 1
        req_aad = f"req:{self.run_label}:{self.acc_idx}:{self.seq}".encode("utf-8")
        resp_aad = f"resp:{self.run_label}:{self.acc_idx}:{self.seq}".encode("utf-8")
        body_inner = dict(payload)
        body_inner["seq"] = self.seq
        body_inner["run_label"] = self.run_label
        body_inner["acc_idx"] = self.acc_idx

        sealed = _e2ee_seal(self.key, body_inner, req_aad)
        wire = json.dumps({"seq": self.seq, "n": sealed["n"], "c": sealed["c"]}).encode("utf-8")
        hdr = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "User-Agent": _UA,
        }
        last_err = None
        for attempt in range(4):
            try:
                req = urllib.request.Request(self.url, data=wire, headers=hdr, method="POST")
                with urllib.request.urlopen(req, timeout=130) as r:
                    resp_env = json.loads(r.read().decode("utf-8"))
                return _e2ee_open(self.key, resp_env, resp_aad)
            except Exception as e:
                last_err = e
                if attempt < 3:
                    time.sleep(2.5)
                    continue
                raise last_err


class PointerDriver:
    """Authentic human-like mouse paths (Bezier, Snake, Oval) with variable speed."""

    def __init__(self, page, vw=VIEWPORT_W, vh=VIEWPORT_H):
        self.page = page
        self.vw = vw
        self.vh = vh
        self.x = random.randint(240, 780)
        self.y = random.randint(180, 520)
        try:
            self.page.mouse.move(self.x, self.y)
        except Exception:
            pass

    def _sleep_var(self, base_ms=13.0):
        jitter = random.uniform(0.45, 1.95)
        if random.random() < 0.12:
            jitter *= random.uniform(1.8, 3.0)
        time.sleep((base_ms * jitter) / 1000.0)

    def idle_wiggle(self, duration_sec=None):
        dur = duration_sec or random.uniform(0.4, 0.95)
        t_end = time.time() + dur
        rx, ry = random.uniform(15, 48), random.uniform(10, 28)
        cx = max(70, min(self.vw - 70, self.x + random.uniform(-25, 25)))
        cy = max(70, min(self.vh - 70, self.y + random.uniform(-20, 20)))
        angle = random.uniform(0, math.tau)
        direction = random.choice([-1, 1])
        while time.time() < t_end:
            angle += direction * random.uniform(0.18, 0.44)
            nx = max(10, min(self.vw - 10, cx + math.cos(angle) * rx + random.uniform(-2.0, 2.0)))
            ny = max(10, min(self.vh - 10, cy + math.sin(angle) * ry + random.uniform(-2.0, 2.0)))
            self.page.mouse.move(nx, ny)
            self.x, self.y = nx, ny
            self._sleep_var(random.uniform(15, 32))

    def move_to(self, tx: float, ty: float, pattern: str = "random"):
        if pattern == "random":
            pattern = random.choice(["bezier", "snake", "oval_approach"])
        tx = max(5, min(self.vw - 5, tx + random.uniform(-3.0, 3.0)))
        ty = max(5, min(self.vh - 5, ty + random.uniform(-2.2, 2.2)))
        sx, sy = self.x, self.y
        dist = math.hypot(tx - sx, ty - sy)
        steps = max(14, min(58, int(dist / random.uniform(13.0, 22.0))))
        dx, dy = (tx - sx), (ty - sy)
        norm = max(1.0, dist)
        px, py = -dy / norm, dx / norm

        bend = random.uniform(-1.0, 1.0) * min(130.0, dist * random.uniform(0.18, 0.35))
        c1x = sx + dx * random.uniform(0.25, 0.42) + px * bend
        c1y = sy + dy * random.uniform(0.25, 0.42) + py * bend
        c2x = sx + dx * random.uniform(0.58, 0.78) + px * (bend * random.uniform(-0.6, 0.9))
        c2y = sy + dy * random.uniform(0.58, 0.78) + py * (bend * random.uniform(-0.6, 0.9))
        snake_waves = random.uniform(1.2, 2.4)
        snake_amp = min(40.0, max(10.0, dist * random.uniform(0.05, 0.12)))
        oval_phase = random.uniform(0, math.pi)

        for i in range(1, steps + 1):
            u = i / steps
            t = u * u * (3 - 2 * u)
            if pattern == "bezier":
                mt = 1 - t
                nx = (mt**3) * sx + 3 * (mt**2) * t * c1x + 3 * mt * (t**2) * c2x + (t**3) * tx
                ny = (mt**3) * sy + 3 * (mt**2) * t * c1y + 3 * mt * (t**2) * c2y + (t**3) * ty
            elif pattern == "snake":
                env = math.sin(math.pi * t)
                wave = math.sin(t * math.tau * snake_waves) * snake_amp * env
                nx = sx + dx * t + px * wave
                ny = sy + dy * t + py * wave
            else:
                env = math.sin(math.pi * t)
                ox = math.cos(t * math.tau + oval_phase) * min(34.0, dist * 0.14) * env
                oy = math.sin(t * math.tau + oval_phase) * min(20.0, dist * 0.10) * env
                nx = sx + dx * t + ox
                ny = sy + dy * t + oy
            nx = max(4, min(self.vw - 4, nx + random.uniform(-1.0, 1.0)))
            ny = max(4, min(self.vh - 4, ny + random.uniform(-1.0, 1.0)))
            self.page.mouse.move(nx, ny)
            self.x, self.y = nx, ny
            self._sleep_var(9.0 * (1.0 + 1.3 * abs(u - 0.5)))

        self.page.mouse.move(tx, ty)
        self.x, self.y = tx, ty
        time.sleep(random.uniform(0.06, 0.2))

    def human_click(self, tx: float, ty: float, pre_wiggle: bool = False, pattern: str = "random"):
        if pre_wiggle:
            self.idle_wiggle(random.uniform(0.35, 0.75))
        self.move_to(tx, ty, pattern=pattern)
        self.page.mouse.down()
        time.sleep(random.uniform(0.05, 0.13))
        self.page.mouse.up()
        time.sleep(random.uniform(0.12, 0.28))


def human_type(page, text: str) -> None:
    for ch in text:
        page.keyboard.type(ch)
        delay = random.uniform(0.042, 0.125)
        if random.random() < 0.12:
            delay += random.uniform(0.08, 0.2)
        time.sleep(delay)


def detect_vm_tz() -> tuple:
    for url in ("https://ipwho.is/", "http://ip-api.com/json/"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": _UA})
            with urllib.request.urlopen(req, timeout=6) as r:
                d = json.loads(r.read().decode("utf-8")) or {}
            tz = (d.get("timezone") or {}).get("id") if isinstance(d.get("timezone"), dict) else d.get("timezone")
            ip = d.get("ip") or d.get("query") or ""
            city = d.get("city") or ""
            country = d.get("country") or ""
            if tz and "/" in str(tz) and str(tz).upper() != "UTC":
                return {"ip": ip, "city": city, "country": country, "timezone": tz}, str(tz)
        except Exception:
            continue
    return {"ip": "unknown", "timezone": "America/New_York"}, "America/New_York"


def scan_dom_elements(page) -> list:
    js = r"""() => {
      const sel = 'button, a[href], input, textarea, [role="button"], [role="link"], [role="textbox"], [contenteditable="true"]';
      const nodes = Array.from(document.querySelectorAll(sel));
      const out = [];
      const seen = new Set();
      let id = 1;
      for (const el of nodes) {
        const st = window.getComputedStyle(el);
        if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') < 0.1) continue;
        const r = el.getBoundingClientRect();
        if (r.width < 12 || r.height < 12) continue;
        if (r.bottom < 0 || r.top > window.innerHeight || r.right < 0 || r.left > window.innerWidth) continue;
        const tag = el.tagName.toLowerCase();
        const itype = (el.getAttribute('type') || '').toLowerCase();
        const label = (
          el.innerText ||
          el.getAttribute('aria-label') ||
          el.getAttribute('placeholder') ||
          el.getAttribute('name') ||
          (itype === 'password' ? 'Password' : (el.value || ''))
        ).replace(/\s+/g, ' ').trim();
        const display = label ? label.slice(0, 60) : (tag === 'input' ? `input[${itype || 'text'}]` : '');
        if (!display) continue;
        const cx = Math.round(r.left + r.width / 2);
        const cy = Math.round(r.top + r.height / 2);
        const key = `${tag}|${display}|${Math.round(cx/15)}|${Math.round(cy/15)}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ id: id++, tag, type: itype || el.getAttribute('role') || tag, name: display, cx, cy });
        if (out.length >= 45) break;
      }
      return out;
    }"""
    try:
        return page.evaluate(js) or []
    except Exception:
        return []


def _token_fingerprints(ctx) -> tuple:
    cookies = ctx.cookies(TARGET_URL)
    fps = {}
    for c in cookies:
        if TOK_PREFIX in c.get("name", ""):
            fps[c["name"]] = hashlib.sha256(c["value"].encode("utf-8")).hexdigest()[:10]
    return fps, len(cookies)


def _clear_ip_bound_cookies(ctx) -> None:
    for ck_name in SKIP_EDGE_COOKIES:
        try:
            ctx.clear_cookies(name=ck_name)
        except Exception:
            continue


def _check_authenticated_dom(page) -> bool:
    try:
        url = (page.url or "").lower()
        auth_urls = tuple(_CFG.get("a_urls") or ())
        if any(tok in url for tok in auth_urls) or "accounts." in url:
            return False
        if not page.locator(SEL_COMPOSER).first.is_visible():
            return False
        for k in ("a_btn", "a_modal", "a_oauth", "a_head"):
            sel = _CFG.get(k)
            if sel:
                loc = page.locator(sel).first
                if loc.count() > 0 and loc.is_visible():
                    return False
        return True
    except Exception:
        return False


def _pick_element(elements: list, sel_id, tname: str, fallback_types=None):
    chosen = next((e for e in elements if e["id"] == sel_id), None)
    tl = (tname or "").strip().lower()
    if chosen and tl and tl not in ("none", "target_box"):
        if tl not in chosen["name"].lower() and chosen["name"].lower() not in tl:
            alt = next((e for e in elements if tl in e["name"].lower() or e["name"].lower() in tl), None)
            if alt:
                chosen = alt
    if not chosen and tl and tl not in ("none", "target_box"):
        chosen = next((e for e in elements if tl in e["name"].lower()), None)
    if not chosen and fallback_types:
        chosen = next((e for e in elements if e.get("tag") == "input" and e.get("type") in fallback_types), None)
        if not chosen:
            chosen = next((e for e in elements if e.get("tag") == "input"), None)
    return chosen


def _upload_profile_archive(profile_dir: str, acc_idx: int) -> dict:
    """Packs encrypted profile archive and uploads to edge store."""
    for lname in _LOCK_FILE_NAMES:
        lp = os.path.join(profile_dir, lname)
        if os.path.lexists(lp):
            try:
                os.unlink(lp)
            except Exception:
                pass

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=6) as tar:
        tar.add(profile_dir, arcname=".", filter=lambda ti: ti if _is_whitelisted_path(ti.name) else None)
    tar_bytes = buf.getvalue()
    enc_blob = _aes_encrypt_bytes(tar_bytes)
    if len(enc_blob) < 256 or len(enc_blob) > 19 * 1024 * 1024:
        raise RuntimeError(f"Profile size out of bounds ({len(enc_blob)} bytes)")

    seed_ts = int(time.time() * 1000)
    sig = hmac.new(MASTER_SALT_BYTES, f"profile:{int(acc_idx)}".encode("utf-8"), hashlib.sha256).hexdigest()
    put_url = f"{EDGE_BASE}{PROF_EP}?acc={int(acc_idx)}"
    req = urllib.request.Request(
        put_url,
        data=enc_blob,
        headers={
            "Content-Type": "application/octet-stream",
            "X-Worker-Hmac": sig,
            "X-Profile-Seed-Ts": str(seed_ts),
            "User-Agent": _UA,
        },
        method="PUT",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        if resp.status not in (200, 201):
            raise RuntimeError(f"Profile archive upload failed (HTTP {resp.status})")

    _st_req(
        f"{STATUS_NODE}/acc_{int(acc_idx)}.json",
        method="PATCH",
        payload={
            "isExpired": False,
            "profileReady": True,
            "profileSeedTs": seed_ts,
            "profileUpdatedAt": seed_ts,
            "profileBytes": len(enc_blob),
            "lastCookieSync": seed_ts,
            "freshCookie": None,
            "rateLimitedAt": 0,
            "resetTime": "",
            "isBusy": False,
            "bookedBy": "",
            "bookedUntil": 0,
            "activeRunnerRepo": "",
        },
        timeout=10.0,
    )
    try:
        _st_req(f"{SECRETS_NODE}/acc_{int(acc_idx)}.json", method="DELETE", timeout=6.0)
    except Exception:
        pass

    return {"tar_gz_bytes": len(tar_bytes), "enc_bytes": len(enc_blob), "seed_ts": seed_ts}


def _execute_action(page, mouse: PointerDriver, elements: list, decision: dict, history: list, step: int) -> str:
    """Executes one remote or Manual action on the browser page. Returns status control signal."""
    act = str(decision.get("action") or "WAIT").upper()
    sel_id = decision.get("selected_id")
    tname = str(decision.get("target_name") or "none")
    inject_text = decision.get("inject_text")  # NEVER log this!
    direct_type = bool(decision.get("direct", False))

    if act == "SAVE_AND_CLOSE":
        return "SAVE_AND_CLOSE"
    if act == "ABORT":
        return "ABORT"
    if act == "FAILED":
        return "FAILED"
    if act == "DONE":
        return "DONE"

    if act == "CLICK":
        chosen = _pick_element(elements, sel_id, tname)
        if chosen:
            mouse.human_click(chosen["cx"], chosen["cy"], pre_wiggle=True)
            history.append(f"Step {step}: CLICK '{chosen['name']}'")
        else:
            history.append(f"Step {step}: CLICK skipped (element '{tname}' not found)")

    elif act == "CLICK_XY":
        xn = max(0, min(1000, int(decision.get("x_norm") or 500)))
        yn = max(0, min(1000, int(decision.get("y_norm") or 500)))
        px = (xn / 1000.0) * VIEWPORT_W
        py = (yn / 1000.0) * VIEWPORT_H
        pat = "bezier" if decision.get("manual") else random.choice(["snake", "oval_approach"])
        mouse.human_click(px, py, pre_wiggle=not bool(decision.get("manual")), pattern=pat)
        tag = "MANUAL_CLICK" if decision.get("manual") else "CLICK_XY"
        history.append(f"Step {step}: {tag} ({xn},{yn})")

    elif act in ("TYPE_EMAIL", "TYPE_PASSWORD", "TYPE_OTP", "TYPE_TEXT"):
        if not inject_text:
            return "FAILED"
        if not direct_type:
            fb_map = {
                "TYPE_EMAIL": ("email", "text"),
                "TYPE_PASSWORD": ("password",),
                "TYPE_OTP": ("text", "tel", "number"),
                "TYPE_TEXT": ("text", "email", "password", "tel"),
            }
            chosen = _pick_element(elements, sel_id, tname, fallback_types=fb_map[act])
            if chosen:
                mouse.human_click(chosen["cx"], chosen["cy"], pre_wiggle=True)
            page.keyboard.press("Control+A")
            time.sleep(random.uniform(0.06, 0.14))
            page.keyboard.press("Backspace")
            time.sleep(random.uniform(0.08, 0.16))
        human_type(page, str(inject_text))
        mouse.idle_wiggle(random.uniform(0.25, 0.55))
        history.append(f"Step {step}: {act} completed")

    elif act == "PRESS_ENTER":
        page.keyboard.press("Enter")
        history.append(f"Step {step}: PRESS_ENTER")

    elif act == "PRESS_ESCAPE":
        page.keyboard.press("Escape")
        history.append(f"Step {step}: PRESS_ESCAPE")

    elif act == "BACKSPACE":
        page.keyboard.press("Control+A")
        page.keyboard.press("Backspace")
        history.append(f"Step {step}: CLEAR_INPUT")

    else:
        time.sleep(2.2)
        return "PAUSED_WAIT"

    if decision.get("manual"):
        time.sleep(0.45)
    else:
        time.sleep(random.uniform(1.6, 2.8))
    return "OK"


def _enter_freeze_loop(page, ctx, mouse: PointerDriver, bridge: E2EEBridgeClient, step: int, reason: str, history: list, max_wait_sec: int = 420) -> tuple:
    """Pauses controller on auth detection, streams live frames every 2.2s, obeys PC Auto-Close / Save / Wake / Manual Click."""
    t_freeze = time.time()
    if not QUIET_LOGS:
        print(f"⏸️ FROZEN ({reason}) — streaming live frames...")
    while (time.time() - t_freeze) < max_wait_sec:
        live_pages = [p for p in ctx.pages if not p.is_closed()]
        if live_pages:
            page = live_pages[-1]
        elapsed = round(time.time() - t_freeze, 1)
        tok_fp, _ = _token_fingerprints(ctx)
        try:
            shot = page.screenshot(type="jpeg", quality=78, full_page=False)
        except Exception:
            time.sleep(2.0)
            continue

        resp = bridge.exchange({
            "freeze_poll": True,
            "step": step,
            "elapsed_sec": elapsed,
            "trigger_reason": reason,
            "url": page.url or "",
            "title": page.title() or "",
            "has_token": bool(tok_fp),
            "image_b64": base64.b64encode(shot).decode("utf-8"),
        })
        cmd = str(resp.get("command") or "WAIT").upper()
        if cmd == "SAVE_AND_CLOSE":
            return "SAVE_AND_CLOSE", ""
        if cmd == "ABORT":
            return "ABORT", ""
        if cmd == "WAKE_UP":
            return "WAKE_UP", str(resp.get("hint") or "").strip()
        if cmd == "MANUAL_ACTION" and isinstance(resp.get("action_obj"), dict):
            elems = scan_dom_elements(page)
            _execute_action(page, mouse, elems, resp["action_obj"], history, step)
            continue
        time.sleep(2.2)

    return "TIMEOUT_SAVE", ""


def run_sync(acc_idx: int, run_label: str, max_steps: int) -> None:
    vm_info, tz = detect_vm_tz()
    profile_dir = tempfile.mkdtemp(prefix=f"prof_sync_a{acc_idx}_")
    t0 = time.time()
    history = []
    status = "FAILED"
    error_msg = None
    tok_fp = {}
    cookie_cnt = 0
    upload_info = {}
    bridge = None

    try:
        handshake = fetch_and_burn_bridge_info(run_label, acc_idx)
        bridge = E2EEBridgeClient(
            handshake["bridge_url"],
            handshake["bridge_token"],
            handshake["session_key_b64"],
            run_label,
            acc_idx,
        )
        with sync_playwright() as pw:
            ctx = pw.chromium.launch_persistent_context(
                user_data_dir=profile_dir,
                channel="chrome",
                headless=False,
                viewport={"width": VIEWPORT_W, "height": VIEWPORT_H},
                locale="en-US",
                timezone_id=tz,
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--password-store=basic",
                    f"--window-size={VIEWPORT_W + 20},{VIEWPORT_H + 50}",
                ],
            )
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            mouse = PointerDriver(page, VIEWPORT_W, VIEWPORT_H)

            if not QUIET_LOGS:
                print(f"[unit_{acc_idx}] Runtime initialized ({tz}).")
            page.goto(TARGET_URL, wait_until="domcontentloaded", timeout=45000)
            time.sleep(3.0)
            mouse.idle_wiggle(random.uniform(0.5, 0.9))

            step = 0
            step_limit = max_steps
            skip_next_freeze = False
            wake_alert = False
            wake_hint = ""

            while step < step_limit:
                live_pages = [p for p in ctx.pages if not p.is_closed()]
                if live_pages:
                    page = live_pages[-1]

                tok_fp, cookie_cnt = _token_fingerprints(ctx)

                if not skip_next_freeze and tok_fp and _check_authenticated_dom(page):
                    cmd, hint = _enter_freeze_loop(
                        page, ctx, mouse, bridge, step + 1,
                        "Session token + composer verified", history
                    )
                    if cmd in ("SAVE_AND_CLOSE", "TIMEOUT_SAVE"):
                        status = "COMPLETED"
                        break
                    if cmd == "ABORT":
                        status = "ABORTED"
                        error_msg = "Aborted by operator"
                        break
                    wake_alert = True
                    wake_hint = hint
                    step_limit = min(45, step_limit + 8)
                    history.append(f"Step {step}: HUMAN WAKE-UP ('{hint or 'Inspect screen'}')")

                skip_next_freeze = False
                elements = scan_dom_elements(page)
                shot_bytes = page.screenshot(type="jpeg", quality=76, full_page=False)

                decision = bridge.exchange({
                    "step": step + 1,
                    "url": page.url or "",
                    "title": page.title() or "",
                    "has_token": bool(tok_fp),
                    "wake_alert": wake_alert,
                    "wake_hint": wake_hint,
                    "elements": elements,
                    "history": history[-5:],
                    "image_b64": base64.b64encode(shot_bytes).decode("utf-8"),
                })
                wake_alert = False
                wake_hint = ""

                sig = _execute_action(page, mouse, elements, decision, history, step + 1)
                if sig == "PAUSED_WAIT":
                    continue

                if not decision.get("manual"):
                    step += 1
                if not QUIET_LOGS:
                    print(f"[Step {step:02d}] State={decision.get('screen_state', '')}")

                if sig == "SAVE_AND_CLOSE":
                    tok_fp, cookie_cnt = _token_fingerprints(ctx)
                    if tok_fp:
                        status = "COMPLETED"
                        break
                    history.append(f"Step {step}: SAVE_AND_CLOSE rejected (session token not present yet)")
                    continue

                if sig == "ABORT":
                    status = "ABORTED"
                    error_msg = "Aborted by operator"
                    break

                if sig == "FAILED":
                    status = "FAILED"
                    error_msg = str(decision.get("error_reason") or decision.get("reasoning") or "Login failed")
                    break

                if sig == "DONE":
                    tok_fp, cookie_cnt = _token_fingerprints(ctx)
                    if tok_fp:
                        cmd, hint = _enter_freeze_loop(
                            page, ctx, mouse, bridge, step,
                            "Remote controller completed", history
                        )
                        if cmd in ("SAVE_AND_CLOSE", "TIMEOUT_SAVE"):
                            status = "COMPLETED"
                            break
                        if cmd == "ABORT":
                            status = "ABORTED"
                            error_msg = "Aborted by operator"
                            break
                        skip_next_freeze = True
                        wake_alert = True
                        wake_hint = hint
                        step_limit = min(45, step_limit + 8)
                        history.append(f"Step {step}: HUMAN REJECTED DONE ('{hint or 'Check screen'}')")
                        continue
                    else:
                        history.append(f"Step {step}: DONE rejected (session token missing)")
                        time.sleep(2.0)

                if step >= step_limit and status not in ("COMPLETED", "ABORTED"):
                    cmd, hint = _enter_freeze_loop(
                        page, ctx, mouse, bridge, step,
                        f"Step limit ({step_limit}) reached — take manual control or Save/Abort", history
                    )
                    if cmd in ("SAVE_AND_CLOSE", "TIMEOUT_SAVE"):
                        tok_fp, cookie_cnt = _token_fingerprints(ctx)
                        if tok_fp:
                            status = "COMPLETED"
                        break
                    if cmd == "ABORT":
                        status = "ABORTED"
                        error_msg = "Aborted by operator"
                        break
                    wake_alert = True
                    wake_hint = hint
                    step_limit = min(55, step_limit + 10)
                    history.append(f"Step {step}: HUMAN EXTENDED LIMIT ('{hint or 'Continue'}')")

            tok_fp, cookie_cnt = _token_fingerprints(ctx)
            if status == "COMPLETED" and tok_fp:
                _clear_ip_bound_cookies(ctx)
            elif status not in ("COMPLETED", "ABORTED") and not error_msg:
                error_msg = f"Step limit ({step_limit}) reached without verified session"
            try:
                ctx.close()
            except Exception:
                pass

        if status == "COMPLETED" and tok_fp:
            time.sleep(1.5)
            upload_info = _upload_profile_archive(profile_dir, acc_idx)
            print(f"✅ Unit sync completed ({upload_info['enc_bytes']/1024:.1f} KB).")
    except Exception as e:
        status = "FAILED"
        error_msg = f"{type(e).__name__}: {e}"
        print(f"❌ Unit sync error ({type(e).__name__}).")
    finally:
        shutil.rmtree(profile_dir, ignore_errors=True)
        cleanup_bridge_node(run_label)
        if bridge is not None:
            try:
                bridge.exchange({
                    "final_report": True,
                    "status": status,
                    "error": error_msg,
                    "vm_info": vm_info,
                    "profile_saved": bool(upload_info),
                    "profile_kb": round(upload_info.get("enc_bytes", 0) / 1024.0, 1),
                    "seed_ts": upload_info.get("seed_ts", 0),
                    "cookie_count": cookie_cnt,
                    "token_chunks": len(tok_fp),
                    "total_seconds": round(time.time() - t0, 1),
                })
            except Exception:
                pass

    if not upload_info:
        raise SystemExit(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--acc-idx", type=int, required=True)
    ap.add_argument("--run-label", required=True)
    ap.add_argument("--max-steps", type=int, default=26)
    ap.add_argument("--cleanup-only", action="store_true")
    args = ap.parse_args()

    if args.cleanup_only:
        cleanup_bridge_node(args.run_label)
        return
    run_sync(args.acc_idx, args.run_label, args.max_steps)


if __name__ == "__main__":
    main()
