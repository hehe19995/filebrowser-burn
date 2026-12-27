#!/usr/bin/env python3
"""burnd — one-time download & upload sidecar for filebrowser (阅后即焚).

Public surface (Caddy routes only /b/* to this port):
    GET  /b/<token>         landing page — does NOT consume the token
    HEAD /b/<token>         validity check — does NOT consume
    POST /b/<token>         consume + download (landing-page button)
    GET  /b/<token>/d       consume + download (curl/direct use)
    POST /b/<token>/begin   lock upload session (multi-file one-time upload)
    POST /b/<token>/file    stream one file into active upload session
    POST /b/<token>/commit  finalize upload into target dir & burn token
    POST /b/<token>/abort   cancel active upload session & restore token

Admin API (loopback only, X-Burn-Key header):
    POST /_admin/mint        {"path","ttl"?,"grace"?}
    POST /_admin/mint_upload {"path","ttl"?,"max_bytes"?}
    GET  /_admin/list
    POST /_admin/revoke      {"token"}

Env:
    BURN_ROOT            file root tokens may resolve into (required)
    BURN_DB              token store path      (default /var/lib/burn/tokens.json)
    BURN_CACHE           temp dir for zips/uploads (default <dir of BURN_DB>/cache)
    BURN_MAX_DIR_BYTES   max folder zip size   (default 1073741824 = 1 GiB)
    BURN_UPLOAD_MAX      default upload limit  (default 524288000 = 500 MiB)
    BURN_UPLOAD_IDLE     upload idle timeout s (default 300)
    BURN_CLEAN_INTERVAL  cache sweep seconds   (default 600)
    BURN_ADDR            listen addr           (default 127.0.0.1:8099)
    BURN_KEY             admin shared secret   (required)
    BURN_TTL             default TTL seconds   (default 86400)
    BURN_GRACE           default grace seconds (default 90)
    BURN_PUBLIC_BASE     base URL in minted links (default http://127.0.0.1:8099)
"""

import errno
import hmac
import html
import json
import mimetypes
import os
import secrets
import shutil
import sys
import threading
import time
import urllib.parse
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.realpath(os.environ.get("BURN_ROOT", ""))
DB = os.environ.get("BURN_DB", "/var/lib/burn/tokens.json")
CACHE = os.path.realpath(os.environ.get("BURN_CACHE") or os.path.join(os.path.dirname(DB), "cache"))
ADDR = os.environ.get("BURN_ADDR", "127.0.0.1:8099")
KEY = os.environ.get("BURN_KEY", "")
DEF_TTL = int(os.environ.get("BURN_TTL", "86400"))
DEF_GRACE = int(os.environ.get("BURN_GRACE", "90"))
MAX_DIR_BYTES = int(os.environ.get("BURN_MAX_DIR_BYTES", str(1024 * 1024 * 1024)))
DEF_UPLOAD_MAX = int(os.environ.get("BURN_UPLOAD_MAX", str(500 * 1024 * 1024)))
UPLOAD_IDLE_TIMEOUT = int(os.environ.get("BURN_UPLOAD_IDLE", "300"))
CLEAN_INTERVAL = int(os.environ.get("BURN_CLEAN_INTERVAL", "600"))
BASE = os.environ.get("BURN_PUBLIC_BASE", "http://" + ADDR).rstrip("/")

PRUNE_AGE = 86400  # burned/expired records are dropped after a day
TMP_MAX_AGE = 600  # stale .tmp archives older than 10 min are removed
DISK_RESERVE = 64 * 1024 * 1024  # keep at least 64 MiB free when zipping/uploading


class Store:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        try:
            with open(path) as f:
                self.tokens = json.load(f)
        except (OSError, ValueError):
            self.tokens = {}

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.tokens, f)
        os.replace(tmp, self.path)

    def prune(self, now):
        dead = [t for t, r in self.tokens.items()
                if (r["burned_at"] or r["expires"]) < now - PRUNE_AGE]
        for t in dead:
            del self.tokens[t]


STORE = None  # set in main()


def usable(rec, now):
    if rec["state"] == "burned" or now >= rec["expires"]:
        return False
    if rec.get("kind") == "upload":
        return True
    if rec["state"] == "grace" and now >= rec["deadline"]:
        return False
    return True


def in_dir(path, base):
    return path == base or path.startswith(base + os.sep)


def resolve_root_path(raw):
    strip = os.environ.get("BURN_STRIP_PREFIX", "").rstrip("/")
    if strip and (raw == strip or raw.startswith(strip + "/")):
        raw = ROOT + raw[len(strip):]
    elif not raw.startswith("/"):
        raw = ROOT + "/" + raw
    return os.path.realpath(raw)


def path_allowed(rec):
    path = rec["path"]
    base = CACHE if rec.get("ephemeral") else ROOT
    rp = os.path.realpath(path)
    return rp == path and in_dir(rp, base)


def remove_cache_file(path):
    if not path:
        return False
    ap = os.path.abspath(path)
    if not ap.startswith(CACHE + os.sep):
        return False
    try:
        os.unlink(ap)
        return True
    except FileNotFoundError:
        return False
    except OSError as e:
        print(f"failed to remove cache file {ap}: {e}", flush=True)
        return False


def remove_ephemeral(rec):
    if not rec or not rec.get("ephemeral"):
        return False
    if remove_cache_file(rec.get("path", "")):
        print(f"removed temp archive {os.path.basename(rec.get('path', ''))}", flush=True)
        return True
    return False


def remove_staged(staged):
    removed = 0
    for item in staged or []:
        if remove_cache_file(item.get("tmp", "")):
            removed += 1
    return removed


def sanitize_filename(raw):
    name = urllib.parse.unquote(str(raw or ""))
    name = name.replace("\\", "/")
    name = name.split("/")[-1]
    name = "".join(ch for ch in name if ord(ch) >= 32 and ch != "\x7f").strip()
    if not name or name in (".", ".."):
        return None
    if name.startswith("."):
        name = "_" + name
    if len(name) > 200:
        stem, ext = os.path.splitext(name)
        name = stem[: max(1, 200 - len(ext))] + ext
    return name


def unique_dest(dest_dir, filename):
    candidate = os.path.join(dest_dir, filename)
    if not os.path.exists(candidate):
        return candidate, filename
    stem, ext = os.path.splitext(filename)
    i = 1
    while True:
        alt = f"{stem} ({i}){ext}"
        candidate = os.path.join(dest_dir, alt)
        if not os.path.exists(candidate):
            return candidate, alt
        i += 1


def move_into_place(src, dst):
    try:
        os.replace(src, dst)
    except OSError as e:
        if e.errno == errno.EXDEV:
            shutil.move(src, dst)
        else:
            raise


def cleanup_cache():
    now = time.time()
    to_remove = []
    staged_to_remove = []
    active_paths = set()
    dirty = False
    with STORE.lock:
        for rec in STORE.tokens.values():
            if rec.get("kind") == "upload":
                staged = rec.get("staged") or []
                if rec["state"] == "uploading":
                    idle = now - (rec.get("last_activity") or rec["created"])
                    if now >= rec["expires"] or idle >= UPLOAD_IDLE_TIMEOUT:
                        staged_to_remove.extend(staged)
                        rec["staged"] = []
                        rec["session_id"] = None
                        rec["uploaded_bytes"] = 0
                        if now < rec["expires"]:
                            rec["state"] = "new"
                        dirty = True
                    else:
                        for item in staged:
                            active_paths.add(os.path.abspath(item["tmp"]))
                elif staged:
                    staged_to_remove.extend(staged)
                    rec["staged"] = []
                    dirty = True
                continue
            if not rec.get("ephemeral"):
                continue
            if usable(rec, now):
                active_paths.add(os.path.abspath(rec["path"]))
            else:
                to_remove.append(rec)
        before = len(STORE.tokens)
        STORE.prune(now)
        if dirty or len(STORE.tokens) != before:
            STORE.save()

    removed = 0
    for rec in to_remove:
        if remove_ephemeral(rec):
            removed += 1
    removed += remove_staged(staged_to_remove)

    # Also drop orphan archives and stale .tmp files left after crashes.
    try:
        entries = list(os.scandir(CACHE))
    except OSError:
        return removed
    for entry in entries:
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
            ap = os.path.abspath(entry.path)
            if ap in active_paths:
                continue
            if entry.name.endswith(".tmp"):
                if now - entry.stat(follow_symlinks=False).st_mtime > TMP_MAX_AGE:
                    os.unlink(ap)
                    removed += 1
                    print(f"removed stale temp {entry.name}", flush=True)
            else:
                os.unlink(ap)
                removed += 1
                print(f"removed orphan archive {entry.name}", flush=True)
        except FileNotFoundError:
            pass
        except OSError as e:
            print(f"cache cleanup error for {entry.path}: {e}", flush=True)
    return removed


def cleanup_loop():
    while True:
        time.sleep(CLEAN_INTERVAL)
        try:
            cleanup_cache()
        except Exception as e:
            print(f"cache cleanup loop error: {e}", flush=True)


class PackError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code
        self.msg = msg


def pack_dir(src_dir, token):
    """Archive src_dir into CACHE/<token>.zip using ZIP_STORED (no compression).

    Returns (archive_path, display_name). Raises PackError on limit/empty/disk issues.
    """
    base_name = os.path.basename(src_dir.rstrip(os.sep)) or "archive"
    files = []
    total = 0
    for cur_root, dirs, names in os.walk(src_dir, followlinks=False):
        # Never descend into symlinks.
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(cur_root, d))]
        for name in names:
            fp = os.path.join(cur_root, name)
            if os.path.islink(fp):
                continue
            rp = os.path.realpath(fp)
            if not in_dir(rp, ROOT):
                continue
            try:
                st = os.stat(rp)
            except OSError:
                continue
            if not os.path.isfile(rp):
                continue
            total += st.st_size
            if total > MAX_DIR_BYTES:
                raise PackError(
                    413,
                    f"directory too large (limit {humansize(MAX_DIR_BYTES)})",
                )
            rel = os.path.relpath(fp, src_dir)
            files.append((rp, os.path.join(base_name, rel)))

    if not files:
        raise PackError(400, "directory is empty")

    os.makedirs(CACHE, exist_ok=True)
    free = shutil.disk_usage(CACHE).free
    if free < total + DISK_RESERVE:
        raise PackError(507, "insufficient disk space for temporary archive")

    final_path = os.path.join(CACHE, f"{token}.zip")
    tmp_path = final_path + ".tmp"
    try:
        with zipfile.ZipFile(
            tmp_path, "w", compression=zipfile.ZIP_STORED, allowZip64=True
        ) as zf:
            for src_path, arcname in files:
                zf.write(src_path, arcname)
        os.replace(tmp_path, final_path)
    except Exception as e:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise PackError(500, f"failed to archive directory: {e}")

    return final_path, f"{base_name}.zip"


QUANTUM_CSS = r"""
  :root {
    --blue: #2196f3;
    --dark-blue: #1e88e5;
    --red: #f44336;
    --icon-green: #4caf50;
    --borderRadius: 0.85rem;
    --borderWidth: 2px;
    --pageBg: #f3f5f8;
    --background: #ffffff;
    --alt-background: #f5f7fa;
    --surfacePrimary: #f4f6f8;
    --surfaceSecondary: #e5e9ef;
    --divider: rgba(0, 0, 0, 0.08);
    --textPrimary: #2c333a;
    --textSecondary: #6b7683;
    --windowShadow:
      0 1px 1px hsl(0deg 0% 0% / 6%),
      0 2px 2px hsl(0deg 0% 0% / 6%),
      0 4px 4px hsl(0deg 0% 0% / 6%),
      0 8px 8px hsl(0deg 0% 0% / 6%),
      0 16px 16px hsl(0deg 0% 0% / 6%);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --pageBg: #11181e;
      --background: #172027;
      --alt-background: #1e2932;
      --surfacePrimary: #1e2932;
      --surfaceSecondary: #2a3742;
      --divider: rgba(255, 255, 255, 0.09);
      --textPrimary: #ecf0f4;
      --textSecondary: #97a6b4;
      --windowShadow:
        0 2px 4px hsl(0deg 0% 0% / 22%),
        0 8px 16px hsl(0deg 0% 0% / 26%),
        0 18px 36px hsl(0deg 0% 0% / 30%);
    }
  }
  *, *::before, *::after { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; min-height: 100%; }
  body {
    font: 15px/1.55 Roboto, -apple-system, BlinkMacSystemFont, "PingFang SC", "Segoe UI", sans-serif;
    background: var(--pageBg);
    color: var(--textPrimary);
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 20px 16px;
    -webkit-font-smoothing: antialiased;
  }
  .floating-window {
    width: 100%; max-width: 440px;
    background: var(--background);
    border: var(--borderWidth) solid var(--surfaceSecondary);
    border-radius: var(--borderRadius);
    box-shadow: var(--windowShadow);
    overflow: hidden;
  }
  .prompt-taskbar {
    display: flex; align-items: center;
    padding: 13px 20px;
    background: var(--alt-background);
    border-bottom: 1px solid var(--divider);
  }
  .prompt-title { font-size: 15px; font-weight: 600; color: var(--textPrimary); }
  .card-content { padding: 22px 20px 18px; }
  .item-card {
    display: flex; align-items: center; gap: 14px;
    padding: 14px; border-radius: var(--borderRadius);
    background: var(--surfacePrimary);
    border: 1px solid var(--divider);
  }
  .item-icon {
    width: 44px; height: 44px; flex-shrink: 0; border-radius: 12px;
    display: grid; place-items: center;
    background: rgba(33, 150, 243, 0.13); color: var(--blue);
  }
  .item-info { min-width: 0; flex: 1; text-align: left; }
  .item-name { margin: 0; font-size: 15px; font-weight: 600; word-break: break-all; line-height: 1.35; }
  .item-meta { margin: 4px 0 0; font-size: 12.5px; color: var(--textSecondary); font-variant-numeric: tabular-nums; }
  .meta-row { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
  .meta-chip {
    display: inline-flex; align-items: center;
    padding: 4px 10px; border-radius: 999px;
    background: var(--surfacePrimary); border: 1px solid var(--divider);
    font-size: 12px; color: var(--textSecondary); font-variant-numeric: tabular-nums;
  }
  .drop {
    border: 2px dashed var(--surfaceSecondary);
    background: var(--surfacePrimary);
    border-radius: var(--borderRadius);
    padding: 24px 16px; text-align: center; cursor: pointer;
    transition: border-color .15s, background .15s;
  }
  .drop:hover, .drop.over { border-color: var(--blue); background: rgba(33, 150, 243, 0.06); }
  .drop-title { margin: 8px 0 2px; font-weight: 600; font-size: 14px; }
  .drop-sub { margin: 0; font-size: 12.5px; color: var(--textSecondary); }
  .file-list {
    list-style: none; margin: 12px 0 0; padding: 0;
    max-height: 180px; overflow: auto; display: flex; flex-direction: column; gap: 6px;
  }
  .file-list li {
    display: flex; align-items: center; gap: 10px;
    padding: 8px 12px; border-radius: 10px;
    background: var(--surfacePrimary); border: 1px solid var(--divider);
    font-size: 13.5px;
  }
  .file-list .fn { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .file-list .sz { color: var(--textSecondary); font-size: 12px; font-variant-numeric: tabular-nums; flex-shrink: 0; }
  .file-list .rm {
    border: 0; background: transparent; color: var(--textSecondary);
    cursor: pointer; font-size: 17px; line-height: 1; padding: 2px 5px; border-radius: 6px;
  }
  .file-list .rm:hover { color: var(--red); background: var(--surfaceSecondary); }
  .summary { margin: 10px 0 0; font-size: 13px; color: var(--textSecondary); font-variant-numeric: tabular-nums; }
  .summary.err { color: var(--red); }
  .progress-wrap {
    display: none; margin-top: 14px; height: 8px; border-radius: 999px;
    background: var(--surfaceSecondary); overflow: hidden;
  }
  .progress-bar { height: 100%; width: 0%; background: var(--blue); border-radius: 999px; transition: width .12s linear; }
  .status { margin: 10px 0 0; font-size: 13px; color: var(--textSecondary); font-variant-numeric: tabular-nums; min-height: 18px; }
  .status.ok { color: var(--icon-green); font-weight: 600; }
  .status.err { color: var(--red); }
  .hint { margin: 14px 0 0; font-size: 12.5px; color: var(--textSecondary); line-height: 1.5; }
  .card-actions {
    display: flex; align-items: center; justify-content: flex-end; gap: 10px;
    padding: 12px 20px 16px;
    border-top: 1px solid var(--divider);
    background: var(--alt-background);
  }
  .card-actions form { margin: 0; }
  .button {
    display: inline-flex; align-items: center; justify-content: center; gap: 7px;
    padding: 0 18px; height: 38px; border: 0;
    border-radius: var(--borderRadius); cursor: pointer;
    font: 600 13.5px/1 inherit; letter-spacing: .02em;
    transition: transform .1s, opacity .15s, background-color .15s;
  }
  .button:active:not(:disabled) { transform: scale(0.98); }
  .button:disabled { opacity: 0.45; cursor: not-allowed; }
  .button--blue { background: var(--blue); color: #fff; }
  .button--blue:hover:not(:disabled) { background: var(--dark-blue); }
  .button--flat { background: var(--surfaceSecondary); color: var(--textPrimary); }
  .button--flat:hover:not(:disabled) { filter: brightness(0.95); }
  .gone-box { text-align: center; padding: 14px 6px 8px; }
  .gone-box h2 { margin: 12px 0 6px; font-size: 18px; }
  .gone-box p { margin: 0; font-size: 13.5px; color: var(--textSecondary); }
"""


def human_remaining(expires):
    secs = max(0, int(expires - time.time()))
    if secs >= 86400:
        return f"剩余 {secs // 86400} 天"
    if secs >= 3600:
        return f"剩余 {secs // 3600} 小时"
    return f"剩余 {max(1, secs // 60)} 分钟"


def quantum_shell(page_title, header_title, content_html, actions_html="", extra_script=""):
    footer = f'<div class="card-actions">{actions_html}</div>' if actions_html else ""
    return (
        '<!doctype html><html lang="zh"><head>'
        '<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta name="referrer" content="no-referrer"><title>{html.escape(page_title)}</title>'
        f'<style>{QUANTUM_CSS}</style></head><body>'
        '<main class="floating-window">'
        f'<header class="prompt-taskbar"><span class="prompt-title">{html.escape(header_title)}</span></header>'
        f'<div class="card-content">{content_html}</div>'
        f'{footer}'
        f'</main>{extra_script}</body></html>'
    )


FETCH_MAX_BYTES = 200 * 1024 * 1024  # <= 200 MiB uses JS fetch to bypass NDM/IDM interception

FETCH_DL_SCRIPT = r"""<script>
const DL_NAME = __DL_NAME__;
const DL_SIZE = __DL_SIZE__;
const btn = document.getElementById("dl-btn");
const barWrap = document.getElementById("bar-wrap");
const bar = document.getElementById("bar");
const statusEl = document.getElementById("status");

function human(n) {
  const units = ["B","KB","MB","GB","TB"];
  for (let i = 0; i < units.length; i++) {
    if (n < 1024 || i === units.length - 1) return i === 0 ? n + " B" : n.toFixed(1) + " " + units[i];
    n /= 1024;
  }
}

btn.onclick = async () => {
  btn.disabled = true;
  barWrap.style.display = "block";
  bar.style.width = "0%";
  statusEl.className = "status";
  statusEl.textContent = "正在连接...";
  try {
    const res = await fetch(location.pathname, { method: "POST" });
    if (res.status === 410) {
      statusEl.className = "status err";
      statusEl.textContent = "此链接已失效。";
      return;
    }
    if (!res.ok) throw new Error("HTTP " + res.status);
    const total = Number(res.headers.get("Content-Length")) || DL_SIZE;
    let blob;
    if (res.body && res.body.getReader) {
      const reader = res.body.getReader();
      const chunks = [];
      let received = 0;
      const samples = [{ t: performance.now(), b: 0 }];
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
        received += value.byteLength;
        const now = performance.now();
        samples.push({ t: now, b: received });
        while (samples.length > 2 && samples[0].t < now - 2500) samples.shift();
        const dt = (now - samples[0].t) / 1000;
        const spd = dt >= 0.25 ? " · " + human(Math.max(0, (received - samples[0].b) / dt)) + "/s" : "";
        if (total > 0) {
          const pct = Math.min(100, Math.round((received / total) * 100));
          bar.style.width = pct + "%";
          statusEl.textContent = `正在下载（${pct}%${spd} · ${human(received)} / ${human(total)}）`;
        } else {
          statusEl.textContent = `正在下载（${human(received)}${spd}）`;
        }
      }
      blob = new Blob(chunks, { type: res.headers.get("Content-Type") || "application/octet-stream" });
    } else {
      blob = await res.blob();
    }
    bar.style.width = "100%";
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = DL_NAME;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    statusEl.className = "status ok";
    statusEl.textContent = "✓ 下载完成，此链接已销毁。";
    btn.style.display = "none";
  } catch (e) {
    statusEl.className = "status err";
    statusEl.textContent = "下载中断：" + (e.message || e) + "（短时间内可重试）";
    btn.disabled = false;
  }
};
</script>"""


def landing_html(name, size_bytes, expires):
    exp = time.strftime("%m-%d %H:%M", time.localtime(expires))
    size_str = humansize(size_bytes)
    rem = human_remaining(expires)
    dl_svg = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>'
    file_svg = '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>'
    if size_bytes <= FETCH_MAX_BYTES:
        progress_html = '<div id="bar-wrap" class="progress-wrap"><div id="bar" class="progress-bar"></div></div><p id="status" class="status"></p>'
        actions_html = f'<button id="dl-btn" type="button" class="button button--blue">{dl_svg}下载并销毁</button>'
        hint = "文件只会发出一次，下载完成后此链接永久失效。"
        script = (
            FETCH_DL_SCRIPT
            .replace("__DL_NAME__", json.dumps(name))
            .replace("__DL_SIZE__", str(int(size_bytes)))
        )
    else:
        progress_html = ""
        actions_html = f'<form method="post"><button type="submit" class="button button--blue">{dl_svg}下载并销毁</button></form>'
        hint = "文件较大（超过 200 MB），将直接下载；如装有 NDM/IDM 插件请先暂停。"
        script = ""
    content = (
        '<div class="item-card">'
        f'<div class="item-icon">{file_svg}</div>'
        '<div class="item-info">'
        f'<p class="item-name">{html.escape(name)}</p>'
        f'<p class="item-meta">{html.escape(size_str)}</p>'
        '</div></div>'
        '<div class="meta-row">'
        f'<span class="meta-chip">{html.escape(rem)}</span>'
        f'<span class="meta-chip">有效期至 {html.escape(exp)}</span>'
        '<span class="meta-chip">仅可下载 1 次</span>'
        '</div>'
        f'{progress_html}'
        f'<p class="hint">{hint}</p>'
    )
    return quantum_shell("Burn Link", "Burn Link", content, actions_html, script)


def gone_html():
    content = (
        '<div class="gone-box">'
        '<svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" style="color:var(--textSecondary)">'
        '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>'
        '<h2>此链接已失效</h2>'
        '<p>文件已被提取、上传已完成，或链接已超过有效期。</p>'
        '</div>'
    )
    return quantum_shell("链接已失效", "链接已失效", content)


UPLOAD_SCRIPT = r"""<script>
const MAX_BYTES = __MAX_BYTES__;
const TOKEN_BASE = location.pathname.replace(/\/+$/, "");
const drop = document.getElementById("drop");
const picker = document.getElementById("picker");
const listEl = document.getElementById("list");
const summaryEl = document.getElementById("summary");
const statusEl = document.getElementById("status");
const barWrap = document.getElementById("bar-wrap");
const bar = document.getElementById("bar");
const submitBtn = document.getElementById("submit");
const cancelBtn = document.getElementById("cancel");
const formArea = document.getElementById("form-area");

let files = [];
let uploading = false;
let currentXhr = null;
let activeSession = null;
let aborted = false;

function human(n) {
  const units = ["B","KB","MB","GB","TB"];
  for (let i = 0; i < units.length; i++) {
    if (n < 1024 || i === units.length - 1) return i === 0 ? n + " B" : n.toFixed(1) + " " + units[i];
    n /= 1024;
  }
}

function render() {
  listEl.innerHTML = "";
  let total = 0;
  files.forEach((f, idx) => {
    total += f.size;
    const li = document.createElement("li");
    const fn = document.createElement("span");
    fn.className = "fn";
    fn.textContent = f.name;
    const sz = document.createElement("span");
    sz.className = "sz";
    sz.textContent = human(f.size);
    const rm = document.createElement("button");
    rm.type = "button";
    rm.className = "rm";
    rm.textContent = "×";
    rm.disabled = uploading;
    rm.onclick = () => { files.splice(idx, 1); render(); };
    li.append(fn, sz, rm);
    listEl.appendChild(li);
  });
  if (files.length === 0) {
    summaryEl.textContent = "";
    summaryEl.className = "summary";
    submitBtn.disabled = true;
    return;
  }
  if (total > MAX_BYTES) {
    summaryEl.textContent = `已选 ${files.length} 个文件，共 ${human(total)}（超过上限 ${human(MAX_BYTES)}）`;
    summaryEl.className = "summary err";
    submitBtn.disabled = true;
  } else {
    summaryEl.textContent = `已选 ${files.length} 个文件 · 共 ${human(total)}`;
    summaryEl.className = "summary";
    submitBtn.disabled = uploading;
  }
}

function addFiles(fileList) {
  if (uploading) return;
  for (const f of fileList) files.push(f);
  statusEl.textContent = "";
  statusEl.className = "status";
  render();
}

drop.onclick = () => { if (!uploading) picker.click(); };
picker.onchange = () => { addFiles(picker.files); picker.value = ""; };
drop.ondragover = (e) => { e.preventDefault(); if (!uploading) drop.classList.add("over"); };
drop.ondragleave = () => drop.classList.remove("over");
drop.ondrop = (e) => {
  e.preventDefault();
  drop.classList.remove("over");
  if (e.dataTransfer && e.dataTransfer.files) addFiles(e.dataTransfer.files);
};

async function postJson(url, headers = {}) {
  const res = await fetch(url, { method: "POST", headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

const CHUNK_SIZE = 8 * 1024 * 1024;
const MAX_RETRIES = 3;
let speedSamples = [];

function calcSpeed(now, totalLoaded) {
  speedSamples.push({ t: now, b: totalLoaded });
  const cutoff = now - 2500;
  while (speedSamples.length > 2 && speedSamples[0].t < cutoff) {
    speedSamples.shift();
  }
  const first = speedSamples[0];
  const dt = (now - first.t) / 1000;
  if (dt < 0.25) return "";
  const bps = Math.max(0, (totalLoaded - first.b) / dt);
  return human(bps) + "/s";
}

function sendChunk(blob, filename, fileId, offset, session, uploadedBefore, grandTotal) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    currentXhr = xhr;
    xhr.open("POST", TOKEN_BASE + "/file");
    xhr.setRequestHeader("X-Upload-Session", session);
    xhr.setRequestHeader("X-Filename", encodeURIComponent(filename));
    xhr.setRequestHeader("X-File-Id", String(fileId));
    xhr.setRequestHeader("X-Offset", String(offset));
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && grandTotal > 0) {
        const loaded = uploadedBefore + e.loaded;
        const pct = Math.min(100, Math.round((loaded / grandTotal) * 100));
        bar.style.width = pct + "%";
        const spd = calcSpeed(performance.now(), loaded);
        const speedPart = spd ? ` · ${spd}` : "";
        statusEl.textContent = `正在上传 ${filename}（${pct}%${speedPart} · ${human(loaded)} / ${human(grandTotal)}）`;
      }
    };
    xhr.onload = () => {
      currentXhr = null;
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve();
      } else {
        let msg = "HTTP " + xhr.status;
        try { msg = JSON.parse(xhr.responseText).error || msg; } catch {}
        const err = new Error(msg);
        err.status = xhr.status;
        reject(err);
      }
    };
    xhr.onerror = () => {
      currentXhr = null;
      const err = new Error("网络中断");
      err.retryable = true;
      reject(err);
    };
    xhr.onabort = () => { currentXhr = null; reject(new Error("已取消")); };
    xhr.send(blob);
  });
}

async function uploadOne(file, fileId, session, uploadedBefore, grandTotal) {
  let offset = 0;
  do {
    if (aborted) throw new Error("已取消");
    const end = Math.min(file.size, offset + CHUNK_SIZE);
    const slice = file.size === 0 ? file : file.slice(offset, end);
    let lastErr = null;
    for (let attempt = 1; attempt <= MAX_RETRIES; attempt++) {
      if (aborted) throw new Error("已取消");
      try {
        await sendChunk(slice, file.name, fileId, offset, session, uploadedBefore + offset, grandTotal);
        lastErr = null;
        break;
      } catch (err) {
        lastErr = err;
        const retryable = err.retryable || (err.status && err.status >= 502 && err.status <= 504);
        if (!retryable || attempt === MAX_RETRIES || aborted) throw err;
        statusEl.textContent = `网络波动，${attempt}秒后重试 ${file.name}（${attempt}/${MAX_RETRIES}）...`;
        await new Promise((r) => setTimeout(r, attempt * 1000));
      }
    }
    if (lastErr) throw lastErr;
    offset = end;
  } while (offset < file.size);
}

async function abortSession() {
  if (!activeSession) return;
  const s = activeSession;
  activeSession = null;
  try { await fetch(TOKEN_BASE + "/abort", { method: "POST", headers: { "X-Upload-Session": s } }); } catch {}
}

cancelBtn.onclick = async () => {
  aborted = true;
  if (currentXhr) currentXhr.abort();
  await abortSession();
};

submitBtn.onclick = async () => {
  if (uploading || files.length === 0) return;
  uploading = true;
  aborted = false;
  speedSamples = [{ t: performance.now(), b: 0 }];
  submitBtn.disabled = true;
  cancelBtn.style.display = "inline-flex";
  barWrap.style.display = "block";
  bar.style.width = "0%";
  statusEl.className = "status";
  statusEl.textContent = "正在建立上传会话...";
  render();
  const grandTotal = files.reduce((a, f) => a + f.size, 0);
  try {
    const begin = await postJson(TOKEN_BASE + "/begin");
    activeSession = begin.session;
    let doneBytes = 0;
    for (let i = 0; i < files.length; i++) {
      if (aborted) throw new Error("已取消");
      const f = files[i];
      statusEl.textContent = `正在上传 (${i + 1}/${files.length}) ${f.name}...`;
      await uploadOne(f, i, activeSession, doneBytes, grandTotal);
      doneBytes += f.size;
      if (grandTotal > 0) bar.style.width = Math.min(100, Math.round((doneBytes / grandTotal) * 100)) + "%";
    }
    statusEl.textContent = "正在保存文件...";
    const res = await postJson(TOKEN_BASE + "/commit", { "X-Upload-Session": activeSession });
    activeSession = null;
    bar.style.width = "100%";
    cancelBtn.style.display = "none";
    submitBtn.style.display = "none";
    formArea.innerHTML =
      `<div class="gone-box">` +
      `<svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" style="color:var(--icon-green)"><circle cx="12" cy="12" r="10"/><polyline points="9 12 11.5 14.5 16 9.5"/></svg>` +
      `<h2>上传成功（共 ${(res.files || []).length} 个文件）</h2>` +
      `<p>此链接已销毁，无需重复操作。</p>` +
      `</div>`;
  } catch (e) {
    await abortSession();
    statusEl.className = "status err";
    statusEl.textContent = "上传未完成：" + (e.message || e) + "（链接仍有效，可重试）";
    uploading = false;
    cancelBtn.style.display = "none";
    render();
  }
};
</script>"""


def upload_html(max_bytes, expires):
    exp = time.strftime("%m-%d %H:%M", time.localtime(expires))
    rem = human_remaining(expires)
    max_str = humansize(max_bytes)
    cloud_svg = '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" style="color:var(--blue)"><path d="M4 14.899A7 7 0 1 1 15.71 8h1.79a4.5 4.5 0 0 1 2.5 8.242"/><path d="M12 12v9"/><path d="m16 16-4-4-4 4"/></svg>'
    content = (
        '<div id="form-area">'
        '<div id="drop" class="drop">'
        f'{cloud_svg}'
        '<p class="drop-title">点击选择文件，或拖拽到此处</p>'
        f'<p class="drop-sub">支持多选 · 单次总上限 {html.escape(max_str)}</p>'
        '<input id="picker" type="file" multiple hidden>'
        '</div>'
        '<div class="meta-row">'
        f'<span class="meta-chip">{html.escape(rem)}</span>'
        f'<span class="meta-chip">有效期至 {html.escape(exp)}</span>'
        '<span class="meta-chip">仅可提交 1 次</span>'
        '</div>'
        '<ul id="list" class="file-list"></ul>'
        '<p id="summary" class="summary"></p>'
        '<div id="bar-wrap" class="progress-wrap"><div id="bar" class="progress-bar"></div></div>'
        '<p id="status" class="status"></p>'
        '</div>'
    )
    actions = (
        '<button id="cancel" type="button" class="button button--flat" style="display:none">取消</button>'
        '<button id="submit" type="button" class="button button--blue" disabled>上传并销毁</button>'
    )
    script = UPLOAD_SCRIPT.replace("__MAX_BYTES__", str(int(max_bytes)))
    return quantum_shell("Burn Upload", "Burn Upload", content, actions, script)


def humansize(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024


class Handler(BaseHTTPRequestHandler):
    server_version = "burnd/1.0"
    protocol_version = "HTTP/1.1"

    # ---------- helpers ----------

    def _html(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _token_parts(self):
        path = urllib.parse.urlsplit(self.path).path
        parts = path.strip("/").split("/")
        if parts and parts[0] == "b" and len(parts) >= 2 and parts[1]:
            return parts
        return None

    # ---------- public routes ----------

    def do_HEAD(self):
        self._landing(head=True)

    def do_GET(self):
        if self.path.startswith("/_admin/"):
            self._admin()
            return
        parts = self._token_parts()
        if not parts:
            self.send_error(404)
            return
        if len(parts) == 2:
            self._landing()
        elif len(parts) == 3 and parts[2] == "d":
            self._consume()
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path.startswith("/_admin/"):
            self._admin()
            return
        parts = self._token_parts()
        if not parts:
            self.send_error(404)
            return
        if len(parts) == 2:
            self._consume()
        elif len(parts) == 3 and parts[2] == "begin":
            self._upload_begin(parts[1])
        elif len(parts) == 3 and parts[2] == "file":
            self._upload_file(parts[1])
        elif len(parts) == 3 and parts[2] == "commit":
            self._upload_commit(parts[1])
        elif len(parts) == 3 and parts[2] == "abort":
            self._upload_abort(parts[1])
        else:
            self.send_error(404)

    def _landing(self, head=False):
        parts = self._token_parts()
        if not parts or len(parts) != 2:
            self.send_error(404)
            return
        token = parts[1]
        now = time.time()
        with STORE.lock:
            rec = STORE.tokens.get(token)
            ok = rec is not None and usable(rec, now)
            rec_copy = dict(rec) if ok else None
        if not ok:
            self._html(410, gone_html())
            return
        if not path_allowed(rec_copy):
            self._html(410, gone_html())
            return
        if rec_copy.get("kind") == "upload":
            if not os.path.isdir(rec_copy["path"]):
                self._html(410, gone_html())
                return
            self._html(200, upload_html(rec_copy.get("max_bytes", DEF_UPLOAD_MAX), rec_copy["expires"]))
            return
        try:
            st = os.stat(rec_copy["path"])
            name = rec_copy.get("name") or os.path.basename(rec_copy["path"])
        except OSError:
            self._html(410, gone_html())
            return
        self._html(200, landing_html(name, st.st_size, rec_copy["expires"]))

    def _consume(self):
        parts = self._token_parts()
        token = parts[1]
        now = time.time()
        with STORE.lock:
            rec = STORE.tokens.get(token)
            if rec is None or rec.get("kind") == "upload" or not usable(rec, now):
                rec = None
            else:
                rec["state"] = "grace"
                rec["deadline"] = now + rec["grace"]
                rec["attempts"] += 1
                STORE.save()
        if rec is None:
            self._html(410, gone_html())
            return

        path = rec["path"]
        # re-resolve: a symlink swapped in after mint must not escape ROOT/CACHE
        if not path_allowed(rec):
            self._burn(token, rec, ok=False)
            self._html(410, gone_html())
            return
        try:
            st = os.stat(path)
            fd = open(path, "rb")
        except OSError:
            self._html(410, gone_html())
            return

        name = rec.get("name") or os.path.basename(path)
        ascii_name = name.encode("ascii", "replace").decode().replace('"', "_")
        ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(st.st_size))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Disposition",
                         "attachment; filename=\"{}\"; filename*=UTF-8''{}".format(
                             ascii_name, urllib.parse.quote(name)))
        self.end_headers()

        ok = True
        try:
            self.connection.settimeout(120)
            shutil.copyfileobj(fd, self.wfile, 256 * 1024)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            ok = False
        finally:
            fd.close()
        self._burn(token, rec, ok)
        if not ok:
            # partial body already sent; drop the connection instead of
            # risking a poisoned keep-alive
            print(f"download aborted mid-stream {token[:8]}… (grace {rec['grace']}s)", flush=True)
            self.close_connection = True

    def _burn(self, token, rec, ok):
        now = time.time()
        to_clean = None
        with STORE.lock:
            cur = STORE.tokens.get(token)
            if cur is None:
                return
            if ok:
                cur["state"] = "burned"
                cur["burned_at"] = now
                cur["completed"] += 1
                to_clean = dict(cur)
            STORE.save()
        if ok:
            print(f"burned {token[:8]}… -> {rec.get('name') or rec['path']}", flush=True)
            remove_ephemeral(to_clean)

    # ---------- upload routes ----------

    def _upload_begin(self, token):
        now = time.time()
        old_staged = []
        with STORE.lock:
            rec = STORE.tokens.get(token)
            if rec is None or rec.get("kind") != "upload" or rec["state"] == "burned" or now >= rec["expires"]:
                self._json(410, {"error": "link expired or already used"})
                return
            if not path_allowed(rec) or not os.path.isdir(rec["path"]):
                self._json(410, {"error": "target directory unavailable"})
                return
            if rec["state"] == "uploading":
                idle = now - (rec.get("last_activity") or rec["created"])
                if idle < UPLOAD_IDLE_TIMEOUT:
                    self._json(409, {"error": "another upload is already in progress"})
                    return
                old_staged = list(rec.get("staged") or [])
            session_id = secrets.token_urlsafe(16)
            rec["state"] = "uploading"
            rec["session_id"] = session_id
            rec["last_activity"] = now
            rec["uploaded_bytes"] = 0
            rec["staged"] = []
            rec["attempts"] += 1
            max_bytes = rec.get("max_bytes", DEF_UPLOAD_MAX)
            STORE.save()
        remove_staged(old_staged)
        self._json(200, {"session": session_id, "max_bytes": max_bytes})

    def _upload_file(self, token):
        session = self.headers.get("X-Upload-Session", "")
        raw_name = self.headers.get("X-Filename", "")
        filename = sanitize_filename(raw_name)
        if not filename:
            self._json(400, {"error": "invalid filename"})
            return
        file_id = (self.headers.get("X-File-Id") or "").strip()
        try:
            offset = int(self.headers.get("X-Offset") or "0")
        except ValueError:
            offset = -1
        if offset < 0:
            self._json(400, {"error": "invalid offset"})
            return
        try:
            length = int(self.headers.get("Content-Length") or "-1")
        except ValueError:
            length = -1
        if length < 0:
            self._json(411, {"error": "Content-Length required"})
            return

        now = time.time()
        existing_tmp = None
        existing_size = 0
        with STORE.lock:
            rec = STORE.tokens.get(token)
            if rec is None or rec.get("kind") != "upload" or rec["state"] == "burned" or now >= rec["expires"]:
                self._json(410, {"error": "link expired or already used"})
                return
            if rec["state"] != "uploading" or not rec.get("session_id") or not hmac.compare_digest(session, rec["session_id"]):
                self._json(409, {"error": "invalid or expired upload session"})
                return
            staged = rec.get("staged") or []
            entry = None
            if file_id:
                for it in staged:
                    if it.get("id") == file_id:
                        entry = it
                        break
            if entry is not None:
                existing_tmp = entry["tmp"]
                existing_size = entry.get("size", 0)
                if offset > existing_size:
                    self._json(400, {"error": "chunk offset out of order"})
                    return
            elif offset > 0:
                self._json(400, {"error": "missing initial chunk"})
                return
            max_bytes = rec.get("max_bytes", DEF_UPLOAD_MAX)
            new_file_size = max(existing_size, offset + length)
            delta = new_file_size - existing_size
            if rec.get("uploaded_bytes", 0) + delta > max_bytes:
                self._json(413, {"error": f"upload exceeds limit ({humansize(max_bytes)})"})
                return
            idx = len(staged)
            rec["last_activity"] = now

        os.makedirs(CACHE, exist_ok=True)
        free = shutil.disk_usage(CACHE).free
        if free < delta + DISK_RESERVE:
            self._json(507, {"error": "insufficient disk space"})
            return

        created_new = existing_tmp is None
        tmp_path = existing_tmp or os.path.join(CACHE, f"up_{token}_{session[:8]}_{idx}_{secrets.token_hex(4)}.tmp")
        written = 0
        last_touch = now
        try:
            self.connection.settimeout(120)
            mode = "wb" if created_new else "r+b"
            with open(tmp_path, mode) as out:
                if not created_new:
                    out.seek(offset)
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(256 * 1024, remaining))
                    if not chunk:
                        break
                    out.write(chunk)
                    written += len(chunk)
                    remaining -= len(chunk)
                    t_now = time.time()
                    if t_now - last_touch >= 10:
                        last_touch = t_now
                        with STORE.lock:
                            cur = STORE.tokens.get(token)
                            if cur and cur.get("session_id") == session:
                                cur["last_activity"] = t_now
                if not created_new and written == length:
                    out.truncate(offset + written)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            if created_new:
                remove_cache_file(tmp_path)
            self.close_connection = True
            return

        if written != length:
            if created_new:
                remove_cache_file(tmp_path)
            self.close_connection = True
            self._json(400, {"error": "incomplete upload"})
            return

        with STORE.lock:
            cur = STORE.tokens.get(token)
            if (
                cur is None
                or cur.get("kind") != "upload"
                or cur["state"] != "uploading"
                or not cur.get("session_id")
                or not hmac.compare_digest(session, cur["session_id"])
            ):
                if created_new:
                    remove_cache_file(tmp_path)
                self._json(409, {"error": "upload session no longer active"})
                return
            staged = cur.setdefault("staged", [])
            entry = None
            if file_id:
                for it in staged:
                    if it.get("id") == file_id:
                        entry = it
                        break
            old_size = entry.get("size", 0) if entry is not None else 0
            final_size = offset + written
            size_delta = final_size - old_size
            max_bytes = cur.get("max_bytes", DEF_UPLOAD_MAX)
            if cur.get("uploaded_bytes", 0) + size_delta > max_bytes:
                if created_new:
                    remove_cache_file(tmp_path)
                self._json(413, {"error": f"upload exceeds limit ({humansize(max_bytes)})"})
                return
            if entry is not None:
                entry["size"] = final_size
            else:
                staged.append({
                    "id": file_id or f"f{len(staged)}",
                    "tmp": tmp_path,
                    "name": filename,
                    "size": final_size,
                })
            cur["uploaded_bytes"] = cur.get("uploaded_bytes", 0) + size_delta
            cur["last_activity"] = time.time()
            uploaded_total = cur["uploaded_bytes"]
            STORE.save()

        self._json(200, {"name": filename, "size": final_size, "uploaded_bytes": uploaded_total})

    def _upload_commit(self, token):
        session = self.headers.get("X-Upload-Session", "")
        now = time.time()
        with STORE.lock:
            rec = STORE.tokens.get(token)
            if rec is None or rec.get("kind") != "upload" or rec["state"] == "burned" or now >= rec["expires"]:
                self._json(410, {"error": "link expired or already used"})
                return
            if rec["state"] != "uploading" or not rec.get("session_id") or not hmac.compare_digest(session, rec["session_id"]):
                self._json(409, {"error": "invalid or expired upload session"})
                return
            staged = list(rec.get("staged") or [])
            if not staged:
                self._json(400, {"error": "no files uploaded"})
                return
            dest_dir = rec["path"]
            if not path_allowed(rec) or not os.path.isdir(dest_dir):
                self._json(410, {"error": "target directory unavailable"})
                return
            # Reserve finalization under lock so concurrent commit cannot race.
            rec["state"] = "burned"
            rec["burned_at"] = now
            rec["completed"] += 1
            rec["session_id"] = None
            rec["staged"] = []
            STORE.save()

        saved = []
        total_size = 0
        try:
            for item in staged:
                dst, final_name = unique_dest(dest_dir, item["name"])
                move_into_place(item["tmp"], dst)
                saved.append(final_name)
                total_size += item.get("size", 0)
        except OSError as e:
            remove_staged(staged)
            print(f"upload commit failed {token[:8]}…: {e}", flush=True)
            self._json(500, {"error": f"failed to save files: {e}"})
            return

        with STORE.lock:
            cur = STORE.tokens.get(token)
            if cur is not None:
                cur["files"] = saved
                STORE.save()

        print(f"uploaded {token[:8]}… -> {dest_dir} ({len(saved)} files, {humansize(total_size)})", flush=True)
        self._json(200, {"ok": True, "files": saved})

    def _upload_abort(self, token):
        session = self.headers.get("X-Upload-Session", "")
        staged = []
        with STORE.lock:
            rec = STORE.tokens.get(token)
            if (
                rec is not None
                and rec.get("kind") == "upload"
                and rec["state"] == "uploading"
                and rec.get("session_id")
                and hmac.compare_digest(session, rec["session_id"])
            ):
                staged = list(rec.get("staged") or [])
                rec["staged"] = []
                rec["session_id"] = None
                rec["uploaded_bytes"] = 0
                if time.time() < rec["expires"]:
                    rec["state"] = "new"
                STORE.save()
        remove_staged(staged)
        self._json(200, {"aborted": True})

    # ---------- admin routes ----------

    def _admin(self):
        key = self.headers.get("X-Burn-Key", "")
        if not KEY or not hmac.compare_digest(key, KEY):
            self._json(403, {"error": "forbidden"})
            return
        route = urllib.parse.urlsplit(self.path).path

        if route == "/_admin/list" and self.command == "GET":
            now = time.time()
            with STORE.lock:
                out = [{
                    "token": t, "kind": r.get("kind", "download"),
                    "path": r["path"], "state": r["state"],
                    "expires": r["expires"], "attempts": r["attempts"],
                    "usable": usable(r, now),
                } for t, r in STORE.tokens.items()]
            self._json(200, {"tokens": out})
            return

        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._json(400, {"error": "bad json"})
            return

        if route == "/_admin/mint" and self.command == "POST":
            rp = resolve_root_path(body.get("path", ""))
            if not in_dir(rp, ROOT):
                self._json(403, {"error": "path outside BURN_ROOT"})
                return
            token = secrets.token_urlsafe(16)
            ephemeral = False
            display_name = None
            target_path = rp
            if os.path.isdir(rp):
                try:
                    target_path, display_name = pack_dir(rp, token)
                    ephemeral = True
                except PackError as e:
                    self._json(e.code, {"error": e.msg})
                    return
            elif not os.path.isfile(rp):
                self._json(404, {"error": "not a file or directory"})
                return
            now = time.time()
            rec = {
                "kind": "download",
                "path": target_path,
                "created": now,
                "expires": now + int(body.get("ttl") or DEF_TTL),
                "grace": int(body.get("grace") or DEF_GRACE),
                "state": "new",
                "deadline": None,
                "burned_at": None,
                "attempts": 0,
                "completed": 0,
            }
            if ephemeral:
                rec["ephemeral"] = True
                rec["name"] = display_name
            with STORE.lock:
                STORE.prune(now)
                STORE.tokens[token] = rec
                STORE.save()
            url = f"{BASE}/b/{token}"
            print(f"minted {token[:8]}… -> {display_name or rp}" + (" (zip)" if ephemeral else ""), flush=True)
            self._json(200, {"token": token, "url": url, "dl_url": url + "/d"})
            return

        if route == "/_admin/mint_upload" and self.command == "POST":
            rp = resolve_root_path(body.get("path", ""))
            if not in_dir(rp, ROOT):
                self._json(403, {"error": "path outside BURN_ROOT"})
                return
            if not os.path.isdir(rp):
                self._json(400, {"error": "target must be a directory"})
                return
            max_bytes = int(body.get("max_bytes") or DEF_UPLOAD_MAX)
            if max_bytes <= 0:
                self._json(400, {"error": "invalid max_bytes"})
                return
            now = time.time()
            token = secrets.token_urlsafe(16)
            rec = {
                "kind": "upload",
                "path": rp,
                "created": now,
                "expires": now + int(body.get("ttl") or DEF_TTL),
                "max_bytes": max_bytes,
                "state": "new",
                "session_id": None,
                "last_activity": None,
                "uploaded_bytes": 0,
                "staged": [],
                "burned_at": None,
                "attempts": 0,
                "completed": 0,
            }
            with STORE.lock:
                STORE.prune(now)
                STORE.tokens[token] = rec
                STORE.save()
            url = f"{BASE}/b/{token}"
            print(f"minted upload {token[:8]}… -> {rp} (max {humansize(max_bytes)})", flush=True)
            self._json(200, {"token": token, "url": url, "max_bytes": max_bytes})
            return

        if route == "/_admin/revoke" and self.command == "POST":
            token = body.get("token", "")
            to_clean = None
            staged_clean = []
            with STORE.lock:
                rec = STORE.tokens.get(token)
                if rec is None:
                    self._json(404, {"error": "no such token"})
                    return
                rec["state"] = "burned"
                rec["burned_at"] = time.time()
                rec["session_id"] = None
                staged_clean = list(rec.get("staged") or [])
                rec["staged"] = []
                to_clean = dict(rec)
                STORE.save()
            remove_ephemeral(to_clean)
            remove_staged(staged_clean)
            self._json(200, {"revoked": token})
            return

        self._json(404, {"error": "unknown route"})


def main():
    global STORE
    if not ROOT or not os.path.isdir(ROOT):
        sys.exit("BURN_ROOT missing or not a directory")
    if not KEY:
        sys.exit("BURN_KEY is required")
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    os.makedirs(CACHE, exist_ok=True)
    STORE = Store(DB)
    cleanup_cache()
    if CLEAN_INTERVAL > 0:
        t = threading.Thread(target=cleanup_loop, daemon=True)
        t.start()
    host, _, port = ADDR.partition(":")
    srv = ThreadingHTTPServer((host, int(port)), Handler)
    srv.daemon_threads = True
    print(f"burnd on {ADDR}, root={ROOT}, db={DB}, cache={CACHE}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
