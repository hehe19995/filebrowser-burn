#!/usr/bin/env python3
"""burnd — one-time download sidecar for filebrowser (阅后即焚).

Public surface (Caddy routes only /b/* to this port):
    GET  /b/<token>     landing page — does NOT consume the token
    HEAD /b/<token>     validity check — does NOT consume
    POST /b/<token>     consume + download (landing-page button)
    GET  /b/<token>/d   consume + download (curl/direct use)

Admin API (loopback only, X-Burn-Key header):
    POST /_admin/mint    {"path","ttl"?,"grace"?}
    GET  /_admin/list
    POST /_admin/revoke  {"token"}

Semantics: a token survives until the first download that streams to
completion — that burns it instantly. If a download breaks mid-stream,
the token stays usable inside a per-attempt grace window (default 90s)
so the client can retry; grace expiry burns it too. TTL (default 24h)
is the hard outer bound.

Env:
    BURN_ROOT         file root tokens may resolve into (required)
    BURN_DB           token store path      (default /var/lib/burn/tokens.json)
    BURN_CACHE        temp zip dir for dirs (default <dir of BURN_DB>/cache)
    BURN_MAX_DIR_BYTES max folder size      (default 1073741824 = 1 GiB)
    BURN_CLEAN_INTERVAL cache sweep seconds (default 600)
    BURN_ADDR         listen addr           (default 127.0.0.1:8099)
    BURN_KEY          admin shared secret   (required)
    BURN_TTL          default TTL seconds   (default 86400)
    BURN_GRACE        default grace seconds (default 90)
    BURN_PUBLIC_BASE  base URL in minted links (default http://127.0.0.1:8099)
"""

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
CLEAN_INTERVAL = int(os.environ.get("BURN_CLEAN_INTERVAL", "600"))
BASE = os.environ.get("BURN_PUBLIC_BASE", "http://" + ADDR).rstrip("/")

PRUNE_AGE = 86400  # burned/expired records are dropped after a day
TMP_MAX_AGE = 600  # stale .tmp archives older than 10 min are removed
DISK_RESERVE = 64 * 1024 * 1024  # keep at least 64 MiB free when zipping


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
    if rec["state"] == "grace" and now >= rec["deadline"]:
        return False
    return True


def in_dir(path, base):
    return path == base or path.startswith(base + os.sep)


def path_allowed(rec):
    path = rec["path"]
    base = CACHE if rec.get("ephemeral") else ROOT
    rp = os.path.realpath(path)
    return rp == path and in_dir(rp, base)


def remove_ephemeral(rec):
    if not rec or not rec.get("ephemeral"):
        return False
    path = os.path.abspath(rec.get("path", ""))
    if not path.startswith(CACHE + os.sep):
        return False
    try:
        os.unlink(path)
        print(f"removed temp archive {os.path.basename(path)}", flush=True)
        return True
    except FileNotFoundError:
        return False
    except OSError as e:
        print(f"failed to remove temp archive {path}: {e}", flush=True)
        return False


def cleanup_cache():
    now = time.time()
    to_remove = []
    active_paths = set()
    with STORE.lock:
        for rec in STORE.tokens.values():
            if not rec.get("ephemeral"):
                continue
            if usable(rec, now):
                active_paths.add(os.path.abspath(rec["path"]))
            else:
                to_remove.append(rec)
        before = len(STORE.tokens)
        STORE.prune(now)
        if len(STORE.tokens) != before:
            STORE.save()

    removed = 0
    for rec in to_remove:
        if remove_ephemeral(rec):
            removed += 1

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
            if entry.name.endswith(".tmp"):
                if now - entry.stat(follow_symlinks=False).st_mtime > TMP_MAX_AGE:
                    os.unlink(ap)
                    removed += 1
                    print(f"removed stale temp {entry.name}", flush=True)
            elif ap not in active_paths:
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


PAGE = """<!doctype html><html lang="zh"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>{title}</title>
<style>
body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#14161a;color:#e8e8e8;
font:15px/1.6 -apple-system,system-ui,sans-serif}}
main{{max-width:26em;padding:2em;text-align:center}}
.name{{font-size:1.25em;font-weight:600;word-break:break-all}}
.meta{{color:#9aa0a6}}
button{{margin-top:1.2em;padding:.7em 1.6em;font-size:1em;border:0;border-radius:8px;
background:#4f8ef7;color:#fff;cursor:pointer}}
button:hover{{background:#3b76e0}}
.hint{{margin-top:1.5em;font-size:.85em;color:#777}}
</style></head><body><main>{body}</main></body></html>"""


def landing_html(name, size, expires):
    exp = time.strftime("%m-%d %H:%M", time.localtime(expires))
    body = (
        f'<p class="name">{html.escape(name)}</p>'
        f'<p class="meta">{size} · 有效期至 {exp}</p>'
        f'<form method="post"><button type="submit">下载并销毁</button></form>'
        f'<p class="hint">文件只会发出一次，之后链接永久失效。</p>'
    )
    return PAGE.format(title="一次性文件", body=body)


def gone_html():
    return PAGE.format(
        title="链接已失效",
        body='<p class="name">此链接已失效</p>'
             '<p class="hint">文件已被下载过一次，或链接已过期。</p>')


def humansize(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024


class Handler(BaseHTTPRequestHandler):
    server_version = "burnd/1.0"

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
        if parts and len(parts) == 2:
            self._consume()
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
        if not ok:
            self._html(410, gone_html())
            return
        if not path_allowed(rec):
            self._html(410, gone_html())
            return
        try:
            st = os.stat(rec["path"])
            name = rec.get("name") or os.path.basename(rec["path"])
        except OSError:
            self._html(410, gone_html())
            return
        self._html(200, landing_html(name, humansize(st.st_size), rec["expires"]))

    def _consume(self):
        parts = self._token_parts()
        token = parts[1]
        now = time.time()
        with STORE.lock:
            rec = STORE.tokens.get(token)
            if rec is None or not usable(rec, now):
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
                    "token": t, "path": r["path"], "state": r["state"],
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
            raw = body.get("path", "")
            strip = os.environ.get("BURN_STRIP_PREFIX", "").rstrip("/")
            if strip and (raw == strip or raw.startswith(strip + "/")):
                # container-side path (e.g. /srv/x) -> host-side under BURN_ROOT
                raw = ROOT + raw[len(strip):]
            elif not raw.startswith("/"):
                raw = ROOT + "/" + raw
            rp = os.path.realpath(raw)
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

        if route == "/_admin/revoke" and self.command == "POST":
            token = body.get("token", "")
            to_clean = None
            with STORE.lock:
                rec = STORE.tokens.get(token)
                if rec is None:
                    self._json(404, {"error": "no such token"})
                    return
                rec["state"] = "burned"
                rec["burned_at"] = time.time()
                to_clean = dict(rec)
                STORE.save()
            remove_ephemeral(to_clean)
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
