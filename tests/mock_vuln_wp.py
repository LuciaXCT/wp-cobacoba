#!/usr/bin/env python3
"""Local mock WordPress used to verify the exploit modules end to end.

Simulates:
  /wp-login.php                                  plain WP login page
  /wp-content/plugins/tatsu/readme.txt           Tatsu present
  /wp-admin/admin-ajax.php  action=add_custom_font  zip upload -> typehub/custom/<stem>/<file>
  /wp-content/uploads/typehub/custom/<stem>/<f>.php  base64 $_POST['text'] -> echo (fake exec)
  /wp-content/plugins/ccx/index.php              Negat1ve Shell uploader + PUT upload sink
  /wp-content/plugins/wp-automatic/inc/csv.php   SQLi sink stub
  /contact/                                      page with a Supsystic form (SSTI sink)
  /wp-content/plugins/contact-form-by-supsystic/readme.txt

Run: python3 tests/mock_vuln_wp.py 8899
"""
import base64
import os
import re
import sys
import zipfile
import io
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote_plus

LOGIN_PAGE = """<html><head><title>Log In &lsaquo; Mock &#8212; WordPress</title>
<meta name="generator" content="WordPress 6.4.3" /></head><body>
<form method="post" action="/wp-login.php"><input name="log"><input name="pwd">
<input type="submit" value="Log In"></form></body></html>"""

CF_PAGE = """<html><head><title>Contact</title>
<link rel="stylesheet" href="/wp-content/plugins/contact-form-by-supsystic/css/suptablesui.min.css?ver=1.7.36">
</head><body>
<form class="cfsForm" method="post">
  <div data-name="first_name"></div>
  <div data-name="last_name"></div>
  <div data-name="message"></div>
  <div data-name="email"></div>
</form>
<input name="fields[first_name]" value="" />
</body></html>"""

UPLOADED = {}      # path -> bytes  (tatsu extracted "shells", ccx uploads)
DELAY = float(os.environ.get("MOCK_DELAY_MS", "0")) / 1000.0


def twig_exec(payload_value: str):
    """Pull {%set p%}<b64>{%endset%} out of the SSTI payload and 'execute' it."""
    m = re.search(r"\{%set p%\}([A-Za-z0-9_\-=+/]+)\{%endset%\}", payload_value)
    if not m:
        return None
    try:
        cmd = base64.urlsafe_b64decode(m.group(1) + "===").decode("utf-8", "replace")
    except Exception:
        return None
    return f"MOCK_EXEC[{cmd}]"


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.close_connection = True
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    # ---------- helpers ----------
    @staticmethod
    def _part_multipart(raw: bytes, name: str):
        m = re.search(rb'name="' + name.encode() + rb'"; filename="([^"]*)"\r\n(?:[^\r\n]*\r\n)*\r\n(.*?)\r\n--', raw, re.S)
        return m.group(1).decode(), m.group(2) if m else (None, None)

    # ---------- routes ----------
    def do_GET(self):
        if DELAY:
            time.sleep(DELAY)
        u = urlparse(self.path)
        p = u.path
        q = parse_qs(u.query, keep_blank_values=True)

        if p in ("/", "/index.php", "/wp-login.php"):
            return self._send(200, LOGIN_PAGE)

        if p == "/contact/":
            body = CF_PAGE
            # SSTI sink: cfsPreFill[field] echoed back into the field value
            if "cfsPreFill" in q:
                for k, v in q.items():
                    if k == "cfsPreFill":
                        continue
                    val = unquote_plus(v[0])
                    out = twig_exec(val)
                    if out:
                        body = body.replace(
                            f'<input name="fields[{k}]" value="" />',
                            f'<input name="fields[{k}]" value="{out}" />',
                        )
            return self._send(200, body)

        if p == "/wp-content/plugins/tatsu/readme.txt":
            return self._send(200, "=== Tatsu Builder ===\nStable tag: 3.3.11\n")
        if p == "/wp-content/plugins/wp-automatic/inc/csv.php":
            return self._send(200, "")
        if p == "/wp-content/plugins/contact-form-by-supsystic/readme.txt":
            return self._send(200, "=== Contact Form by Supsystic ===\nStable tag: 1.7.36\n")
        if p.startswith("/wp-content/plugins/ccx/"):
            if p in UPLOADED:
                return self._send(200, UPLOADED[p], "application/x-httpd-php")
            return self._send(200, "<title>Negat1ve Shell</title>devnull")

        if p.startswith("/wp-content/uploads/typehub/custom/"):
            data = UPLOADED.get(p)
            if data is None:
                return self._send(404, "not found")
            return self._send(200, data, "application/x-httpd-php")

        return self._send(404, "nope")

    def do_POST(self):
        if DELAY:
            time.sleep(DELAY)
        u = urlparse(self.path)
        p = u.path
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        if os.environ.get('MOCK_DEBUG'):
            open('/tmp/last_body.bin','wb').write(raw)

        # --- Tatsu: zip upload ---
        if p == "/wp-admin/admin-ajax.php" and b'name="action"' in raw:
            name, blob = self._part_multipart(raw, "file")
            if not name or blob is None:
                return self._send(200, '{"status":"fail"}')
            try:
                zf = zipfile.ZipFile(io.BytesIO(blob))
            except Exception:
                return self._send(200, '{"status":"fail"}')
            stem = name.rsplit(".", 1)[0]
            for inner in zf.namelist():
                UPLOADED[f"/wp-content/uploads/typehub/custom/{stem}/{inner}"] = zf.read(inner)
            return self._send(200, '{"status":"success"}')

        # --- fake PHP shell execution (tatsu) ---
        if p in UPLOADED:
            q = parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
            b64 = (q.get("text") or [""])[0]
            try:
                cmd = base64.b64decode(b64).decode("utf-8", "replace")
            except Exception:
                cmd = "??"
            return self._send(200, f"MOCK_RCE uid=33(www-data) cmd={cmd}", "text/html")

        # --- CCX backdoor uploader ---
        if p.startswith("/wp-content/plugins/ccx/"):
            m = re.search(rb'filename="([^"]+)"', raw)
            if m:
                fn = m.group(1).decode()
                shell = re.search(rb"(<aDriv4<\?php.*?\?>)", raw, re.S)
                UPLOADED[f"/wp-content/plugins/ccx/{fn}"] = shell.group(1) if shell else b"noop"
                return self._send(200, "ok")
            return self._send(200, "ok")

        return self._send(200, "ok")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    print(f"mock vuln WP on http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
