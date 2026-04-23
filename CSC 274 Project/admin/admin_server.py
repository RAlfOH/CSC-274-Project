# Admin web interface served on a separate port.
# Handles login via a signed cookie, and exposes JSON endpoints for reading stats, cache contents, logs, and managing the blacklist, all using only the Python stdlib.

from fileinput import filename
import os
import sys
import json
import hmac
import hashlib
import threading
import urllib.parse
from http.server import HTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
import filter as flt
import logger
from cache import ProxyCache

MAX_LOG_LINES = 200


def _make_token() -> str:
    # Signs the admin password with the secret key to produce a verifiable session token.
    return hmac.new(
        config.ADMIN_SECRET.encode(),
        config.ADMIN_PASSWORD.encode(),
        hashlib.sha256,
    ).hexdigest()


_VALID_TOKEN = _make_token()


def _is_authenticated(request_handler) -> bool:
    # Reads the session cookie from the request and checks it against the precomputed valid token.
    cookie_header = request_handler.headers.get('Cookie', '')
    cookies = SimpleCookie()
    try:
        cookies.load(cookie_header)
    except Exception:
        return False
    token = cookies.get('token')
    return token is not None and token.value == _VALID_TOKEN


class _AdminHandler(BaseHTTPRequestHandler):

    cache: ProxyCache = None

    def log_message(self, fmt, *args):
        # Suppress the default access log so proxy logs stay clean.
        pass

    def do_GET(self):
        # Strips the query string then routes to the matching handler method.
        path = self.path.split('?', 1)[0]

        if path == '/' or path == '/index.html':
            self._serve_dashboard()
        elif path == '/api/stats':
            self._api_stats()
        elif path == '/api/cache':
            self._api_cache()
        elif path == '/api/logs':
            self._api_logs()
        elif path == '/api/blacklist':
            self._api_blacklist()
        elif path == '/logout':
            self._logout()
        else:
            self._send_json(404, {'error': 'Not found'})

    def do_POST(self):
        # Routes each POST path to its handler; returns 404 for anything unexpected.
        path = self.path

        if path == '/login':
            self._login()
        elif path == '/api/cache/clear':
            self._api_cache_clear()
        elif path == '/api/blacklist/add':
            self._api_blacklist_add()
        elif path == '/api/blacklist/remove':
            self._api_blacklist_remove()
        else:
            self._send_json(404, {'error': 'Not found'})

    def _login(self):
        # Validates the submitted password and sets the session cookie on success.
        body = self._read_body()
        params = urllib.parse.parse_qs(body.decode('utf-8', errors='replace'))
        password = params.get('password', [''])[0]

        if password == config.ADMIN_PASSWORD:
            self.send_response(302)
            self.send_header('Set-Cookie',
                             f'token={_VALID_TOKEN}; HttpOnly; Path=/')
            self.send_header('Location', '/')
            self.end_headers()
        else:
            html = _LOGIN_HTML.replace('{{error}}',
                                       '<p style="color:#c0392b">Wrong password.</p>')
            self._send_html(401, html)

    def _logout(self):
        # Clears the session cookie by setting its Max-Age to zero then redirects to login.
        self.send_response(302)
        self.send_header('Set-Cookie', 'token=; Max-Age=0; Path=/')
        self.send_header('Location', '/')
        self.end_headers()

    def _serve_dashboard(self):
        # Shows the login page for unauthenticated users or the dashboard template for logged-in ones.
        if not _is_authenticated(self):
            html = _LOGIN_HTML.replace('{{error}}', '')
            self._send_html(200, html)
            return

        tpl_path = os.path.join(os.path.dirname(__file__), 'templates', 'index.html')
        try:
            with open(tpl_path, 'r', encoding='utf-8') as f:
                html = f.read()
        except FileNotFoundError:
            html = '<h1>Template not found</h1>'

        self._send_html(200, html)

    def _api_stats(self):
        # Returns a summary of cache size, blacklist counts and port settings as JSON.
        if not _is_authenticated(self):
            self._send_json(401, {'error': 'Not authenticated'})
            return
        stats = {
            'cache_entries': len(self.cache),
            'cache_max':     config.CACHE_MAX_SIZE,
            'cache_ttl':     config.CACHE_TTL,
            'blacklist_urls': len(flt.get_blacklisted_urls()),
            'blacklist_ips':  len(flt.get_blacklisted_ips()),
            'proxy_port':    config.PROXY_PORT,
            'admin_port':    config.ADMIN_PORT,
        }
        self._send_json(200, stats)

    def _api_cache(self):
        # Returns a snapshot of all current cache entries including TTL remaining.
        if not _is_authenticated(self):
            self._send_json(401, {'error': 'Not authenticated'})
            return
        self._send_json(200, {'entries': self.cache.snapshot()})

    def _api_cache_clear(self):
        # Clears all entries from the cache and logs the action.
        if not _is_authenticated(self):
            self._send_json(401, {'error': 'Not authenticated'})
            return
        self.cache.clear()
        logger.log("ADMIN", "Cache cleared via admin panel")
        self._send_json(200, {'ok': True, 'message': 'Cache cleared'})

    def _api_logs(self):
        # Returns the last MAX_LOG_LINES lines from the log file.
        if not _is_authenticated(self):
            self._send_json(401, {'error': 'Not authenticated'})
            return
        lines = _read_last_log_lines(MAX_LOG_LINES)
        self._send_json(200, {'lines': lines})

    def _api_blacklist(self):
        # Returns the current URL and IP blacklists as separate arrays.
        if not _is_authenticated(self):
            self._send_json(401, {'error': 'Not authenticated'})
            return
        self._send_json(200, {
            'urls': flt.get_blacklisted_urls(),
            'ips':  flt.get_blacklisted_ips(),
        })

    def _api_blacklist_add(self):
        # Reads the kind and value from the request body and adds the entry to the appropriate blacklist.
        if not _is_authenticated(self):
            self._send_json(401, {'error': 'Not authenticated'})
            return
        data = self._read_json_body()
        kind  = data.get('kind', 'url')
        value = data.get('value', '').strip()
        if not value:
            self._send_json(400, {'error': 'No value provided'})
            return
        if kind == 'ip':
            flt.add_ip(value)
        else:
            flt.add_url(value)
        logger.log("ADMIN", f"Blacklisted {kind}: {value}")
        self._send_json(200, {'ok': True})

    def _api_blacklist_remove(self):
        # Reads the kind and value from the request body and removes the entry from the appropriate blacklist.
        if not _is_authenticated(self):
            self._send_json(401, {'error': 'Not authenticated'})
            return
        data = self._read_json_body()
        kind  = data.get('kind', 'url')
        value = data.get('value', '').strip()
        if not value:
            self._send_json(400, {'error': 'No value provided'})
            return
        if kind == 'ip':
            flt.remove_ip(value)
        else:
            flt.remove_url(value)
        logger.log("ADMIN", f"Un-blacklisted {kind}: {value}")
        self._send_json(200, {'ok': True})

    def _read_body(self) -> bytes:
        # Reads exactly Content-Length bytes from the request body.
        length = int(self.headers.get('Content-Length', 0))
        return self.rfile.read(length) if length > 0 else b''

    def _read_json_body(self) -> dict:
        # Parses the request body as JSON and returns an empty dict on any failure.
        try:
            return json.loads(self._read_body().decode('utf-8'))
        except Exception:
            return {}

    def _send_html(self, code: int, html: str):
        # Encodes the HTML string and writes it with the correct content type headers.
        encoded = html.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _send_json(self, code: int, data: dict):
        # Serialises the dict to JSON and writes it with the correct content type headers.
        encoded = json.dumps(data).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


class AdminServer:

    def __init__(self, cache: ProxyCache):
        # Inject the shared cache into the handler class so all handler instances can access it.
        _AdminHandler.cache = cache
        self._httpd = HTTPServer(('0.0.0.0', config.ADMIN_PORT), _AdminHandler)

    def serve_forever(self):
        self._httpd.serve_forever()


def _read_last_log_lines(n: int) -> list[str]:
    # Opens the log file and returns the last n lines, or an empty list if the file does not exist yet.
    try:
        with open(config.LOG_FILE, 'r', encoding='utf-8') as f:
            lines = f.readlines()
        return [l.rstrip('\n') for l in lines[-n:]]
    except FileNotFoundError:
        return []
    except Exception:
        return []


_LOGIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Proxy Admin -- Login</title>
<style>
  * { 
    box-sizing: border-box; 
    margin: 0; 
    padding: 0; 
  }

  body { 
    font-family: system-ui, 
    sans-serif; 
    background: #f0f2f5;
    display: flex; 
    align-items: center; 
    justify-content: center;
    min-height: 100vh; 
  }

  .card { 
    background: #fff; 
    border-radius: 12px; 
    padding: 2rem 2.5rem;
    box-shadow: 0 2px 16px rgba(0,0,0,0.08); 
    width: 340px; 
  }

  h1 { 
    font-size: 1.3rem; 
    margin-bottom: 1.5rem; 
    color: #1a1a2e; 
  }

  input[type=password] { 
    width: 100%; 
    padding: 0.6rem 0.8rem;
    border: 1px solid #ddd; 
    border-radius: 8px; 
    font-size: 1rem;
    margin-bottom: 1rem; 
  }

  button { 
    width: 100%; 
    padding: 0.7rem; 
    background: #3b5bdb;
    color: #fff; 
    border: none; 
    border-radius: 8px;
    font-size: 1rem; 
    cursor: pointer; 
  }

  button:hover { 
    background: #2f4ac2; 
}
</style>
</head>
<body>
<div class="card">
  <h1>Proxy Admin</h1>
  {{error}}
  <form method="POST" action="/login">
    <input type="password" name="password" placeholder="Password" autofocus>
    <button type="submit">Sign in</button>
  </form>
</div>
</body>
</html>"""