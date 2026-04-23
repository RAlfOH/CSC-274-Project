# Central configuration for the proxy server.
# All tunable settings live here so other files never need hardcoded values.

PROXY_HOST = '0.0.0.0'

PROXY_PORT = 8888

# Seconds to wait for a response from the target server before timing out.
SERVER_TIMEOUT = 10

# Maximum bytes read in a single recv() call.
BUFFER_SIZE = 4096

# Seconds a cached response stays valid before being considered stale.
CACHE_TTL = 60

# Maximum number of entries allowed in the cache before the oldest is evicted.
CACHE_MAX_SIZE = 100

# Hostnames that the proxy will refuse to forward requests to.
BLACKLIST_URLS = [
    # 'ads.example.com',
]

# Client IP addresses that are not allowed to use this proxy.
BLACKLIST_IPS = [
    # '192.168.1.50',
]

# Response body sent to the client when their request is blocked.
BLOCK_MESSAGE = (
    "HTTP/1.1 403 Forbidden\r\n"
    "Content-Type: text/html\r\n"
    "Connection: close\r\n\r\n"
    "<html><body>"
    "<h1>403 Forbidden</h1>"
    "<p>This site has been blocked by the proxy administrator.</p>"
    "</body></html>"
)

# Path where log entries are appended, relative to where proxy.py is run.
LOG_FILE = 'logs/proxy.log'

# Port for the admin dashboard, separate from the proxy port.
ADMIN_PORT = 8080

# Password required to access the admin panel. Change before deploying.
ADMIN_PASSWORD = 'admin123'

# Secret key used to sign the session cookie. Replace with a long random string in production.
ADMIN_SECRET = 'change-this-secret-key'