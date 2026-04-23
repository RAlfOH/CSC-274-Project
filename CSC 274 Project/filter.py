# URL and IP based request filtering.
# is_blocked() is called by handler.py before every request is forwarded, checking both the client IP and target hostname against runtime-mutable blacklists loaded from config at startup.

import threading
import config

_url_blacklist: set[str] = set(config.BLACKLIST_URLS)
_ip_blacklist:  set[str] = set(config.BLACKLIST_IPS)

# Lock protects both sets from concurrent modification across threads.
_lock = threading.Lock()


def is_blocked(host: str, client_ip: str) -> tuple[bool, str]:
    with _lock:
        if client_ip in _ip_blacklist:
            return True, f"IP {client_ip} is blacklisted"

        normalized = host.lower().strip()
        if normalized in _url_blacklist:
            return True, f"Host '{normalized}' is blacklisted"

        # Also check the base domain in case the request uses a www prefix.
        if normalized.startswith('www.'):
            base = normalized[4:]
            if base in _url_blacklist:
                return True, f"Host '{base}' is blacklisted"

    return False, ''


def add_url(host: str):
    # Adds a hostname to the blacklist at runtime without restarting the proxy.
    with _lock:
        _url_blacklist.add(host.lower().strip())


def remove_url(host: str):
    # Removes a hostname from the blacklist so requests to it are allowed again.
    with _lock:
        _url_blacklist.discard(host.lower().strip())


def add_ip(ip: str):
    # Adds a client IP to the blacklist so all requests from it are denied.
    with _lock:
        _ip_blacklist.add(ip.strip())


def remove_ip(ip: str):
    # Removes a client IP from the blacklist so it can use the proxy again.
    with _lock:
        _ip_blacklist.discard(ip.strip())


def get_blacklisted_urls() -> list[str]:
    # Returns a sorted copy so the admin UI always shows a stable list.
    with _lock:
        return sorted(_url_blacklist)


def get_blacklisted_ips() -> list[str]:
    # Returns a sorted copy of the IP blacklist for display in the admin UI.
    with _lock:
        return sorted(_ip_blacklist)