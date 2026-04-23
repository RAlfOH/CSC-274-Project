# Thread-safe LRU cache for HTTP responses.
# Stores raw response bytes keyed by URL, respects TTL from config or from HTTP Cache-Control and Expires headers, and evicts the least recently used entry when the cache is full.

import time
import threading
from collections import OrderedDict

import config


class ProxyCache:

    def __init__(self):
        # OrderedDict lets us efficiently move entries to the end on access for LRU tracking.
        self._store: OrderedDict = OrderedDict()
        self._lock = threading.Lock()

    def get(self, url: str) -> bytes | None:
        with self._lock:
            entry = self._store.get(url)

            if entry is None:
                return None

            if time.time() > entry['expires']:
                # Entry is stale, remove it and report a miss.
                del self._store[url]
                return None

            # Move to end to mark as most recently used.
            self._store.move_to_end(url)
            return entry['data']

    def set(self, url: str, data: bytes, ttl: int | None = None):
        # Stores the response under the given URL, evicting the LRU entry first if the cache is full.
        if ttl is None:
            ttl = config.CACHE_TTL

        now = time.time()
        entry = {
            'data':    data,
            'stored':  now,
            'expires': now + ttl,
        }

        with self._lock:
            if url in self._store:
                # Update an existing entry and keep it marked as recently used.
                self._store.move_to_end(url)
                self._store[url] = entry
            else:
                if len(self._store) >= config.CACHE_MAX_SIZE:
                    self._evict_one()
                self._store[url] = entry

    def delete(self, url: str):
        # Manually removes a single entry, used by the admin panel.
        with self._lock:
            self._store.pop(url, None)

    def clear(self):
        # Removes all cached entries at once, used by the admin panel.
        with self._lock:
            self._store.clear()

    def snapshot(self) -> list[dict]:
        # Returns a JSON-serialisable list of all entries for the admin panel.
        now = time.time()
        result = []
        with self._lock:
            for url, entry in self._store.items():
                result.append({
                    'url':           url,
                    'stored':        entry['stored'],
                    'expires':       entry['expires'],
                    'size_bytes':    len(entry['data']),
                    'ttl_remaining': max(0, round(entry['expires'] - now)),
                })
        return result

    def __len__(self):
        # Returns the current number of entries so the admin stats endpoint can report it.
        with self._lock:
            return len(self._store)

    def _evict_one(self):
        # Removes the first item, which is the least recently used entry.
        if self._store:
            oldest_url, _ = next(iter(self._store.items()))
            del self._store[oldest_url]

    @staticmethod
    def parse_ttl_from_headers(response: bytes) -> int | None:
        # Reads Cache-Control or Expires headers from the raw response to determine the appropriate TTL.
        import email.utils
        import datetime

        try:
            header_section = response.split(b'\r\n\r\n', 1)[0].decode('utf-8', errors='replace')
        except Exception:
            return None

        for line in header_section.splitlines():
            lower = line.lower()

            if lower.startswith('cache-control:'):
                value = line.split(':', 1)[1]
                for directive in value.split(','):
                    directive = directive.strip().lower()
                    if directive.startswith('no-cache') or directive.startswith('no-store'):
                        return 0
                    if directive.startswith('max-age='):
                        try:
                            return int(directive.split('=', 1)[1])
                        except ValueError:
                            pass

            if lower.startswith('expires:'):
                try:
                    date_str = line.split(':', 1)[1].strip()
                    expires_dt = email.utils.parsedate_to_datetime(date_str)
                    now_dt = datetime.datetime.now(datetime.timezone.utc)
                    delta = (expires_dt - now_dt).total_seconds()
                    return max(0, int(delta))
                except Exception:
                    pass

        return None