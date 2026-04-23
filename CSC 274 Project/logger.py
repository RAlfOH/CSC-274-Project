# Centralised logging for the proxy server.
# Every message is printed to stdout with a timestamp and appended to the log file defined in config.LOG_FILE.

import os
import datetime
import threading

import config

# Prevents multiple threads from interleaving their log lines.
_log_lock = threading.Lock()


def _ensure_log_dir():
    # Creates the logs directory if it does not exist yet so the file open never fails on a fresh install.
    log_dir = os.path.dirname(config.LOG_FILE)
    if log_dir and not os.path.exists(log_dir):
        os.makedirs(log_dir, exist_ok=True)


def log(level: str, message: str):
    # Formats the message with a timestamp and writes it to both stdout and the log file.
    timestamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    line = f"[{timestamp}] [{level:<6}] {message}"

    with _log_lock:
        print(line)
        try:
            _ensure_log_dir()
            with open(config.LOG_FILE, 'a', encoding='utf-8') as f:
                f.write(line + '\n')
        except Exception as e:
            # Never let a logging failure crash the proxy.
            print(f"[WARN  ] Could not write to log file: {e}")


def log_request(client_ip: str, client_port: int, method: str, url: str):
    # Logs an incoming request as soon as it is parsed by the handler.
    log("INFO", f"REQUEST  {client_ip}:{client_port} -> {method} {url}")


def log_forwarded(url: str):
    # Logs that the request is being sent on to the origin server.
    log("INFO", f"FORWARD  -> {url}")


def log_response(client_ip: str, client_port: int, status: str):
    # Logs the status line received back from the origin server.
    log("INFO", f"RESPONSE <- {client_ip}:{client_port} status={status}")


def log_sent(client_ip: str, client_port: int):
    # Logs that the final response has been delivered to the client.
    log("INFO", f"SENT     -> {client_ip}:{client_port}")


def log_cache_hit(url: str):
    # Logs a cache hit meaning the response was served without a network call.
    log("CACHE", f"HIT  {url}")


def log_cache_miss(url: str):
    # Logs a cache miss meaning the response had to be fetched from the origin.
    log("CACHE", f"MISS {url}")


def log_blocked(client_ip: str, reason: str):
    # Logs a request that was denied by the blacklist filter.
    log("BLOCK", f"DENIED {client_ip} -- {reason}")


def log_error(context: str, error: Exception):
    # Logs an unexpected exception along with where it occurred.
    log("ERROR", f"{context}: {type(error).__name__}: {error}")