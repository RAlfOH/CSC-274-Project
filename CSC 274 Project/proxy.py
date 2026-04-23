# Main entry point for the proxy server.
# Creates the shared cache, starts the admin panel on a background thread, then enters the accept loop spawning one thread per client connection.

import socket
import threading
import sys
import os

import config
import logger
import handler
from cache import ProxyCache


def start_admin_server(cache: ProxyCache):
    # Import is deferred so a bug in admin_server.py does not prevent the proxy from starting.
    try:
        from admin.admin_server import AdminServer
        admin = AdminServer(cache)
        t = threading.Thread(target=admin.serve_forever, daemon=True)
        t.start()
        logger.log("INFO", f"Admin panel started on http://127.0.0.1:{config.ADMIN_PORT}")
    except Exception as e:
        logger.log_error("start_admin_server", e)
        logger.log("WARN", "Admin panel could not be started; proxy continues without it.")


def main():
    log_dir = os.path.dirname(config.LOG_FILE)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)

    cache = ProxyCache()
    handler.set_cache(cache)
    logger.log("INFO", f"Cache initialised (TTL={config.CACHE_TTL}s, max={config.CACHE_MAX_SIZE} entries)")

    start_admin_server(cache)

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    # SO_REUSEADDR lets the proxy restart immediately without waiting for the OS to release the port.
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        server_socket.bind((config.PROXY_HOST, config.PROXY_PORT))
    except OSError as e:
        print(f"[ERROR] Cannot bind to {config.PROXY_HOST}:{config.PROXY_PORT} -- {e}")
        print("        Is another process already using that port?")
        sys.exit(1)

    server_socket.listen(50)

    logger.log("INFO", "=" * 55)
    logger.log("INFO", f"Proxy server listening on port {config.PROXY_PORT}")
    logger.log("INFO", f"Set your browser proxy to:  127.0.0.1:{config.PROXY_PORT}")
    logger.log("INFO", f"Admin panel:                http://127.0.0.1:{config.ADMIN_PORT}")
    logger.log("INFO", "Press Ctrl+C to stop.")
    logger.log("INFO", "=" * 55)

    try:
        while True:
            try:
                client_socket, client_addr = server_socket.accept()
            except OSError:
                break

            # daemon=True means the thread is killed automatically when the main thread exits.
            t = threading.Thread(
                target=handler.handle_client,
                args=(client_socket, client_addr),
                daemon=True,
            )
            t.start()

            logger.log("INFO", f"New connection from {client_addr[0]}:{client_addr[1]} "
                                f"(active threads: {threading.active_count() - 1})")

    except KeyboardInterrupt:
        logger.log("INFO", "Shutting down proxy server (Ctrl+C received).")
    finally:
        server_socket.close()
        logger.log("INFO", "Proxy server stopped.")


if __name__ == '__main__':
    main()