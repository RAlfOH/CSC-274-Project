# Per-client connection handler.
# handle_client() is called in its own thread for every accepted connection, parsing the request, checking the blacklist and cache, forwarding to the origin if needed, and sending the response back to the client.

import socket
import ssl
import select
import threading
import datetime

import config
import logger
import filter as flt
from cache import ProxyCache

_cache: ProxyCache | None = None


def set_cache(cache: ProxyCache):
    # Injects the shared cache instance created in proxy.py so all handler threads use the same object.
    global _cache
    _cache = cache


def handle_client(client_socket: socket.socket, client_addr: tuple):
    client_ip   = client_addr[0]
    client_port = client_addr[1]

    try:
        client_socket.settimeout(config.SERVER_TIMEOUT)

        # Read the raw bytes from the client until we have the complete request headers.
        raw_request = _recv_request(client_socket)
        if not raw_request:
            return

        # Pull out the method, host, port and path we need to route the request.
        method, url, host, port, path, headers = _parse_request(raw_request)
        if not method:
            _send_error(client_socket, 400, "Bad Request", "Could not parse HTTP request.")
            return

        logger.log_request(client_ip, client_port, method, url)

        # Reject the request immediately if the host or client IP is blacklisted.
        blocked, reason = flt.is_blocked(host, client_ip)
        if blocked:
            logger.log_blocked(client_ip, reason)
            client_socket.sendall(config.BLOCK_MESSAGE.encode())
            return

        # HTTPS tunnelling is handled separately since we never see the inner request.
        if method == 'CONNECT':
            _handle_connect(client_socket, client_ip, client_port, host, port)
            return

        # Check the cache before making any network call; only GET responses are cached.
        cache_key = f"{method} {url}"
        if method == 'GET' and _cache is not None:
            cached = _cache.get(cache_key)
            if cached:
                logger.log_cache_hit(url)
                client_socket.sendall(cached)
                logger.log_sent(client_ip, client_port)
                return
            logger.log_cache_miss(url)

        logger.log_forwarded(url)

        # Rebuild the request so it is suitable for the origin server.
        forward_request = _build_forward_request(method, path, host, port, raw_request)

        try:
            origin_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            origin_socket.settimeout(config.SERVER_TIMEOUT)
            origin_socket.connect((host, port))
        except (socket.gaierror, ConnectionRefusedError, OSError) as e:
            logger.log_error(f"connect to {host}:{port}", e)
            _send_error(client_socket, 502, "Bad Gateway",
                        f"Could not connect to {host}:{port} -- {e}")
            return

        origin_socket.sendall(forward_request)

        # Read the full response before closing the origin socket.
        response = _recv_full_response(origin_socket)
        origin_socket.close()

        if not response:
            _send_error(client_socket, 502, "Bad Gateway",
                        "Empty response from origin server.")
            return

        status_line = response.split(b'\r\n', 1)[0].decode('utf-8', errors='replace')
        logger.log_response(client_ip, client_port, status_line)

        # Store the response in the cache, using the TTL from response headers if available.
        if method == 'GET' and _cache is not None and _is_cacheable(response):
            ttl = ProxyCache.parse_ttl_from_headers(response)
            if ttl is None:
                ttl = config.CACHE_TTL
            if ttl > 0:
                _cache.set(cache_key, response, ttl)

        client_socket.sendall(response)
        logger.log_sent(client_ip, client_port)

    except socket.timeout:
        logger.log("WARN", f"Timeout for client {client_ip}:{client_port}")
    except BrokenPipeError:
        pass
    except Exception as e:
        logger.log_error(f"handle_client {client_ip}:{client_port}", e)
    finally:
        try:
            client_socket.close()
        except Exception:
            pass


def _handle_connect(client_socket: socket.socket,
                    client_ip: str, client_port: int,
                    host: str, port: int):
    # Opens a TCP tunnel to the target and pipes raw bytes in both directions without decrypting.
    try:
        origin_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        origin_socket.settimeout(config.SERVER_TIMEOUT)
        origin_socket.connect((host, port))
    except Exception as e:
        logger.log_error(f"CONNECT to {host}:{port}", e)
        _send_error(client_socket, 502, "Bad Gateway",
                    f"Could not open CONNECT tunnel to {host}:{port}")
        return

    logger.log("INFO", f"CONNECT tunnel opened {client_ip}:{client_port} to {host}:{port}")

    client_socket.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

    _tunnel(client_socket, origin_socket)

    origin_socket.close()
    logger.log("INFO", f"CONNECT tunnel closed {client_ip}:{client_port} to {host}:{port}")


def _tunnel(sock_a: socket.socket, sock_b: socket.socket):
    # Uses select() to pipe bytes between two sockets without blocking on either side.
    sockets = [sock_a, sock_b]
    while True:
        try:
            readable, _, exceptional = select.select(sockets, [], sockets, 5)
        except Exception:
            break

        if exceptional:
            break

        for s in readable:
            other = sock_b if s is sock_a else sock_a
            try:
                data = s.recv(config.BUFFER_SIZE)
                if not data:
                    return
                other.sendall(data)
            except Exception:
                return


def _recv_request(sock: socket.socket) -> bytes:
    # Reads the incoming request until the full header section has arrived.
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = sock.recv(config.BUFFER_SIZE)
        if not chunk:
            break
        data += chunk
        if len(data) > 65536:
            break
    return data


def _parse_request(raw: bytes) -> tuple:
    # Extracts method, URL, host, port, path and header lines from the raw request bytes.
    try:
        header_part = raw.split(b'\r\n\r\n', 1)[0].decode('utf-8', errors='replace')
        lines = header_part.splitlines()

        if not lines:
            return None, None, None, None, None, []

        parts = lines[0].split(' ', 2)
        if len(parts) < 2:
            return None, None, None, None, None, []

        method = parts[0].upper()
        url    = parts[1]

        valid_methods = {'GET','POST','PUT','DELETE','HEAD','OPTIONS','PATCH','CONNECT','TRACE'}
        if method not in valid_methods:
            return None, None, None, None, None, []

        header_lines = lines[1:]
        headers = {}
        for line in header_lines:
            if ':' in line:
                k, v = line.split(':', 1)
                headers[k.strip().lower()] = v.strip()

        if method == 'CONNECT':
            host_port = url
            if ':' in host_port:
                host, port_str = host_port.rsplit(':', 1)
                port = int(port_str)
            else:
                host = host_port
                port = 443
            return method, url, host, port, '/', header_lines

        if url.startswith('http://') or url.startswith('https://'):
            scheme_removed = url.split('://', 1)[1]
            if '/' in scheme_removed:
                host_part, path = scheme_removed.split('/', 1)
                path = '/' + path
            else:
                host_part = scheme_removed
                path = '/'

            if ':' in host_part:
                host, port_str = host_part.rsplit(':', 1)
                port = int(port_str)
            else:
                host = host_part
                port = 80

        else:
            # Fall back to the Host header for relative URLs.
            path = url
            host_header = headers.get('host', '')
            if ':' in host_header:
                host, port_str = host_header.rsplit(':', 1)
                port = int(port_str)
            else:
                host = host_header
                port = 80

        return method, url, host, port, path, header_lines

    except Exception as e:
        logger.log_error("_parse_request", e)
        return None, None, None, None, None, []


def _build_forward_request(method: str, path: str, host: str, port: int,
                            raw: bytes) -> bytes:
    # Rewrites the request line to use a path-only form and removes proxy-specific headers.
    try:
        header_part, body = (raw.split(b'\r\n\r\n', 1) + [b''])[:2]
        lines = header_part.decode('utf-8', errors='replace').splitlines()

        request_line = f"{method} {path} HTTP/1.1"
        new_lines = [request_line]

        has_host = False
        for line in lines[1:]:
            lower = line.lower()
            if lower.startswith('proxy-connection:'):
                continue
            if lower.startswith('host:'):
                if port == 80:
                    new_lines.append(f'Host: {host}')
                else:
                    new_lines.append(f'Host: {host}:{port}')
                has_host = True
                continue
            new_lines.append(line)

        if not has_host:
            if port == 80:
                new_lines.append(f'Host: {host}')
            else:
                new_lines.append(f'Host: {host}:{port}')

        # Force Connection: close so we know when the response ends.
        new_lines.append('Connection: close')

        rebuilt = '\r\n'.join(new_lines) + '\r\n\r\n'
        return rebuilt.encode('utf-8') + body

    except Exception as e:
        logger.log_error("_build_forward_request", e)
        return raw


def _recv_full_response(sock: socket.socket) -> bytes:
    # Reads until the server closes the connection.
    response = b''
    try:
        while True:
            chunk = sock.recv(config.BUFFER_SIZE)
            if not chunk:
                break
            response += chunk
    except socket.timeout:
        pass
    except Exception as e:
        logger.log_error("_recv_full_response", e)
    return response


def _is_cacheable(response: bytes) -> bool:
    # Only 200 OK responses are stored in the cache.
    try:
        status_line = response.split(b'\r\n', 1)[0].decode('utf-8', errors='replace')
        return '200' in status_line
    except Exception:
        return False


def _send_error(sock: socket.socket, code: int, phrase: str, detail: str):
    # Sends a minimal HTML error response to the client and silently ignores any write failure.
    body = f"<html><body><h1>{code} {phrase}</h1><p>{detail}</p></body></html>"
    response = (
        f"HTTP/1.1 {code} {phrase}\r\n"
        f"Content-Type: text/html\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
        f"{body}"
    )
    try:
        sock.sendall(response.encode('utf-8'))
    except Exception:
        pass