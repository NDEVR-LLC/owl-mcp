"""Gateway subset of the OWL client. Only explicit request credentials are used."""
import hashlib
import hmac
import http.client
import json
import secrets
import select
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import NoReturn


try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
    from cryptography.hazmat.primitives.ciphers import (
        Cipher as _Cipher,
        algorithms as _cipher_algorithms,
        modes as _cipher_modes,
    )
except ImportError:  # The CLI remains stdlib-only on minimal deployments; large media uses this fast path.
    _AESGCM = None
    _Cipher = None
    _cipher_algorithms = None
    _cipher_modes = None


def die(msg, code=1) -> NoReturn:
    print("error: " + str(msg), file=sys.stderr)
    sys.exit(code)


def secure_base(base):
    """Credentials only travel over TLS; plain http is for a server on this machine."""
    parts = urllib.parse.urlsplit(base)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1", "::1")):
        die(f"refusing {base}: use https:// (plain http is allowed only for localhost)")
    return base


def _gf_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r


def _build_tables():
    inv = [0] * 256
    for i in range(1, 256):
        for j in range(1, 256):
            if _gf_mul(i, j) == 1:
                inv[i] = j
                break
    sbox, inv_sbox = [0] * 256, [0] * 256
    for i in range(256):
        b = inv[i]
        x = b
        for _ in range(4):
            b = ((b << 1) | (b >> 7)) & 0xFF
            x ^= b
        sbox[i] = x ^ 0x63
    for i, s in enumerate(sbox):
        inv_sbox[s] = i
    return sbox, inv_sbox


_SBOX, _INV_SBOX = _build_tables()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D]


def _key_expand(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[b] for b in t]
            t[0] ^= _RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return [sum((w[4 * r + c] for c in range(4)), []) for r in range(nr + 1)], nr


def _aes_encrypt_block(rk, nr, block):
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for rnd in range(1, nr + 1):
        s = [_SBOX[b] for b in s]
        # ShiftRows on column-major state (s[c*4+r])
        s = [s[(((i // 4) + (i % 4)) % 4) * 4 + (i % 4)] for i in range(16)]
        if rnd != nr:
            t = []
            for c in range(4):
                a = s[c * 4:c * 4 + 4]
                t += [
                    _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3],
                    a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3],
                    a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3),
                    _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2),
                ]
            s = t
        s = [s[i] ^ rk[rnd][i] for i in range(16)]
    return bytes(s)


def _aes_decrypt_block(rk, nr, block):
    s = [block[i] ^ rk[nr][i] for i in range(16)]
    for rnd in range(nr - 1, -1, -1):
        # InvShiftRows then InvSubBytes
        s = [s[(((i // 4) - (i % 4)) % 4) * 4 + (i % 4)] for i in range(16)]
        s = [_INV_SBOX[b] for b in s]
        s = [s[i] ^ rk[rnd][i] for i in range(16)]
        if rnd != 0:
            t = []
            for c in range(4):
                a = s[c * 4:c * 4 + 4]
                t += [
                    _gf_mul(a[0], 14) ^ _gf_mul(a[1], 11) ^ _gf_mul(a[2], 13) ^ _gf_mul(a[3], 9),
                    _gf_mul(a[0], 9) ^ _gf_mul(a[1], 14) ^ _gf_mul(a[2], 11) ^ _gf_mul(a[3], 13),
                    _gf_mul(a[0], 13) ^ _gf_mul(a[1], 9) ^ _gf_mul(a[2], 14) ^ _gf_mul(a[3], 11),
                    _gf_mul(a[0], 11) ^ _gf_mul(a[1], 13) ^ _gf_mul(a[2], 9) ^ _gf_mul(a[3], 14),
                ]
            s = t
    return bytes(s)


class AES:
    def __init__(self, key):
        self.rk, self.nr = _key_expand(key)

    def encrypt_block(self, b):
        return _aes_encrypt_block(self.rk, self.nr, b)

    def decrypt_block(self, b):
        return _aes_decrypt_block(self.rk, self.nr, b)


_GCM_ONESHOT_MAX = (1 << 31) - 1
_GCM_CHUNK = 64 * 1024 * 1024


def _gcm_encrypt_streamed(key, iv12, plaintext, aad):
    assert _Cipher is not None and _cipher_algorithms is not None and _cipher_modes is not None
    enc = _Cipher(_cipher_algorithms.AES(key), _cipher_modes.GCM(iv12)).encryptor()
    if aad:
        enc.authenticate_additional_data(aad)
    out = bytearray()
    for off in range(0, len(plaintext), _GCM_CHUNK):
        out += enc.update(plaintext[off:off + _GCM_CHUNK])
    enc.finalize()
    return bytes(out) + enc.tag


def _gcm_decrypt_streamed(key, iv12, ct, tag, aad):
    assert _Cipher is not None and _cipher_algorithms is not None and _cipher_modes is not None
    dec = _Cipher(_cipher_algorithms.AES(key), _cipher_modes.GCM(iv12, tag)).decryptor()
    if aad:
        dec.authenticate_additional_data(aad)
    out = bytearray()
    for off in range(0, len(ct), _GCM_CHUNK):
        out += dec.update(ct[off:off + _GCM_CHUNK])
    dec.finalize()  # InvalidTag here — the caller maps it to the canonical ValueError
    return bytes(out)


def _ghash(h_int, data):
    y = 0
    for i in range(0, len(data), 16):
        blk = int.from_bytes(data[i:i + 16].ljust(16, b"\0"), "big")
        y ^= blk
        # GF(2^128) multiply y * h (NIST SP 800-38D bit order)
        z, v = 0, y
        for bit in range(127, -1, -1):
            if (h_int >> bit) & 1:
                z ^= v
            v = (v >> 1) ^ (0xE1 << 120) if v & 1 else v >> 1
        y = z
    return y


def aes_gcm_decrypt(key, iv12, ct, tag, aad=b""):
    if _AESGCM is not None:
        try:
            if _Cipher is not None and len(ct) + len(tag) > _GCM_ONESHOT_MAX:
                return _gcm_decrypt_streamed(bytes(key), bytes(iv12), bytes(ct), bytes(tag), bytes(aad))
            return _AESGCM(bytes(key)).decrypt(bytes(iv12), bytes(ct) + bytes(tag), bytes(aad))
        except Exception as error:
            raise ValueError("GCM tag mismatch") from error
    a = AES(key)
    h = int.from_bytes(a.encrypt_block(b"\0" * 16), "big")
    j0 = iv12 + b"\0\0\0\1"
    # CTR keystream starting at inc32(J0)
    out = b""
    ctr = int.from_bytes(j0[12:], "big")
    for i in range(0, len(ct), 16):
        ctr = (ctr + 1) & 0xFFFFFFFF
        ks = a.encrypt_block(j0[:12] + ctr.to_bytes(4, "big"))
        chunk = ct[i:i + 16]
        out += bytes(x ^ y for x, y in zip(chunk, ks))
    aad = bytes(aad)
    lens = (len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    auth = aad + (b"\0" * ((16 - len(aad) % 16) % 16)) + ct + (b"\0" * ((16 - len(ct) % 16) % 16)) + lens
    s = _ghash(h, auth)
    expect = bytes(x ^ y for x, y in zip(s.to_bytes(16, "big"), a.encrypt_block(j0)))
    if not hmac.compare_digest(expect, tag):
        raise ValueError("GCM tag mismatch")
    return out


def aes_gcm_encrypt(key, iv12, plaintext, aad=b""):
    """Returns ct‖tag (canonical GCM layout tail). Pure-python counterpart of aes_gcm_decrypt."""
    if _AESGCM is not None:
        if _Cipher is not None and len(plaintext) > _GCM_ONESHOT_MAX:
            return _gcm_encrypt_streamed(bytes(key), bytes(iv12), bytes(plaintext), bytes(aad))
        return _AESGCM(bytes(key)).encrypt(bytes(iv12), bytes(plaintext), bytes(aad))
    a = AES(key)
    h = int.from_bytes(a.encrypt_block(b"\0" * 16), "big")
    j0 = iv12 + b"\0\0\0\1"
    out = b""
    ctr = int.from_bytes(j0[12:], "big")
    for i in range(0, len(plaintext), 16):
        ctr = (ctr + 1) & 0xFFFFFFFF
        ks = a.encrypt_block(j0[:12] + ctr.to_bytes(4, "big"))
        out += bytes(x ^ y for x, y in zip(plaintext[i:i + 16], ks))
    aad = bytes(aad)
    lens = (len(aad) * 8).to_bytes(8, "big") + (len(out) * 8).to_bytes(8, "big")
    auth = aad + (b"\0" * ((16 - len(aad) % 16) % 16)) + out + (b"\0" * ((16 - len(out) % 16) % 16)) + lens
    s = _ghash(h, auth)
    tag = bytes(x ^ y for x, y in zip(s.to_bytes(16, "big"), a.encrypt_block(j0)))
    return out + tag


def hkdf_sha256(ikm, info, length):
    # Matches WebCrypto with salt = empty Uint8Array (HMAC with a zero-length key).
    prk = hmac.new(b"", ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


WRAP_READER_HEADER = "X-OWL-Wrap-Reader"
WRAP_READER_VERSION = "3"               # hybrid wraps/envelopes/archives plus purpose-bound product contexts
RETRY_STATUSES = (429, 502, 503, 504)   # the server rate-limits with 503 under load
# A 429/503 is the server declining the request; a 502/504 may arrive after the backend did the work.
UNPROCESSED_STATUSES = (429, 503)
IDEMPOTENT_METHODS = ("GET", "HEAD")
RETRY_DELAYS = (2, 5, 10)


def _storage_temporarily_unavailable(status, headers, raw):
    """True only for the canonical payload-tier outage response; retrying it amplifies an outage."""
    if status != 503:
        return False
    if headers and headers.get("X-OWL-Error-Code", "") == "storage_temporarily_unavailable":
        return True
    try:
        return json.loads(raw.decode("utf-8", "replace")).get("code") == "storage_temporarily_unavailable"
    except (AttributeError, TypeError, ValueError):
        return False


def _read_bounded_response(response, limit):
    """Limit diagnostic downloads even when a server ignores the requested Range."""
    if limit is None:
        return response.read()
    if limit < 0:
        raise ValueError("response limit must be nonnegative")
    body = response.read(limit + 1)
    if len(body) > limit:
        raise ValueError("HTTP response exceeds requested byte limit")
    return body


class _ConnectRetryHTTPSConnection(http.client.HTTPSConnection):
    """Retry only while establishing HTTPS, before http.client sends the request headers or body."""

    def connect(self):
        read_timeout = self.timeout
        deadline = time.monotonic() + read_timeout
        try:
            for attempt in range(1, 4):
                self.timeout = min(8, max(0.001, deadline - time.monotonic()))
                try:
                    super().connect()
                except (TimeoutError, ConnectionResetError) as exc:
                    phase = "tcp_connect" if self.sock is None else "proxy_or_tls"
                    if self.sock is not None:
                        self.sock.close()
                        self.sock = None
                    retry = attempt < 3 and time.monotonic() < deadline
                    print(f"connect: phase={phase} attempt={attempt} error={type(exc).__name__} "
                          f"retry={int(retry)} request_sent=0", file=sys.stderr, flush=True)
                    if not retry:
                        exc.owl_phase = phase
                        raise
                else:
                    self.sock.settimeout(read_timeout)
                    return
        finally:
            self.timeout = read_timeout


class _ConnectRetryHandler(urllib.request.HTTPSHandler):
    """At most one direct evaluation connection per worker. Keep urllib's normal proxy handling."""

    def __init__(self, local):
        super().__init__()
        self.local = local

    def https_open(self, req):
        if req.has_proxy() or req._tunnel_host or req.has_header("Proxy-authorization"):
            return self.do_open(_ConnectRetryHTTPSConnection, req, context=self._context)
        if not hasattr(self.local, "session"):
            self.local.session = _EvalSession()
        return self.local.session.open(req, self._context)


class _EvalSession:
    """A thread-local session. Only a fully consumed, recently used TLS connection may be reused."""
    connection = None
    last_used = 0.0

    def close(self):
        conn, self.connection = self.connection, None
        if conn is not None:
            conn.close()

    def __del__(self):
        self.close()

    def reusable(self, host):
        conn = self.connection
        if conn is None or self.host != host or not conn.sock or time.monotonic() - self.last_used > 10:
            return False
        # Data or EOF between replies means the connection may already have been closed.
        try:
            return not conn.sock.pending() and not select.select([conn.sock], [], [], 0)[0]
        except (OSError, ValueError):
            return False

    def open(self, req, context):
        reuse = self.reusable(req.host)
        if not reuse:
            self.close()
            self.host = req.host
            self.connection = _ConnectRetryHTTPSConnection(req.host, timeout=req.timeout, context=context)
        conn = self.connection
        phase = "connect"
        trace_id = req.get_header("X-owl-request-id")
        try:
            if reuse:
                conn.timeout = req.timeout
                conn.sock.settimeout(req.timeout)
            else:
                conn.connect()
            if trace_id:
                print(f"trace: id={trace_id} https={'reused' if reuse else 'new'}", file=sys.stderr, flush=True)
            phase = "send"
            conn.request(req.get_method(), req.selector, req.data, dict(req.header_items()))
            phase = "response_headers"
            response = conn.getresponse()
            response.url, response.msg = req.full_url, response.reason
            return response
        except Exception as error:
            self.close()
            if isinstance(error, (OSError, http.client.HTTPException)):
                error.owl_phase = "dns" if isinstance(error, socket.gaierror) else getattr(error, "owl_phase", phase)
            raise


class Api:
    def __init__(self, base):
        self.base = secure_base(base.rstrip("/"))
        self.cfg = {}
        self.trace = False
        self._eval = threading.local()

    def _exchange(self, req, timeout, max_response_bytes, attempt, *, retry_connect=False):
        # Opt-in IDs activate the server's existing stage trace. Never log credentials, URLs
        # (which can contain share secrets), bodies, or error text in these diagnostic records.
        trace_id = secrets.token_hex(16) if getattr(self, "trace", False) else None
        started = time.monotonic()
        if trace_id:
            req.add_header("X-OWL-Request-ID", trace_id)
            print(f"trace: id={trace_id} attempt={attempt} method={req.get_method()} started",
                  file=sys.stderr, flush=True)
        try:
            open_request = urllib.request.urlopen
            if retry_connect:
                if not hasattr(self._eval, "opener"):
                    self._eval.opener = urllib.request.build_opener(_ConnectRetryHandler(self._eval))
                open_request = self._eval.opener.open
            with open_request(req, timeout=timeout) as response:
                result = response.status, dict(response.headers), _read_bounded_response(response, max_response_bytes)
            if retry_connect and hasattr(self._eval, "session"):
                self._eval.session.last_used = time.monotonic()
        except Exception as error:
            # HTTPError still owns the unread response. Closing its connection here loses
            # gateway error details, including the evaluation's token and stop diagnostics.
            if retry_connect and hasattr(self._eval, "session") and not isinstance(error, urllib.error.HTTPError):
                self._eval.session.close()
                if isinstance(error, (OSError, http.client.HTTPException)):
                    error.owl_phase = getattr(error, "owl_phase", "response_body")
                    if trace_id:
                        error.owl_trace_id = trace_id
            if trace_id:
                outcome = f"status={error.code}" if isinstance(error, urllib.error.HTTPError) else f"error={type(error).__name__}"
                if hasattr(error, "owl_phase"):
                    outcome += f" phase={error.owl_phase}"
                print(f"trace: id={trace_id} {outcome} elapsed_ms={(time.monotonic() - started) * 1000:.1f}",
                      file=sys.stderr, flush=True)
            raise
        if trace_id:
            print(f"trace: id={trace_id} status={result[0]} elapsed_ms={(time.monotonic() - started) * 1000:.1f}",
                  file=sys.stderr, flush=True)
        return result

    def _request(self, method, path, data, headers, timeout=120, retries=None, max_response_bytes=None, *, retry_connect=False):
        """One HTTP exchange with transparent backoff on transient failures. A request the server may
        already have processed is resent only when it is idempotent: GET/HEAD, or retries=True from a
        caller whose request is safe to repeat. Any other request is resent only when it provably never
        ran (connection refused, unresolvable host, 429/503). retries=False never resends (e.g. billed
        AI completions). Returns (status, response_headers, raw_body_bytes)."""
        url = self.base + path
        # Reader capability (pq-hybrid-key-wrap.md Phase 3 spec §5): this client opens hybrid 0x02 wraps,
        # OWPK v3/v4, OWRK v2 and archive v3. Sent on every request; the server records it from GET /auth/me (§5a).
        headers = {**headers, WRAP_READER_HEADER: WRAP_READER_VERSION}
        replayable = method in IDEMPOTENT_METHODS if retries is None else retries
        delays = RETRY_DELAYS if retries is not False else ()
        for attempt in range(len(delays) + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                return self._exchange(req, timeout, max_response_bytes, attempt + 1, retry_connect=retry_connect)
            except urllib.error.HTTPError as e:
                error_limit = None if max_response_bytes is None else max(4096, max_response_bytes)
                try:
                    with e:
                        raw = _read_bounded_response(e, error_limit)
                finally:
                    if retry_connect and hasattr(self._eval, "session"):
                        self._eval.session.close()
                response_headers = dict(e.headers or {})
                if (e.code in RETRY_STATUSES and (replayable or e.code in UNPROCESSED_STATUSES)
                        and attempt < len(delays) and not _storage_temporarily_unavailable(e.code, response_headers, raw)):
                    print(f"note: HTTP {e.code} on {path} — retrying in {delays[attempt]}s…", file=sys.stderr)
                    time.sleep(delays[attempt])
                    continue
                return e.code, response_headers, raw
            except (urllib.error.URLError, TimeoutError) as e:
                never_sent = isinstance(getattr(e, "reason", None), (ConnectionRefusedError, socket.gaierror))
                if attempt < len(delays) and (replayable or never_sent):
                    print(f"note: {e} on {path} — retrying in {delays[attempt]}s…", file=sys.stderr)
                    time.sleep(delays[attempt])
                    continue
                raise
        # Unreachable: `continue` only fires while attempt < len(delays), so the last iteration
        # always returns or raises. Stated so callers unpacking the 3-tuple can never see None.
        raise RuntimeError(f"retry loop exited without a result for {method} {path}")

    def call(self, method, path, body=None, auth=True, timeout=120, retries=None, max_response_bytes=None, extra_headers=None, *, json_ascii=True, retry_connect=False):
        headers = {"Content-Type": "application/json"}
        if auth and self.cfg.get("token"):
            headers["Authorization"] = "Bearer " + self.cfg["token"]
        if extra_headers:
            headers.update(extra_headers)
        data = json.dumps(body, ensure_ascii=json_ascii).encode() if body is not None else None
        options = {} if max_response_bytes is None else {"max_response_bytes": max_response_bytes}
        if retry_connect:
            options["retry_connect"] = True
        status, _, raw = self._request(method, path, data, headers, timeout=timeout, retries=retries, **options)
        try:
            payload = json.loads(raw.decode() or "{}")
        except Exception:
            payload = {}
        return status, payload

    def raw(self, method, path, body=None, auth=True, extra_headers=None, max_response_bytes=None):
        """Binary exchange: returns (status, headers, bytes). body is JSON if given.
        ``extra_headers`` supports Range diagnostics; ``max_response_bytes`` caps successful bodies.
        Error bodies allow at least 4 KiB so small ranges retain normal auth refresh/retry behavior."""
        headers = {"Content-Type": "application/json"} if body is not None else {}
        headers.update(extra_headers or {})
        if auth and self.cfg.get("token"):
            headers["Authorization"] = "Bearer " + self.cfg["token"]
        data = json.dumps(body).encode() if body is not None else None
        options = {} if max_response_bytes is None else {"max_response_bytes": max_response_bytes}
        result = self._request(method, path, data, headers, **options)
        return result

    def ok(self, method, path, body=None, **kwargs):
        status, payload = self.call(method, path, body, **kwargs)
        if status >= 400:
            die(f"{method} {path} -> HTTP {status}: {payload.get('error') or payload}")
        return payload
