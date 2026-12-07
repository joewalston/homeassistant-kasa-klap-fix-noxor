"""Offline fake Kasa/TP-Link devices for the e2e test.

The fakes speak just enough of the real wire protocols for a patched client
to complete a login and one query, so the e2e never touches a real device:

* ``FakeKlap``  -- the KLAP protocol (v1 or v2 hashes). Handshake 1/2 and the
  AES-CBC ``/app/request`` session, plus an optional unauthenticated XOR
  listener on port 9999.
* ``FakeTpap``  -- the TPAP protocol: ``discover`` + SPAKE2+ (pake_register,
  pake_share) and the AES-CCM ``/stok=.../ds`` session. The SPAKE2+ suite
  constants and the session KDF are imported from the repo's vendored
  ``tpap`` package so the fake matches the client under test exactly.

Both fakes bind 127.0.0.1 on ephemeral ports and count every step they see.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import importlib.util
import secrets
import shutil
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any

from aiohttp import web

# ---------------------------------------------------------------------------
# KLAP (v1 / v2)

# The formulas, fixed by the real devices (and by kasa's KlapTransport /
# KlapTransportV2, whose static methods this mirrors):
#   v1 auth  = md5(md5(user) + md5(pass))
#   v2 auth  = sha256(sha1(user) + sha1(pass))
#   v1 hs1 reply hash = sha256(local | auth)
#   v2 hs1 reply hash = sha256(local | remote | auth)
#   v1 hs2          = sha256(remote | auth)
#   v2 hs2          = sha256(remote | local | auth)
# Session (KlapEncryptionSession): key = sha256("lsk" L R A)[:16],
#   iv  = sha256("iv" L R A)[:12] + seq(4, big, signed), sig = sha256("ldk" L R A)[:28]
#   wire = sha256(sig | seq4 | ciphertext) | ciphertext  (AES-128-CBC, PKCS7)


def _md5(b: bytes) -> bytes:
    return hashlib.md5(b).digest()  # noqa: S324


def _sha1(b: bytes) -> bytes:
    return hashlib.sha1(b).digest()  # noqa: S324


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def klap_auth_hash(username: str, password: str, v2: bool) -> bytes:
    if v2:
        return _sha256(_sha1(username.encode()) + _sha1(password.encode()))
    return _md5(_md5(username.encode()) + _md5(password.encode()))


def klap_hs1_hash(v2: bool, local: bytes, remote: bytes, auth: bytes) -> bytes:
    if v2:
        return _sha256(local + remote + auth)
    return _sha256(local + auth)


def klap_hs2_hash(v2: bool, local: bytes, remote: bytes, auth: bytes) -> bytes:
    if v2:
        return _sha256(remote + local + auth)
    return _sha256(remote + auth)


class KlapSession:
    """Server-side mirror of kasa's KlapEncryptionSession."""

    def __init__(self, local: bytes, remote: bytes, auth: bytes) -> None:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding

        self._aes = algorithms.AES(
            _sha256(b"lsk" + local + remote + auth)[:16]
        )
        full = _sha256(b"iv" + local + remote + auth)
        self._iv = full[:12]
        self._seq = int.from_bytes(full[-4:], "big", signed=True)
        self._sig = _sha256(b"ldk" + local + remote + auth)[:28]
        self._pad_cls = padding

        self._Cipher = Cipher
        self._algorithms = algorithms
        self._modes = modes

    def _generate_cipher(self) -> Any:
        iv_seq = self._iv + struct.pack(">l", self._seq)
        return self._Cipher(self._aes, self._modes.CBC(iv_seq))

    def decrypt(self, wire: bytes) -> str:
        sig, ciphertext = wire[:32], wire[32:]
        expect = _sha256(self._sig + struct.pack(">l", self._seq) + ciphertext)
        if expect != sig:
            raise ValueError("klap session signature mismatch")
        decryptor = self._generate_cipher().decryptor()
        unpadder = self._pad_cls.PKCS7(128).unpadder()
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        return (unpadder.update(plaintext) + unpadder.finalize()).decode()

    def encrypt(self, msg: str) -> bytes:
        # A real device encrypts the reply with the request's sequence
        # number (the client reuses its request cipher for the reply); the
        # increment happens client-side on the next request. So no increment
        # here — `_request` already set `_seq` from the request's seq param.
        data = msg.encode()
        padder = self._pad_cls.PKCS7(128).padder()
        padded = padder.update(data) + padder.finalize()
        encryptor = self._generate_cipher().encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()
        sig = _sha256(self._sig + struct.pack(">l", self._seq) + ciphertext)
        return sig + ciphertext


class FakeKlap:
    """A KLAP v1 or v2 device with sysinfo, plus an optional XOR listener."""

    XOR_KEY = 0xAB

    def __init__(
        self,
        *,
        username: str,
        password: str,
        v2: bool = False,
        model: str = "H100",
        dev_type: str = "IOT.SMARTPLUG",
        dev_name: str = "TP-Link Smart Plug",
        mac: str = "aa:bb:cc:dd:ee:01",
        xor_port: int | None = None,
    ) -> None:
        self.username = username
        self.password = password
        self.v2 = v2
        self.model = model
        self.dev_type = dev_type
        self.dev_name = dev_name
        self.mac = mac
        self.xor_port = xor_port
        self.port = 0
        self.xor_listening_port = 0
        self.counters: dict[str, int] = {
            "hs1": 0,
            "hs2_ok": 0,
            "hs2_bad": 0,
            "request": 0,
            "xor": 0,
        }
        self._sessions: dict[str, KlapSession] = {}
        self._seeds: dict[str, tuple[bytes, bytes, bytes]] = {}
        self._runner: web.AppRunner | None = None
        self._xor_server: asyncio.Server | None = None
        self._xor_tasks: set[asyncio.Task] = set()
        self._loop = asyncio.get_running_loop()

    # -- http ---------------------------------------------------------------

    def _time(self) -> dict[str, Any]:
        # Real IOT get_time uses month/mday/min/sec (kasa's Time module reads
        # exactly those; the SMART-style day/minute/second are not what IOT
        # devices send).
        return {
            "get_time": {
                "year": 2025,
                "month": 12,
                "mday": 6,
                "hour": 12,
                "min": 0,
                "sec": 0,
                "index": 0,
                "str_time": "Fri 2025-12-06 12:00:00",
                "str_year": "2025",
            }
        }

    def _sysinfo(self) -> dict[str, Any]:
        return {
            "system": {
                "get_sysinfo": {
                    "model": self.model,
                    "type": self.dev_type,
                    "dev_name": self.dev_name,
                    "sw_ver": "1.0.14 E2E",
                    "hw_ver": "1.0",
                    "mac": self.mac,
                    "status": "idle",
                    "on": True,
                    "relay_state": True,
                    "brightness": 80,
                    "in_use": 0,
                    "current_consumption": 100,
                }
            }
        }

    async def _hs1(self, request: web.Request) -> web.Response:
        local = await request.read()
        if len(local) != 16:
            return web.Response(status=400)
        remote = secrets.token_bytes(16)
        auth = klap_auth_hash(self.username, self.password, self.v2)
        session_id = base64.b64encode(secrets.token_bytes(8)).decode()
        self._seeds[session_id] = (local, remote, auth)
        self._sessions[session_id] = KlapSession(local, remote, auth)
        self.counters["hs1"] += 1
        body = remote + klap_hs1_hash(self.v2, local, remote, auth)
        resp = web.Response(body=body)
        resp.headers["Set-Cookie"] = f"TP_SESSIONID={session_id}; path=/"
        resp.headers["Set-Cookie2"] = f"TIMEOUT=86400; path=/"
        return resp

    async def _hs2(self, request: web.Request) -> web.Response:
        local, remote, auth = self._current_seeds(request)
        payload = await request.read()
        expected = klap_hs2_hash(self.v2, local, remote, auth)
        if payload == expected:
            self.counters["hs2_ok"] += 1
            return web.Response(body=b"")
        self.counters["hs2_bad"] += 1
        return web.Response(status=401, body=b"bad")

    def _current_seeds(self, request: web.Request) -> tuple[bytes, bytes, bytes]:
        sid = request.cookies.get("TP_SESSIONID")
        if sid not in self._seeds:
            raise web.HTTPNotFound()
        return self._seeds[sid]

    async def _request(self, request: web.Request) -> web.Response:
        sid = (
            request.cookies.get("TP_SESSIONID")
            or request.cookies.get("sid")
            or request.cookies.get("sdid")
        )
        local, remote, auth = self._current_seeds(request)
        session = self._sessions.get(sid)
        if session is None:
            return web.Response(status=403)
        seq_param = request.query.get("seq")
        if seq_param is None:
            return web.Response(status=400)
        session._seq = int(seq_param)
        wire = await request.read()
        try:
            plaintext = session.decrypt(wire)
        except Exception:
            return web.Response(status=500, body=b"undecryptable")
        self.counters["request"] += 1
        import json

        reply = self._route(plaintext)
        return web.Response(
            body=session.encrypt(json.dumps(reply)),
            content_type="application/octet-stream",
        )

    def _route(self, plaintext: str) -> dict[str, Any]:
        import json

        try:
            req = json.loads(plaintext)
        except ValueError:
            return {"error_code": -4}
        reply: dict[str, Any] = {}
        if isinstance(req, dict):
            # Real devices treat a present key (even null) as "please answer".
            # Both the command form ({"module": ...}) and the batched form
            # ({"<module>": {...}}) appear on the wire.
            if req.get("module") == "system" or "get_sysinfo" in req.get("system", {}):
                reply["system"] = self._sysinfo()["system"]
            if req.get("module") == "light" or "get_light_state" in req.get("light", {}):
                reply["light_state"] = {
                    "data": {"is_on": True, "brightness": 80, "hue": 0, "saturation": 30}
                }
            if req.get("module") == "time" or "get_time" in req.get("time", {}):
                reply["time"] = self._time()
            if req.get("module") == "dimmer" or "get_dimmer_parameters" in req.get("dimmer", {}):
                reply["dimmer"] = {
                    "get_dimmer_parameters": {"data": {
                        "minThreshold": 10, "maxThreshold": 100,
                        "fadeOffTime": 500, "fadeOnTime": 500,
                        "gentleOffTime": 0, "gentleOnTime": 0,
                        "rampRate": 20,
                    }},
                    "get_default_behavior": {"data": {"mode": "always_on"}},
                }
            # Modules the fake does not model answer the way real devices do
            # when they lack the feature: an error, so python-kasa marks the
            # module unsupported instead of failing the whole update.
            for key, val in req.items():
                if key in reply or not isinstance(val, dict):
                    continue
                if any(str(k).startswith("get_") for k in val):
                    reply[key] = {"err_code": -1}
        if not reply:
            reply = {"error_code": 0}
        return reply

    # -- xor listener --------------------------------------------------------
    #
    # The legacy XOR protocol is not HTTP. The "encryption" is a rolling
    # single-byte cipher: key starts at 0xAB and each step is
    # key = key ^ byte, emitting the new key; the payload is prefixed with
    # its 4-byte big-endian length on both directions.

    XOR_KEY = 0xAB

    @staticmethod
    def _xor_encrypt(plain: bytes) -> bytes:
        import struct

        key = FakeKlap.XOR_KEY
        out = []
        for b in plain:
            key ^= b
            out.append(key)
        return struct.pack(">I", len(plain)) + bytes(out)

    @staticmethod
    def _xor_decrypt(cipher: bytes) -> bytes:
        key = FakeKlap.XOR_KEY
        out = []
        for b in cipher:
            out.append(key ^ b)
            key = b
        return bytes(out)

    async def _xor_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        import json
        import struct

        task = asyncio.current_task()
        self._xor_tasks.add(task)
        self.counters["xor"] += 1
        try:
            while True:
                head = await reader.readexactly(4)
                length = struct.unpack(">I", head)[0]
                data = await reader.readexactly(length)
                try:
                    req = json.loads(self._xor_decrypt(data).decode())
                    reply = self._route(json.dumps(req))
                except Exception:
                    continue
                writer.write(self._xor_encrypt(json.dumps(reply).encode()))
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass
        except asyncio.CancelledError:
            raise
        finally:
            self._xor_tasks.discard(task)
            writer.close()

    # -- lifecycle ------------------------------------------------------------

    def _app(self) -> web.Application:
        app = web.Application()
        app.router.add_post("/app/handshake1", self._hs1)
        app.router.add_post("/app/handshake2", self._hs2)
        app.router.add_post("/app/request", self._request)
        app.router.add_get("/", lambda r: web.Response(text="klap"))
        return app

    async def start(self) -> None:
        app = self._app()
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        self.port = self._site_port(site)
        if self.xor_port is not None:
            # The component fallback probes the legacy XOR port hard-coded
            # (9999 in kasa_klap_fix), so the fake listens exactly where it
            # was told — no re-derivation, no silent fallback.
            server = await asyncio.start_server(
                self._xor_client, "127.0.0.1", self.xor_port
            )
            self._xor_server = server
            self.xor_listening_port = int(server.sockets[0].getsockname()[1])

    @staticmethod
    def _site_port(site: web.TCPSite) -> int:
        for sock in site._server.sockets:  # noqa: SLF001
            return int(sock.getsockname()[1])
        raise RuntimeError("no bound socket")

    async def stop(self) -> None:
        for runner in (self._runner,):
            if runner is not None:
                await runner.cleanup()
        if self._xor_server is not None:
            # kasa keeps the XOR connection open after a successful query,
            # so wait_closed() would block on the idle handler; cancel the
            # handlers first, then close.
            for task in self._xor_tasks:
                task.cancel()
            self._xor_tasks.clear()
            self._xor_server.close()
            await self._xor_server.wait_closed()
            self._xor_server = None


# ---------------------------------------------------------------------------
# TPAP

class TpapSession:
    """Server-side mirror of the vendored TpapEncryptionSession (aes_128_ccm)."""

    TAG_LEN = 16
    NONCE_LEN = 12
    _PARAMS = (
        b"tp-kdf-salt-aes128-key",
        b"tp-kdf-info-aes128-key",
        b"tp-kdf-salt-aes128-iv",
        b"tp-kdf-info-aes128-iv",
        16,
    )

    def __init__(self, shared_key: bytes, start_seq: int = 0) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives import hashes

        key_salt, key_info, nonce_salt, nonce_info, key_len = self._PARAMS

        def hkdf(master: bytes, salt: bytes, info: bytes, length: int) -> bytes:
            return HKDF(
                algorithm=hashes.SHA256(), length=length, salt=salt, info=info
            ).derive(master)

        self._ccm_cls = AESCCM
        self._key = hkdf(shared_key, key_salt, key_info, key_len)
        self._base_nonce = hkdf(shared_key, nonce_salt, nonce_info, self.NONCE_LEN)
        self._sequence = start_seq

    @staticmethod
    def _nonce(base: bytes, seq: int) -> bytes:
        return base[:-4] + struct.pack(">I", seq)

    def encrypt(self, plaintext: bytes) -> tuple[bytes, int]:
        seq = self._sequence
        ct = self._ccm_cls(self._key, tag_length=self.TAG_LEN).encrypt(
            self._nonce(self._base_nonce, seq), plaintext, None
        )
        self._sequence = seq + 1
        return struct.pack(">I", seq) + ct, seq

    def decrypt(self, payload: bytes, seq: int) -> bytes:
        ct = self._ccm_cls(self._key, tag_length=self.TAG_LEN).decrypt(
            self._nonce(self._base_nonce, seq), payload, None
        )
        return ct


class FakeTpap:
    """A TPAP device: discover, SPAKE2+ pake_register/pake_share, /ds session."""

    def __init__(
        self,
        *,
        username: str,
        password: str,
        pake: tuple[int, ...] = (2,),
        model: str = "H100",
        dev_type: str = "IOT.SMARTPLUGSWITCH",
        mac: str = "aa:bb:cc:dd:ee:02",
        tpap_crypto: Any | None = None,
    ) -> None:
        self.username = username
        self.password = password
        self.pake = pake
        self.model = model
        self.dev_type = dev_type
        self.mac = mac
        self.crypto = tpap_crypto
        self.port = 0
        self.counters: dict[str, int] = {
            "discover": 0,
            "register": 0,
            "share_ok": 0,
            "share_reject": 0,
            "ds": 0,
            "ds_bad": 0,
        }
        self._dev_random: bytes | None = None
        self._dev_salt: bytes | None = None
        self._dev_share: bytes | None = None
        self._session: TpapSession | None = None
        self._session_id: str | None = None
        self._runner: web.AppRunner | None = None

    def _sysinfo(self) -> dict[str, Any]:
        return {
            "system": {"get_sysinfo": {
                "model": self.model,
                "type": self.dev_type,
                "sw_ver": "1.0.14 E2E",
                "hw_ver": "1.0",
                "mac": self.mac,
                "status": "idle",
                "on": True,
                "in_use": 0,
            }},
            "err_code": 0,
        }

    def _ok(self, result: dict[str, Any]) -> web.Response:
        import json

        return web.json_response({"result": result, "error_code": 0})

    def _err(self, code: int, remain: int | None = None) -> web.Response:
        import json

        result: dict[str, Any] = {}
        if remain is not None:
            result["remain_attempts"] = remain
        return web.json_response({"result": result, "error_code": code})

    async def _login_root(self, request: web.Request) -> web.Response:
        import json

        try:
            body = await request.json()
        except Exception:
            return web.json_response({"result": {}, "error_code": -4})
        params = body.get("params", {}) if isinstance(body, dict) else {}
        sub = params.get("sub_method")

        if sub == "discover":
            self.counters["discover"] += 1
            return self._ok(
                {
                    "tpap": {"pake": list(self.pake), "port": self.port, "tls": 0, "dac": 0},
                    "mac": self.mac,
                }
            )

        if sub == "pake_register":
            self.counters["register"] += 1
            return self._do_register(params)

        if sub == "pake_share":
            return self._do_share(params)

        return self._ok({})

    def _do_register(self, params: dict[str, Any]) -> web.Response:
        import base64

        if self.crypto is None:
            return self._err(-4)
        self._user_random = str(params.get("user_random") or "")
        self._dev_random = secrets.token_bytes(32)
        self._dev_salt = secrets.token_bytes(16)
        # Server SPAKE2+ state: y is the server's private scalar, and the
        # device contributes R = y*G + w_a*N where w_a is the same value the
        # client uses (both derive w_a, w_b from the same PBKDF2 of the
        # credential), so the client's R - w_a*N is y*G.
        from cryptography.hazmat.primitives.asymmetric import ec
        from ecdsa.ellipticcurve import Point

        nist = self.crypto.NIST256p
        curve_ec = ec.SECP256R1()
        order = int(nist.generator.order())
        y = secrets.randbelow(order - 1) + 1
        self._y = y
        _m_comp, n_comp, nist2, _ = self.crypto._suite_parameters(1)
        nx, ny = self.crypto._sec1_to_xy(n_comp, curve_ec)
        n_pt = Point(nist2.curve, nx, ny, order)
        # Mirror the client's arithmetic exactly: scalar mult via `*`.
        r_point = (y * nist2.generator) + (self._w_a() * n_pt)
        self._dev_share = self.crypto._xy_to_uncompressed(
            r_point.x(), r_point.y(), curve_ec
        )

        return self._ok(
            {
                "dev_random": base64.b64encode(self._dev_random).decode(),
                "dev_salt": base64.b64encode(self._dev_salt).decode(),
                "dev_share": base64.b64encode(self._dev_share).decode(),
                "cipher_suites": 1,
                "iterations": 4096,
                "encryption": "aes_128_ccm",
            }
        )

    def _w_a(self) -> int:
        from ecdsa import NIST256p

        a, _b = self.crypto._derive_ab(
            self._credentials_string().encode(), self._dev_salt or b"", 4096
        )
        return a % int(NIST256p.generator.order())

    def _credentials_string(self) -> str:
        # passcode_type userpw: build_credentials -> "username/password"
        return f"{self.username}/{self.password}"

    def _do_share(self, params: dict[str, Any]) -> web.Response:
        import base64

        import ecdsa.ellipticcurve as ecmod

        if self.crypto is None or self._dev_share is None:
            return self._err(-4)
        import hmac as _hmac

        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        l_encoded = base64.b64decode(params.get("user_share") or "")
        user_confirm = base64.b64decode(params.get("user_confirm") or "")
        try:
            order = int(self.crypto.NIST256p.generator.order())
            g = self.crypto.NIST256p.generator
            m_comp, n_comp, nist, curve_ec = self.crypto._suite_parameters(1)
            mx, my = self.crypto._sec1_to_xy(m_comp, curve_ec)
            nx, ny = self.crypto._sec1_to_xy(n_comp, curve_ec)
            m_pt = ecmod.Point(nist.curve, mx, my, order)
            n_pt = ecmod.Point(nist.curve, nx, ny, order)
            lx, ly = self.crypto._sec1_to_xy(l_encoded, curve_ec)
            l_pt = ecmod.Point(nist.curve, lx, ly, order)
            rx, ry = self.crypto._sec1_to_xy(self._dev_share, curve_ec)
            r_pt = ecmod.Point(nist.curve, rx, ry, order)

            a, b = self.crypto._derive_ab(
                self._credentials_string().encode(), self._dev_salt or b"", 4096
            )
            w_a = a % order
            w_b = b % order

            # Mirror the client: z = x*(R - w_a*N) computed as y*(L - w_a*M),
            # v = b*(R - w_a*N) = b*y*G.
            r_prime = r_pt + (-(w_a * n_pt))
            l_prime = l_pt + (-(w_a * m_pt))
            z_point = self._y * l_prime  # x*y*G
            v_point = w_b * r_prime  # b*y*G

            m_enc = self.crypto._xy_to_uncompressed(mx, my, curve_ec)
            n_enc = self.crypto._xy_to_uncompressed(nx, ny, curve_ec)
            r_enc = self.crypto._xy_to_uncompressed(rx, ry, curve_ec)
            z_enc = self.crypto._xy_to_uncompressed(
                z_point.x(), z_point.y(), curve_ec
            )
            v_enc = self.crypto._xy_to_uncompressed(
                v_point.x(), v_point.y(), curve_ec
            )
            w_enc = w_a.to_bytes((order.bit_length() + 7) // 8, "big")

            def len8(d: bytes) -> bytes:
                return len(d).to_bytes(8, "little") + d

            context = hashlib.sha256(
                b"PAKE V1"
                + base64.b64decode(getattr(self, "_user_random", "") or "")
                + (self._dev_random or b"")
            ).digest()

            transcript = (
                len8(context) + len8(b"") + len8(b"") + len8(m_enc)
                + len8(n_enc) + len8(l_encoded) + len8(r_enc) + len8(z_enc)
                + len8(v_enc) + len8(w_enc)
            )
            transcript_hash = hashlib.sha256(transcript).digest()

            def expand(label: str, length: int) -> bytes:
                return HKDF(
                    algorithm=hashes.SHA256(),
                    length=length,
                    salt=b"\x00" * 32,
                    info=label.encode(),
                ).derive(transcript_hash)

            keys = expand("ConfirmationKeys", 64)
            key_a, key_b = keys[:32], keys[32:64]

            my_confirm = _hmac.new(key_a, r_enc, hashlib.sha256).digest()
            expected_dev = _hmac.new(key_b, l_encoded, hashlib.sha256).digest()
            shared_key = expand("SharedKey", 32)

            if not _hmac.compare_digest(my_confirm, user_confirm):
                self.counters["share_reject"] += 1
                return self._err(-2203, remain=14)

            self.counters["share_ok"] += 1
            self._session = TpapSession(shared_key, 0)
            self._session_id = "e2estok"
            return self._ok(
                {
                    "dev_confirm": base64.b64encode(expected_dev).decode(),
                    "sessionId": self._session_id,
                    "start_seq": 0,
                }
            )
        except Exception:  # malformed points etc.
            self.counters["share_reject"] += 1
            return self._err(-2203, remain=14)

    async def _ds(self, request: web.Request) -> web.Response:
        if self._session is None:
            return self._err(-40401)
        payload = await request.read()
        if len(payload) < 4 + TpapSession.TAG_LEN:
            self.counters["ds_bad"] += 1
            return web.Response(status=400)
        seq = struct.unpack(">I", payload[:4])[0]
        try:
            plaintext = self._session.decrypt(payload[4:], seq)
        except Exception:
            self.counters["ds_bad"] += 1
            return web.Response(status=400)
        self.counters["ds"] += 1
        import json

        req = json.loads(plaintext.decode())
        reply = self._route(plaintext.decode())
        body, _ = self._session.encrypt(json.dumps(reply).encode())
        return web.Response(body=body, content_type="application/octet-stream")

    def _route(self, plaintext: str) -> dict[str, Any]:
        import json

        try:
            req = json.loads(plaintext)
        except ValueError:
            return {"err_code": -4}
        if isinstance(req, dict) and (
            (req.get("module") == "system" and "get_sysinfo" in req)
            or "get_sysinfo" in req.get("system", {})
        ):
            return self._sysinfo()
        return {"err_code": 0}

    async def start(self) -> None:
        app = web.Application()
        app.router.add_post("/", self._login_root)
        app.router.add_get("/", self._login_root)
        app.router.add_post(r"/stok={stok}/ds", self._ds)
        app.router.add_post(r"/app/stok={stok}/ds", self._ds)
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        self.port = FakeKlap._site_port(site)

    async def stop(self) -> None:
        if self._runner is not None:
            await self._runner.cleanup()


def load_repo_tpap_crypto(repo_root: Path) -> Any:
    """Import the repo's vendored tpap/crypto.py as a standalone module."""
    src = repo_root / "custom_components" / "kasa_klap_fix" / "tpap" / "crypto.py"
    if not src.exists():
        src = repo_root / "custom_components" / "noxor_fix" / "tpap" / "crypto.py"
    if not src.exists():
        raise FileNotFoundError(f"no vendored tpap/crypto.py in {repo_root}")
    tmp = Path(tempfile.mkdtemp(prefix="tpape2e_"))
    pkg = tmp / "tpape2e"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    shutil.copy(src, pkg / "crypto.py")
    sys.path.insert(0, str(tmp))
    try:
        spec = importlib.util.find_spec("tpape2e.crypto")
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # type: ignore[union-attr]
        return module
    finally:
        sys.path.remove(str(tmp))
