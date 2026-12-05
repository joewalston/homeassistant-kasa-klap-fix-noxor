"""Work around KLAP authentication failures on legacy Kasa devices.

Two independent fallbacks, applied to python-kasa at runtime.

1. KLAP v1 -> v2 auto-fallback
   Legacy devices that take a firmware update keep the IOT command set but move
   to KLAP v2 hashing:

       v1: md5(md5(user) + md5(pass))
       v2: sha256(sha1(user) + sha1(pass))

   They are hashed with v1 and fail with "Device response did not match our
   challenge". python-kasa PR #1731 only fixes this when the device reports
   `mgt_encrypt_schm.lv >= 2`; devices signalling with `new_klap: 1` are missed,
   because `EncryptionScheme` has no `new_klap` field and the flag is dropped
   during parsing. So we ignore the advertised flags and retry on failure.

A device that works on v1 never takes an extra round trip, which keeps this safe
on a mixed fleet.

2. TPAP fallback
   Firmware 1.4.0 for the HS200 (and other SMART.* Kasa/Tapo devices) drops
   KLAP and AES for TPAP, a SPAKE2+ login no released python-kasa speaks. The
   device then answers the KLAP handshake with a plain "200 OK" web page, or
   the AES handshake with error 1003, and Home Assistant shows it unavailable.
   When a SMART-family device fails that way we ask it whether it knows the
   TPAP login and, if it does, swap that connection onto the TPAP transport
   vendored in ./tpap from python-kasa pull request #1592.

   TPAP needs the real TP-Link account password, not the one-way hash Home
   Assistant keeps, so this only works with `username` and `password` set in
   the component's configuration (or right after a re-authentication, while
   Home Assistant still holds them in memory).

3. Device type from the device, not the family
   When Home Assistant reconnects to a saved IOT-family device over KLAP,
   python-kasa 0.10.x picks its class from the family name alone, and
   IOT.SMARTPLUGSWITCH always maps to a plain plug. It only asks the device
   what it is when the connection started on a non-KLAP transport, and the
   v2 fallback above starts on KLAP, so an HS300 strip came up as one plug
   with no outlets and HS220 / KS220 dimmers with no brightness. We ask the
   device first on every IOT connection, as later python-kasa does.
"""

from __future__ import annotations

import asyncio
import logging
import time

_LOGGER = logging.getLogger(__name__)

# python-kasa classes, resolved lazily by _load_kasa() rather than at module
# import time. Importing kasa submodules does blocking filesystem work (a
# `listdir` over site-packages), and this module is first imported on Home
# Assistant's event loop. Deferring the imports into _load_kasa() — which runs
# from an executor via apply() — keeps that work off the loop and clears HA's
# "Detected blocking call to listdir" warning.
device_factory = None
AuthenticationError = None
IotProtocol = None
KlapTransport = None
KlapTransportV2 = None
KasaException = None
ConnectionError_ = None
TimeoutError_ = None
SmartProtocol = None
AesTransport = None
Credentials = None
#: The vendored TPAP transport. Imported on first use, not in apply(): its
#: cryptography and ecdsa imports take seconds on small hardware, and apply()
#: has to finish before the tplink integration starts connecting.
TpapTransport = None
#: Set when that import failed (ecdsa missing), so it is not retried.
_TPAP_UNAVAILABLE = False


def _load_kasa() -> None:
    """Import python-kasa classes into module globals.

    Called from apply(), which runs in an executor, so the blocking import work
    stays off the event loop. python-kasa has moved these between modules across
    releases, so each is resolved from its known locations in turn.
    """
    global device_factory, AuthenticationError
    global IotProtocol, KlapTransport, KlapTransportV2
    global KasaException, ConnectionError_, TimeoutError_, SmartProtocol
    global AesTransport, Credentials, TpapTransport

    from kasa import device_factory as _device_factory
    from kasa.exceptions import AuthenticationError as _AuthenticationError

    device_factory = _device_factory
    AuthenticationError = _AuthenticationError

    for _mod in ("kasa.protocols", "kasa.iotprotocol", "kasa"):
        try:
            IotProtocol = __import__(_mod, fromlist=["IotProtocol"]).IotProtocol
            break
        except (ImportError, AttributeError):
            continue

    for _mod in ("kasa.transports", "kasa.klaptransport", "kasa"):
        try:
            _m = __import__(_mod, fromlist=["KlapTransport"])
            KlapTransport = _m.KlapTransport
            KlapTransportV2 = _m.KlapTransportV2
            break
        except (ImportError, AttributeError):
            continue

    # Everything below is only needed by the TPAP fallback. A python-kasa too
    # old to have any of it simply leaves that fallback off.
    try:
        from kasa.credentials import Credentials as _Credentials
        from kasa.exceptions import KasaException as _KasaException
        from kasa.exceptions import TimeoutError as _TimeoutError
        from kasa.exceptions import _ConnectionError
        from kasa.protocols import SmartProtocol as _SmartProtocol
        from kasa.transports import AesTransport as _AesTransport

        Credentials = _Credentials
        KasaException = _KasaException
        TimeoutError_ = _TimeoutError
        ConnectionError_ = _ConnectionError
        SmartProtocol = _SmartProtocol
        AesTransport = _AesTransport
    except Exception as err:  # noqa: BLE001 - never let this break the KLAP fixes
        SmartProtocol = None
        _LOGGER.warning(
            "kasa_klap_fix: TPAP fallback disabled, python-kasa lacks what it "
            "needs: %r",
            err,
        )


def load_tpap() -> bool:
    """Import the vendored TPAP transport. Blocking: call from an executor."""
    global TpapTransport, _TPAP_UNAVAILABLE
    if TpapTransport is not None:
        return True
    if _TPAP_UNAVAILABLE:
        return False
    try:
        from .tpap.transport import TpapTransport as _TpapTransport
    except Exception as err:  # noqa: BLE001
        _TPAP_UNAVAILABLE = True
        _LOGGER.warning(
            "kasa_klap_fix: TPAP fallback disabled, could not import it: %r", err
        )
        return False
    TpapTransport = _TpapTransport
    return True


_PATCH_FLAG = "_kasa_klap_fix_patched"


def _rehash(transport: KlapTransport) -> None:
    """Recompute cached auth hashes after the transport's class has changed."""
    if transport._credentials:
        transport._local_auth_hash = transport.generate_auth_hash(transport._credentials)
        transport._local_auth_owner = transport.generate_owner_hash(
            transport._credentials
        ).hex()
    transport._default_credentials_auth_hash = {}
    transport._blank_auth_hash = None


def _patch_handshake() -> None:
    original = KlapTransport.perform_handshake1

    async def perform_handshake1(self):  # type: ignore[no-untyped-def]
        try:
            return await original(self)
        except AuthenticationError:
            # Already v2: credentials really are wrong, or this device uses a
            # derivation nobody has worked out (python-kasa #1752 / #1754).
            if isinstance(self, KlapTransportV2):
                raise
            _LOGGER.debug("KLAP v1 failed for %s, retrying with v2", self._host)
            self.__class__ = KlapTransportV2
            _rehash(self)
            try:
                result = await original(self)
            except AuthenticationError:
                self.__class__ = KlapTransport  # put it back
                _rehash(self)
                _LOGGER.warning(
                    "%s failed KLAP v1 and v2 authentication; the legacy "
                    "unauthenticated protocol is not supported in this fork, "
                    "so it will not connect unless a supported protocol works.",
                    self._host,
                )
                raise
            _LOGGER.warning(
                "Device %s authenticated with KLAP v2 hashes despite being an "
                "IOT-family device; using KlapTransportV2 from now on.",
                self._host,
            )
            return result

    KlapTransport.perform_handshake1 = perform_handshake1  # type: ignore[method-assign]


#: TP-Link account used for TPAP logins when Home Assistant has only a hash.
TPAP_CREDENTIALS = None

#: host -> time.monotonic() before which TPAP is not attempted again.
_TPAP_BACKOFF: dict[str, float] = {}
#: The device answered but offered no TPAP login: it is failing for some
#: other reason, so do not probe it on every poll.
_TPAP_PROBE_BACKOFF = 600.0
#: The device refused the password or is locked. Every refused pake_share
#: counts toward the device's lockout, so wait a long time before another.
_TPAP_AUTH_BACKOFF = 6 * 3600.0
_TPAP_WARNED: set[str] = set()
#: Hosts for which we have already warned that no supported protocol works.
_TPAP_FAIL_WARNED: set[str] = set()
#: Hosts currently on the TPAP transport, for diagnostics.
TPAP_HOSTS: set[str] = set()


def _tpap_candidate(transport) -> bool:  # type: ignore[no-untyped-def]
    """True for a plain-http SMART-family device still on KLAP or AES."""
    if _TPAP_UNAVAILABLE:
        return False
    if TpapTransport is not None and isinstance(transport, TpapTransport):
        return False
    if not isinstance(transport, (KlapTransport, AesTransport)):
        return False
    ctype = transport._config.connection_type
    return str(ctype.device_family.value).startswith("SMART.") and not ctype.https


#: What an HS200 on firmware 1.4.0 announces. Used when the device knows the
#: TPAP login but, with Third-Party Compatibility on, announces AES instead.
_TPAP_DEFAULT_LOGIN = {"tls": 0, "port": 80, "pake": [2]}


async def _tpap_probe(transport):  # type: ignore[no-untyped-def]
    """Return the device's TPAP login settings, or None if it has no TPAP.

    This is an unauthenticated question that does not count toward the
    device's failed-login lockout. Three answers have been seen:

      firmware without TPAP        {"error_code": 1003}
      TPAP firmware, compat off    {"result": {"sub_method": "discover",
                                    "tpap": {...}, "mac": ...}}
      TPAP firmware, compat on     {"result": {"sub_method": "discover",
                                    "tpap_preferred": false}}

    The last one advertises AES, refuses the AES handshake with 1003, and
    still accepts a TPAP login with the usual settings.
    """
    from .tpap.params import TpapParameters

    status, data = await transport._http_client.post(
        transport._bootstrap_url.with_path("/"),
        json={"method": "login", "params": {"sub_method": "discover"}},
        headers=transport.COMMON_HEADERS,
    )
    if status != 200 or not isinstance(data, dict) or data.get("error_code") != 0:
        return None
    result = data.get("result")
    if not isinstance(result, dict) or result.get("sub_method") != "discover":
        return None
    announced = result.get("tpap")
    mac = result.get("mac")
    return TpapParameters._from_tpap_object(
        announced if isinstance(announced, dict) else _TPAP_DEFAULT_LOGIN,
        mac=mac if isinstance(mac, str) else None,
    )


def _patch_smart_query() -> None:
    """Fall back to TPAP when a SMART device no longer speaks KLAP or AES.

    Decided per live connection, from how the device actually answers, so it
    needs no list of hosts and leaves devices that still log in normally
    untouched.
    """
    original = SmartProtocol._query

    async def _query(self, request, retry_count: int = 3):  # type: ignore[no-untyped-def]
        try:
            return await original(self, request, retry_count)
        except (ConnectionError_, TimeoutError_):
            raise  # unreachable device: nothing to learn from that
        except Exception as first:  # noqa: BLE001
            # Not only KasaException: the AES transport fails with a bare
            # JSONDecodeError on firmware that moved to TPAP.
            old = self._transport
            host = old._host
            if not _tpap_candidate(old):
                if host not in _TPAP_FAIL_WARNED:
                    _TPAP_FAIL_WARNED.add(host)
                    _LOGGER.warning(
                        "%s failed its login (%s) and no further protocol "
                        "fallback applies; it will not connect unless a "
                        "supported protocol works.",
                        host,
                        first,
                    )
                raise
            if _TPAP_BACKOFF.get(host, 0.0) > time.monotonic():
                raise
            # The KLAP and AES transports substitute an empty Credentials
            # object when Home Assistant has neither credentials nor a hash,
            # so check for a user name rather than for an object.
            credentials = old._credentials
            if credentials is None or not credentials.username:
                credentials = TPAP_CREDENTIALS
            if credentials is None or not credentials.username:
                if host not in _TPAP_WARNED:
                    _TPAP_WARNED.add(host)
                    _LOGGER.warning(
                        "%s failed its login (%s). No TP-Link account is "
                        "configured: if its firmware moved to TPAP, set "
                        "username and password under kasa_klap_fix in "
                        "configuration.yaml so it can be reached again.",
                        host,
                        first,
                    )
                raise

            if TpapTransport is None:
                loaded = await asyncio.get_running_loop().run_in_executor(
                    None, load_tpap
                )
                if not loaded:
                    raise

            new = TpapTransport(config=old._config)
            # Not through the config: the device object keeps using that, and
            # the password should not travel further than this transport.
            new._credentials = credentials
            try:
                login = await _tpap_probe(new)
            except Exception:  # noqa: BLE001
                login = None
            if login is None:
                _TPAP_BACKOFF[host] = time.monotonic() + _TPAP_PROBE_BACKOFF
                _LOGGER.debug("%s does not offer TPAP; leaving it as it is", host)
                await _close_quietly(new)
                raise first
            new._tpap = login
            try:
                await new.perform_handshake()
            except (ConnectionError_, TimeoutError_):
                await _close_quietly(new)
                raise first
            except AuthenticationError as err:
                _TPAP_BACKOFF[host] = time.monotonic() + _TPAP_AUTH_BACKOFF
                _LOGGER.error(
                    "%s speaks TPAP but refused the configured TP-Link "
                    "account: %s. Not trying again for %d hours, as repeated "
                    "failures lock the device.",
                    host,
                    err,
                    _TPAP_AUTH_BACKOFF // 3600,
                )
                await _close_quietly(new)
                raise first
            except Exception as err:  # noqa: BLE001
                blocked = "blocked" in str(err)
                _TPAP_BACKOFF[host] = time.monotonic() + (
                    _TPAP_AUTH_BACKOFF if blocked else _TPAP_PROBE_BACKOFF
                )
                _LOGGER.log(
                    logging.ERROR if blocked else logging.DEBUG,
                    "TPAP fallback for %s not possible: %s",
                    host,
                    err,
                )
                await _close_quietly(new)
                raise first

            await _close_quietly(old)
            self._transport = new
            TPAP_HOSTS.add(host)
            _LOGGER.warning(
                "%s no longer accepts %s (%s); logged in with TPAP instead.",
                host,
                type(old).__name__,
                first,
            )
            return await original(self, request, retry_count)

    SmartProtocol._query = _query  # type: ignore[method-assign]


async def _close_quietly(transport) -> None:  # type: ignore[no-untyped-def]
    try:
        await transport.close()
    except Exception:  # noqa: BLE001
        pass


def _patch_device_class() -> None:
    """Pick the class of an IOT device from its sysinfo on KLAP too.

    Mirrors what python-kasa does after 0.10.x, where `_connect` no longer
    limits the sysinfo lookup to a single transport type. Based on the
    approach in pull request #1 by Corey Donohoe (@atmos).
    """
    original = getattr(device_factory, "_connect", None)
    get_class = getattr(device_factory, "get_device_class_from_sys_info", None)
    sysinfo_query = getattr(device_factory, "GET_SYSINFO_QUERY", None)
    if original is None or get_class is None or sysinfo_query is None:
        _LOGGER.warning(
            "kasa_klap_fix: device type fix not applied; python-kasa internals "
            "changed"
        )
        return

    async def _connect(config, protocol):  # type: ignore[no-untyped-def]
        if not isinstance(protocol, IotProtocol):
            return await original(config, protocol)
        # A login failure here propagates exactly as it would have from the
        # original's first update(), after the KLAP v2 fallback ran.
        info = await protocol.query(sysinfo_query)
        try:
            device_class = get_class(info)
        except Exception:  # noqa: BLE001 - a type this python-kasa cannot place
            _LOGGER.debug(
                "kasa_klap_fix: could not tell the type of %s from its sysinfo; "
                "leaving the choice to python-kasa",
                config.host,
                exc_info=True,
            )
            return await original(config, protocol)
        device = device_class(config.host, protocol=protocol)
        device.update_from_discover_info(info)
        await device.update()
        return device

    device_factory._connect = _connect


def resolved_imports() -> dict:
    """What we managed to import, for diagnostics."""
    return {
        "IotProtocol": getattr(IotProtocol, "__module__", None),
        "KlapTransport": getattr(KlapTransport, "__module__", None),
        "KlapTransportV2": getattr(KlapTransportV2, "__module__", None),
        "TpapTransport": getattr(TpapTransport, "__module__", None),
    }


def apply(tpap_credentials=None) -> None:
    """Apply the fallbacks. Safe to call more than once.

    tpap_credentials is an optional (username, password) pair for the TPAP
    fallback.

    Intended to be run from an executor (see __init__.py) so the python-kasa
    imports in _load_kasa() do not block Home Assistant's event loop.
    """
    if IotProtocol is None:
        _load_kasa()
    missing = [n for n, v in {
        "IotProtocol": IotProtocol, "KlapTransport": KlapTransport,
        "KlapTransportV2": KlapTransportV2,
    }.items() if v is None]
    if missing:
        raise RuntimeError(
            "kasa_klap_fix could not import from python-kasa: "
            + ", ".join(missing)
            + f". Resolved: {resolved_imports()}"
        )
    global TPAP_CREDENTIALS
    if tpap_credentials and tpap_credentials[0] and Credentials is not None:
        TPAP_CREDENTIALS = Credentials(tpap_credentials[0], tpap_credentials[1])
    if getattr(KlapTransport, _PATCH_FLAG, False):
        return
    _patch_handshake()
    _patch_device_class()
    if SmartProtocol is not None:
        _patch_smart_query()
    setattr(KlapTransport, _PATCH_FLAG, True)
    _LOGGER.info(
        "kasa_klap_fix applied (TPAP fallback: %s)",
        "off, python-kasa too old"
        if SmartProtocol is None
        else "on" if TPAP_CREDENTIALS else "on, no account configured",
    )
