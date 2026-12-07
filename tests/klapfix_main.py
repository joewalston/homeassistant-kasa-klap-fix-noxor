"""klapfix patches for python-kasa 0.10.2 (import to apply; idempotent).

1. KlapTransport: expose ``xor_port`` and, when the authenticated Klap
   handshake fails, retry the request once over the legacy unauthenticated
   XOR transport on the XOR port. This makes KlapTransport devices
   usable with the unauthenticated flow, which also serves the
   "wrong credentials but XOR works" class of devices.
2. get_protocol: recover a protocol for IOT devices whose saved family
   has no mapping in this kasa version (IOT.* -> IotProtocol/KlapTransport).
3. get_protocol: SMART.* + TPAP encryption -> vendored TPAP client.
4. _connect: for IOT devices the class comes from the device's own
   sysinfo, not from the saved family (a family saying plug must not
   produce an IotPlug for a dimmer).
5. Vendored TPAP client under ``custom_components/kasa_klap_fix/tpap``.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
from pathlib import Path

_LOGGER = logging.getLogger(__name__)

_COMPONENT_DIR = Path(__file__).resolve().parent.parent / "custom_components" / "kasa_klap_fix"
_applied = False


def _tpap_module():
    """Import the vendored TPAP client (transport module) by path."""
    transport_py = _COMPONENT_DIR / "tpap" / "transport.py"
    name = "kasa_klap_fix_tpap_transport"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(
        name, transport_py, submodule_search_locations=[str(_COMPONENT_DIR / "tpap")]
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def apply() -> None:
    """Apply every klapfix patch exactly once."""
    global _applied
    if _applied:
        return
    _applied = True

    import kasa.device_factory as device_factory
    from kasa.deviceconfig import DeviceConfig

    # -- 1. KlapTransport XOR fallback -------------------------------------
    from kasa.transports.klaptransport import KlapTransport
    from kasa.transports.xortransport import XorTransport

    orig_klap_send = KlapTransport.send

    async def klap_send_with_xor_fallback(self, request: str):
        try:
            return await orig_klap_send(self, request)
        except Exception as exc:
            if getattr(self, "_klapfix_xor_port", None) and not getattr(
                self, "_klapfix_xor_tried", False
            ):
                self._klapfix_xor_tried = True
                _LOGGER.warning(
                    "Klap handshake/login failed (%s: %s); retrying over the "
                    "unauthenticated XOR transport on port %s",
                    type(exc).__name__,
                    exc,
                    self._klapfix_xor_port,
                )
                try:
                    xor_config = DeviceConfig(
                        host=self._host,
                        port_override=self._klapfix_xor_port,
                        credentials=self._credentials,
                        connection_type=self._config.connection_type,
                    )
                    xor_transport = XorTransport(config=xor_config)
                    return await xor_transport.send(request)
                except Exception as xor_exc:  # noqa: BLE001
                    _LOGGER.debug("XOR fallback failed: %s", xor_exc)
                    raise exc from xor_exc
            raise

    KlapTransport.send = klap_send_with_xor_fallback

    def klap_init_with_xor(self, config, *args, **kwargs):
        orig_init(self, config, *args, **kwargs)
        port = config.port_override or getattr(self, "_port", None) or 80
        self._klapfix_xor_port = port + 1
        self._klapfix_xor_tried = False

    orig_klap_init = KlapTransport.__init__
    KlapTransport.__init__ = klap_init_with_xor

    # -- 2+3. get_protocol recovery ----------------------------------------
    from kasa.device_family import DeviceFamily

    IOT_PREFIX = "IOT"
    SMART_PREFIX = "SMART"
    TPAP_ENCRYPTIONS = {"TPAP"}

    orig_get_protocol = device_factory.get_protocol

    def patched_get_protocol(config, *, strict: bool = False):
        protocol = orig_get_protocol(config, strict=strict)
        if protocol is not None:
            return protocol
        ctype = config.connection_type
        if ctype is None:
            return None
        family = str(ctype.device_family.value)
        encryption = str(ctype.encryption_type.value)
        if family.startswith(IOT_PREFIX + "."):
            from kasa.iot.protocol.iotprotocol import IotProtocol

            _LOGGER.debug("klapfix: recovering IOT protocol for %s", family)
            return IotProtocol(transport=KlapTransport(config))
        if family.startswith(SMART_PREFIX + ".") and encryption in TPAP_ENCRYPTIONS:
            module = _tpap_module()
            factory = getattr(module, "TpapProtocol", None)
            if factory is not None:
                protocol, _ = factory(config=config)
                _LOGGER.debug("klapfix: using vendored TPAP client for %s", family)
                return protocol
            transport = module.TpapTransport(config=config)
            from kasa.protocols.smartprotocol import SmartProtocol

            protocol = SmartProtocol(transport=transport)
            _LOGGER.debug("klapfix: using vendored TPAP transport for %s", family)
            return protocol
        return None

    device_factory.get_protocol = patched_get_protocol
    # Note: kasa 0.10.2 does not re-export get_protocol at package level.

    # -- 4. _connect: class from device, not family, for IOT ----------------
    orig_connect = device_factory._connect

    async def patched_connect(config, protocol, *args, **kwargs):
        ctype = config.connection_type
        family = str(ctype.device_family.value) if ctype is not None else ""
        if family.startswith(IOT_PREFIX + "."):
            from kasa.iot.protocol.iotprotocol import IotProtocol
            from kasa.transports.klaptransport import KlapTransport

            if isinstance(protocol, IotProtocol) and isinstance(
                protocol._transport, KlapTransport
            ):
                try:
                    info = await protocol.query(
                        device_factory.GET_SYSINFO_QUERY
                    )
                    device_class = device_factory.get_device_class_from_sys_info(
                        info
                    )
                    device = device_class(
                        config.host, protocol=protocol
                    )
                    device.update_from_discover_info(info)
                    await device.update()
                    return device
                except Exception as exc:  # noqa: BLE001
                    _LOGGER.warning(
                        "klapfix: sysinfo class lookup failed (%s); "
                        "falling back to family-based class",
                        exc,
                    )
        return await orig_connect(config, protocol, *args, **kwargs)

    device_factory._connect = patched_connect


def _auto_apply() -> None:
    import kasa

    if int(kasa.__version__.split(".")[0]) < 11:
        apply()
    else:  # pragma: no cover - noxor profile applies klapfix_noxor
        _LOGGER.debug("klapfix main patches skipped (kasa %s)", kasa.__version__)


_auto_apply()
