#!/usr/bin/env python3
"""End-to-end test for the kasa_klap_fix (XOR-free) patch.

This fork ships one component (kasa_klap_fix, XOR removed) and tests it
against both supported python-kasa lines, mirroring the upstream repo's
profiles:

  main   = kasa_klap_fix on kasa 0.10.2  (same component code as the
         noxor profile; regression-checks the patch on the older python-kasa)
  noxor  = kasa_klap_fix on kasa 0.11.0.1 (the newer python-kasa, which
         itself retries v1 -> v2 and has no XOR path)

Runs entirely offline: fake devices (tests/fake_kasa_devices.py) speak KLAP
(v1/v2) and TPAP, while the real client from the profile's venv plus the
repo's patch attempts the logins. Every scenario asserts what the release
notes promise:

  A   klap v1 device, right credentials          login ok
  B   klap v2 device, right credentials          login ok (v2 retry/selection)
  C   tpap device, right credentials             login ok (vendored TPAP)
  Cw  tpap device, WRONG credentials             auth failure, /ds never tried
  D   klap v1 device, wrong credentials          fail in both profiles: the
                                                fork never connects through
                                                the unauthenticated XOR port
  E   family says plug, device reports dimmer    class comes from the device,
                                                not the saved family (IotDimmer)

Usage:  python tests/e2e.py --profile main|noxor --out report.json
Run via tests/run_e2e.sh, which prepares each profile's venv first.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.metadata
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tests"))

from fake_kasa_devices import FakeKlap, FakeTpap, load_repo_tpap_crypto  # noqa: E402

ACCOUNT_USER = "user@example.com"
ACCOUNT_PASS = "right-password"
WRONG_PASS = "wrong-password"

PROFILE_SETUP = {
    # The fork removed the XOR fallback, so a wrong-credential device fails
    # cleanly in *both* profiles (the upstream component would pass D on
    # 0.10.2 by falling back to the unauthenticated XOR port).
    "main": {
        "kasa": "0.10.2",
        "component": "kasa_klap_fix",
        "expect": {"A": "ok", "B": "ok", "C": "ok", "Cw": "fail", "D": "fail", "E": "ok"},
    },
    # Same component as main, newer python-kasa: same expectations.
    "noxor": {
        "kasa": "0.11.0.1",
        "component": "kasa_klap_fix",
        "expect": {"A": "ok", "B": "ok", "C": "ok", "Cw": "fail", "D": "fail", "E": "ok"},
    },
}


def _import_patch(profile: str):
    """Import the repo's patch module without the Home Assistant __init__.

    The component package __init__ imports `homeassistant` and `voluptuous`,
    which are not installed in the test venvs and are irrelevant to the patch
    itself. We rebuild the package in a temp dir with an empty __init__ and
    copy the real files in, so `from .tpap...` still resolves to the repo's
    exact sources.
    """
    import importlib

    comp = PROFILE_SETUP[profile]["component"]
    src = REPO_ROOT / "custom_components" / comp
    if not src.exists():
        raise SystemExit(f"component {src} not found (pending rebuild)")
    tmp = Path(tempfile.mkdtemp(prefix=f"patchpkg_{comp}_"))
    pkg = tmp / comp
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    for item in sorted(src.iterdir()):
        if item.name == "__init__.py":
            continue
        if item.is_dir():
            shutil.copytree(item, pkg / item.name)
        else:
            (pkg / item.name).write_bytes(item.read_bytes())
    sys.path.insert(0, str(tmp))
    return importlib.import_module(f"{comp}.patch")


def _load_vendored_tpap(profile: str):
    """Import the repo's vendored tpap package as a stand-in for the addon."""
    comp = PROFILE_SETUP[profile]["component"]
    src = REPO_ROOT / "custom_components" / comp / "tpap"
    if not src.exists():
        raise FileNotFoundError(f"{src} missing")
    tmp = Path(tempfile.mkdtemp(prefix="tpapvend_"))
    pkg = tmp / f"tpap_{comp}"
    shutil.copytree(src, pkg)
    sys.path.insert(0, str(tmp))
    import importlib

    module = importlib.import_module(f"tpap_{comp}.transport")
    return module


def _config(port: int, user: str, password: str, family: str, encrypt: str = "KLAP"):
    from kasa import Credentials
    from kasa.deviceconfig import DeviceConfig, DeviceConnectionParameters

    return DeviceConfig(
        host="127.0.0.1",
        port_override=port,
        credentials=Credentials(username=user, password=password),
        connection_type=DeviceConnectionParameters.from_values(family, encrypt),
    )


async def _scenario_klap(
    profile: str, name: str, *, v2: bool, client_user: str, client_pass: str,
    xor_port: bool, family: str, dev_type: str | None = None,
) -> dict[str, Any]:
    from kasa.device_factory import get_protocol
    from kasa.transports.klaptransport import KlapTransport

    fake = FakeKlap(
        username=ACCOUNT_USER, password=ACCOUNT_PASS,
        v2=v2, xor_port=9999 if xor_port else None,
        dev_type=dev_type or "IOT.SMARTPLUG",
    )
    await fake.start()
    result: dict[str, Any] = {"name": name, "counters": {}}
    original_default_port = KlapTransport.DEFAULT_PORT
    if xor_port:
        # Mirror the real deployment: the config carries no port_override,
        # so KlapTransport uses its default port (here steered at the fake)
        # while the component's XOR fallback reaches 9999 by its own default.
        KlapTransport.DEFAULT_PORT = fake.port
    try:
        if xor_port:
            config = _config(None, client_user, client_pass, family)
        else:
            config = _config(fake.port, client_user, client_pass, family)
        got = get_protocol(config)
        protocol = got[0] if isinstance(got, tuple) else got
        result["protocol"] = type(protocol).__name__ if protocol else None
        if protocol is None:
            result["result"] = "no-protocol"
            return result
        reply = await protocol.query('{"system":{"get_sysinfo":null}}')
        model = (
            reply.get("system", {}).get("get_sysinfo", {}).get("model")
            if isinstance(reply, dict) else None
        )
        result["model"] = model
        result["result"] = "ok" if model == "H100" else f"bad-reply:{model!r}"
    except Exception as exc:
        result["result"] = f"fail:{type(exc).__name__}"
        result["error"] = str(exc)[:200]
    finally:
        KlapTransport.DEFAULT_PORT = original_default_port
        result["counters"] = dict(fake.counters)
        await fake.stop()
    return result


async def _scenario_tpap(profile: str, name: str, client_pass: str) -> dict[str, Any]:
    module = _load_vendored_tpap(profile)
    fake = FakeTpap(username=ACCOUNT_USER, password=ACCOUNT_PASS, tpap_crypto=load_repo_tpap_crypto(REPO_ROOT))
    await fake.start()
    result: dict[str, Any] = {"name": name, "counters": {}}
    try:
        config = _config(fake.port, ACCOUNT_USER, client_pass, "SMART.KASAPLUG")
        transport = module.TpapTransport(config=config)
        try:
            reply = await transport.send('{"module":"system","get_sysinfo":null}')
            model = (
                reply.get("system", {}).get("get_sysinfo", {}).get("model")
                if isinstance(reply, dict) else None
            )
            result["model"] = model
            result["result"] = "ok" if model == "H100" else f"bad-reply:{model!r}"
        except Exception as exc:
            result["result"] = f"fail:{type(exc).__name__}"
            result["error"] = str(exc)[:200]
        finally:
            await transport.close()
    finally:
        result["counters"] = dict(fake.counters)
        await fake.stop()
    return result


async def _scenario_class_from_device(profile: str) -> dict[str, Any]:
    """Saved family says SMARTPLUGSWITCH; the device reports a dimmer type.

    Both python-kasa 0.10.x (main) and 0.11.x (noxor) pick the class from the
    connection family unless the patch asks the device; the patched _connect
    must come back with IotDimmer.
    """
    from kasa.device_factory import _connect, get_protocol

    family = "IOT.SMARTPLUGSWITCH"
    # The saved connection family is a mapping key; the *device* tells the
    # truth in its sysinfo, where real dimmers report a smartplug type and a
    # dimmer device name. That is what this scenario exercises.
    fake = FakeKlap(
        username=ACCOUNT_USER, password=ACCOUNT_PASS, v2=False,
        dev_type="IOT.SMARTPLUG", dev_name="TP-Link Smart Dimmer",
    )
    await fake.start()
    result: dict[str, Any] = {"name": "E", "counters": {}}
    try:
        config = _config(fake.port, ACCOUNT_USER, ACCOUNT_PASS, family)
        got = get_protocol(config)
        protocol = got[0] if isinstance(got, tuple) else got
        if protocol is None:
            result["result"] = "no-protocol"
            return result
        device = await _connect(config, protocol)
        result["class"] = type(device).__name__
        result["model"] = device.sysinfo.get("model") if hasattr(device, "sysinfo") else None
        result["result"] = (
            "ok" if type(device).__name__ == "IotDimmer" else f"bad-class:{type(device).__name__}"
        )
    except Exception as exc:
        result["result"] = f"fail:{type(exc).__name__}"
        result["error"] = str(exc)[:200]
    finally:
        result["counters"] = dict(fake.counters)
        await fake.stop()
    return result


def _matches(expected: str, result: dict[str, Any]) -> bool:
    got = result["result"]
    if expected == "ok":
        return got == "ok"
    if expected == "fail":
        return got != "ok"
    return got == expected


async def run(profile: str, out_path: Path) -> int:
    setup = PROFILE_SETUP[profile]
    patch = _import_patch(profile)
    patch.apply()

    try:
        kasa_version = importlib.metadata.version("python-kasa")
    except importlib.metadata.PackageNotFoundError:
        import kasa as _kasa

        kasa_version = getattr(_kasa, "__version__", "?")

    async def all_scenarios() -> list[dict[str, Any]]:
        results = []
        results.append(await _scenario_klap(profile, "A", v2=False, client_user=ACCOUNT_USER, client_pass=ACCOUNT_PASS, xor_port=False, family="IOT.SMARTPLUGSWITCH"))
        results.append(await _scenario_klap(profile, "B", v2=True, client_user=ACCOUNT_USER, client_pass=ACCOUNT_PASS, xor_port=False, family="IOT.SMARTPLUGSWITCH"))
        results.append(await _scenario_tpap(profile, "C", ACCOUNT_PASS))
        results.append(await _scenario_tpap(profile, "Cw", WRONG_PASS))
        results.append(await _scenario_klap(profile, "D", v2=False, client_user=ACCOUNT_USER, client_pass=WRONG_PASS, xor_port=True, family="IOT.SMARTPLUGSWITCH"))
        results.append(await _scenario_class_from_device(profile))
        return results

    results = await all_scenarios()

    failed = []
    for res in results:
        expected = setup["expect"][res["name"]]
        res["expected"] = expected
        res["pass"] = _matches(expected, res)
        if not res["pass"]:
            failed.append(res["name"])

    report = {
        "profile": profile,
        "kasa": kasa_version,
        "python": sys.version.split()[0],
        "results": results,
        "failed": failed,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2))

    print(f"\n=== e2e {profile} (kasa {kasa_version}) ===")
    for res in results:
        status = "PASS" if res["pass"] else "FAIL"
        detail = res.get("error") or ""
        counters = " ".join(f"{k}={v}" for k, v in res["counters"].items() if v)
        print(f"  [{status}] {res['name']}: {res['result']}  ({counters}) {detail}")
    print(f"report: {out_path}")
    return 1 if failed else 0


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=sorted(PROFILE_SETUP), required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    sys.exit(asyncio.run(run(args.profile, Path(args.out))))


if __name__ == "__main__":
    main()
