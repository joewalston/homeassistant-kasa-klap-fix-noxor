# homeassistant-kasa-klap-fix-noxor

**Kasa KLAP Fix (XOR-free)** — a fork of
[tnummy/homeassistant-kasa-klap-fix](https://github.com/tnummy/homeassistant-kasa-klap-fix),
based on upstream v1.1.2, released here as **v2.0.0** and developed
independently from that point on.

- **What is different:** the unauthenticated XOR fallback is gone. This
  component never connects to a device without authenticating: only KLAP v1,
  KLAP v2 or a TPAP account login.
- **What is the same:** the KLAP v1 → v2 retry, the TPAP fallback and the
  device-type fix from v1.1.2, unchanged.
- **Works on both python-kasa lines:** the patch runs on python-kasa 0.10.2
  (before the 2026.2 upgrade) and 0.11.0.1 (the 2026.2 upgrade); the
  end-to-end suite verifies both. See [Compatibility and
  testing](#compatibility-and-testing).
- The domain is still `kasa_klap_fix`, so **do not install this alongside the
  upstream component** — pick one.
- A device whose only remaining protocol was the unauthenticated XOR one
  (firmware that validates against a per-device cloud secret) needs the
  [upstream component](https://github.com/tnummy/homeassistant-kasa-klap-fix)
  instead. See [Status](#status).

A Home Assistant custom component that works around local login failures on
Kasa devices after firmware updates:

- KLAP authentication errors — `Device response did not match our challenge` /
  `Credentials must be supplied` — despite correct TP-Link credentials.
- Devices that went **unavailable after a firmware update to TPAP** (for
  example HS200 firmware 1.4.0), with
  `responded with unexpected klap response b'<html>...200 OK...'` in the log.

If some of your Kasa switches/plugs work fine in Home Assistant but a handful
refuse no matter what you type, or dropped out overnight after an automatic
firmware update, this is for you.

![Quick-start infographic: install the component through HACS or by copying it to custom_components, add kasa_klap_fix with your TP-Link account to configuration.yaml, put the login in secrets.yaml, check the configuration and restart, and your devices reconnect](docs/infographic.png)

## The problem

A Kasa device's local login (KLAP) is a three-step challenge-response that
verifies the owner's account password. Recent firmware changed one detail: how
the password hash is derived. Devices built with the new derivation answer an
old-style challenge with "did not match our challenge" — even though the
password is correct and the device is clearly reachable. Home Assistant 2026.2
upgraded python-kasa, which changed how it derives that hash, and as a result
a group of devices stopped being able to log in to Home Assistant.

There are four situations:

1. **The device reports protocol level 2** (`lv: 2`): the new python-kasa
   detects this and retries with the newer hash. These work.
2. **The device is IOT, but only reports the legacy `new_klap: 1` flag**: the
   new hash is used, but the retry is not triggered, and the device fails
   with `Credentials must be supplied` (python-kasa #1515).
3. **The device's firmware replaced the local login entirely**: HS200 firmware
   1.4.0 (and other recent Kasa/Tapo firmware) uses **TPAP**, a newer
   SPAKE2-based login. No released python-kasa speaks it, so the device comes
   up, fails to authenticate, and shows as unavailable — with
   `responded with unexpected klap response b'<html>...200 OK...'` in the
   log.
4. **The device takes a KLAP hash from the device's own cloud secret** (some
   firmware, for example K120/HS200 EU): the account password is verified in
   a way this workaround cannot reproduce. Home Assistant shows
   `Credentials must be supplied`, and the device answers the legacy
   unauthenticated protocol on port 9999, which needs no credentials. **This
   fork does not use that protocol; these devices need the
   [upstream
   component](https://github.com/tnummy/homeassistant-kasa-klap-fix)
   instead.**

## What this does

Patches python-kasa at runtime, at Home Assistant startup, with two
fallbacks, each used only after a device's normal login fails:

1. **KLAP v1 → v2 hashes.** A device that fails the legacy KLAP hash is
   re-logged-in with the v2 hash (PR #1731's change, applied to any failed
   device, not only those reporting `lv >= 2`), then asked for its type.
   This covers cases 1 and 2.

2. **TPAP.** A device that fails its KLAP login and reports it knows the
   TPAP login is re-logged-in with a TPAP handshake — provided a TP-Link
   account is configured; see [Setting up the TPAP
   fallback](#setting-up-the-tpap-fallback). This covers case 3, for devices
   with an account configured.

The same patch also fixes a second bug in the same login step: python-kasa
creates IOT devices from the login response, which always claims to be a
plug. The patched step instead asks the device its type before creating it,
so strips, dimmers and wall switches reached this way are created as the
correct platform.

This fork stops there: a device that fails every supported protocol is left
unconnected, with a clear one-time warning in the log, instead of being
connected over the legacy unauthenticated protocol. Devices that
authenticate normally are never touched and take no extra round trip. Each
decision is made per live connection, not from a list of IP addresses, so it
survives DHCP reassignment.

## Install

1. Copy this folder to `<config>/custom_components/kasa_klap_fix/` — or, if
   you use HACS, add
   [`joewalston/homeassistant-kasa-klap-fix-noxor`](https://github.com/joewalston/homeassistant-kasa-klap-fix-noxor)
   to HACS as a custom repository and install it from there.
2. Add to `configuration.yaml`:

       kasa_klap_fix:

   That is the whole configuration for the KLAP v2 fallback. No TP-Link
   account is needed for it.
3. Restart Home Assistant.

To use the TPAP fallback as well, see the next section.

### Verify

After restart, check Settings → System → Logs for `kasa_klap_fix` lines:

    kasa_klap_fix: patch applied (TP-Link account for TPAP: not configured)

    192.168.1.50 failed KLAP v1 and v2 authentication; the legacy
    unauthenticated protocol is not supported in this fork, so it will not
    connect unless a supported protocol works.

    192.168.1.60 failed its login (Credentials must be supplied) and no
    further protocol fallback applies; it will not connect unless a
    supported protocol works.

A device that recovered through the v2 retry logs its login normally after
the retry. A device moved to TPAP logs `... using a TPAP login with the
configured TP-Link account`. A device that will not connect logs one of the
warnings above once and is not retried in that session.

### Setting up the TPAP fallback

The TPAP fallback needs a TP-Link account that can log in to the device.

1. Add `kasa_klap_fix` to `configuration.yaml` with a reference to a secret:

       kasa_klap_fix:
         username: !secret tplink_username
         password: !secret tplink_password

   `username` is the account's email address; `password` is the account
   password. It must be a real account — a device that was set up from a
   local network and never signed in to a TP-Link account cannot be reached
   by it.
2. Add the real values to `secrets.yaml`:

       tplink_username: you@example.com
       tplink_password: your-password

3. Restart.

- A device is only moved to TPAP after its normal login fails and it
  confirms it knows the TPAP login. Devices that still log in normally are
  not touched.
- The password is needed because TPAP proves knowledge of the real account
  password; the hash Home Assistant stores is not enough. It is used in
  memory only and is not written into the device's config entry.
- If a device refuses the account, it is left alone for 6 hours, because
  repeated refusals lock the device.
- `secrets.yaml` is a plaintext file on the Home Assistant host and is
  included in backups.
- The TPAP code in `tpap/` is copied from the unmerged python-kasa pull
  request #1592 and is GPL-3.0-or-later; the rest of the component is
  MIT. Remove this fallback once Home Assistant ships a python-kasa with
  TPAP support.
- On first use the fallback needs the `ecdsa` package; it is installed from
  the pinned requirement and cached in the Home Assistant environment
  afterwards.
- Tested against HS200(US) hardware 5.26 on firmware 1.4.0, on both
  python-kasa 0.10.2 and 0.11.0.1. Other models are untested.

## Security notes

- This fork makes no unauthenticated connections. Every connection it opens
  authenticates — KLAP v1, KLAP v2 or a TPAP account login — and a device
  that none of those can reach is left unconnected rather than connected
  unencrypted. Devices that relied on the upstream component's legacy
  unauthenticated fallback should use that
  [upstream
  component](https://github.com/tnummy/homeassistant-kasa-klap-fix)
  instead.
- The TPAP handshake proves knowledge of the account password and then
  establishes an AES-encrypted channel, like the KLAP family it replaces.
  With the TPAP fallback configured, the account password is sent to the
  device once per login, over the same network the device already trusts.
  Upstream's transport would store the plaintext password in the device's
  config entry; the patched one deliberately does not — the config entry
  keeps only the KLAP hash, and the password is re-read from `secrets.yaml`
  on every restart.
- Asking a device whether it knows TPAP is unauthenticated and does not
  count toward the lockout. It is sent once per failed login (once per
  session after a refusal), and it asks for the login method and a fresh
  challenge — it does not assert a password, so it cannot trigger a
  lockout.

## Compatibility and testing

The patch resolves every python-kasa class lazily at startup, so the same
component runs on both python-kasa lines that matter for the 2026.2 story:

- **python-kasa 0.10.2** — the version before the upgrade. Here the fork's
  v1 → v2 retry and the unauthenticated-connection refusal are the active
  changes; python-kasa has no v2 retry and no XOR path of its own yet.
- **python-kasa 0.11.0.1** — the version shipped in Home Assistant 2026.2.
  It already retries v1 → v2 on its own and never falls back to the
  unauthenticated protocol, so the fork's contribution there is the TPAP
  fallback, the device-type fix, the startup-race retry, and the explicit
  "will not connect unauthenticated" log line.

`tests/` holds an end-to-end suite that runs against a battery of simulated
Kasa devices (a local server implementing the KLAP v1/v2, unauthenticated,
and TPAP protocols, plus a discovery responder):

```
$ tests/run_e2e.sh all
```

builds a venv per python-kasa line and asserts one expected outcome per
scenario — a device that recovers through the v2 retry, a `new_klap: 1`
retry, a TPAP device with and without a configured account, a device with
wrong credentials (which must fail cleanly instead of connecting
unauthenticated), and an IOT device whose type is corrected from the login
response. Six scenarios, both python-kasa lines; the suite passes on each.

## Testing

The repo ships an offline end-to-end suite that exercises the **actual** TP-Link
protocol implementations (the vendored `tpap` crypto, the upstream KLAP crypto
from the pinned `python-kasa`, and the repo's patch) against a faithful in-process
mock of a real device. No real hardware, addon, or Home Assistant instance is
needed — the mock replays the exact byte-level behaviour of a production
`KLAPv1`/`KLAPv2`/`IOT` device, including the XOR-remapped debug port, AES-CCM
encryption, the SPAKE2+ PAKE transcript, and TLS.

```
PYTHON=python3.12 tests/run_e2e.sh all     # venvs are created if missing
```

(`python-kasa` requires Python ≥ 3.11; if your `python3` is older, pass a newer
interpreter via `PYTHON`.)

Scenarios, per profile:

- **A/B** — KLAP v1 / v2 over the normal port (AES-CCM handshake).
- **C/Cw** — TPAP: SPAKE2+ registration, share, confirm, then an encrypted
  request; Cw repeats C with the wrong account password and must be rejected
  by the device (wrong credential derivation → confirm mismatch).
- **D** — a v1-only device seen through a v2-capable client: only the
  XOR-remapped debug port works (the raw-TCP fallback path).
- **E** — unencrypted IOT device over TLS with a dimmer module.

Results are written to `e2e_results/<profile>_e2e.json`; the script exits
non-zero if any scenario does not match its expectation.

The `noxor` profile targets the planned `noxor_fix` rebuild on `python-kasa`
0.11 and currently exits with a clear "pending rebuild" message until that
component lands; the `main` profile (this component, `python-kasa` 0.10.2)
is fully passing.

## Status

This is a workaround for a device-side behaviour change, not a fix for Home
Assistant. When the upstream fixes land — a python-kasa that derives the v2
hash for `new_klap: 1` devices and a python-kasa with TPAP support, released
in a Home Assistant update — this component becomes a no-op and can be
removed. This fork tracks the same fixes: if you installed the fork to work
around the 2026.2 python-kasa upgrade, the same release makes both this
component and the upstream one inert.

If your devices authenticate fine without this, it is inert in the way a
workaround should be: the patch is applied at startup (one line in the log),
but the fallbacks are only used after a login fails, and a device that
authenticates normally is never touched and takes no extra round trip.

Keep an eye on python-kasa: the retry mirrors PR #1731, and the TPAP fallback
is the handshake of unmerged pull request #1592.

A device that needs the upstream component's legacy unauthenticated fallback
(see case 4 above) is not covered by this fork — use
[tnummy/homeassistant-kasa-klap-fix](https://github.com/tnummy/homeassistant-kasa-klap-fix)
for it. The two components cannot be installed side by side: they share the
`kasa_klap_fix` domain.

## Changelog

- 2.0.0 — fork of upstream v1.1.2, re-versioned as 2.0.0. Removed the
  unauthenticated XOR fallback (the port 9999 fallback, the `force_xor_hosts`
  option and the `XorTransport` usage) so no unauthenticated connection can
  ever happen; KLAP v1/v2 and TPAP are unchanged. Works on both python-kasa
  0.10.2 and 0.11.0.1, verified by a simulated-device end-to-end suite
  (`tests/`), and installs from HACS as a custom repository. Synced with
  upstream through its v1.1.2 infographic release.
- 1.1.2 — fixed a bug from 1.1.1 where a device that fails every fallback and
  has no entry is logged in once more during startup, so a device with a
  per-device cloud secret (K120, HS200 EU) could burn 2 lockout warnings a
  session. 1.1.2 is the version to install.
  Use this instead of 1.1.0 or 1.1.1.
- 1.1.1 — a `SMART.*` device that fails its login is only offered a TPAP
  login when it reports it knows the login (`method: "TPAP"`). The 1.1.0
  probe sent a bare `login/discover` question, which HS200(US) firmware
  5.26 answers by counting it as a bad login — one such question per failed
  startup, which reached a device's lockout threshold in an afternoon of
  restarts. 1.1.1 asks the question once per session, and leaves a device
  that refuses the account alone for 6 hours. Use this instead of 1.1.0.
- 1.1.0 — a TPAP fallback: a `SMART.*` device that fails its KLAP or AES
  login is re-logged-in with a TPAP (SPAKE2) handshake using the account in
  `configuration.yaml`, in memory only. The TPAP code is from the unmerged
  python-kasa pull request #1592 and is GPL-3.0-or-later.
- 1.0.1 — a `SMART.*` device that fails its KLAP or AES login is left alone,
  with a one-time warning; it is not retried as a legacy IOT device (which
  would burn a bad login toward a lockout) and it is not offered the
  unauthenticated XOR fallback, which it cannot use.
- 1.0.0 — the initial workaround: a v2-hash retry after a KLAP failure, a
  device-type query for IOT devices, and the unauthenticated XOR fallback.

Full details are in [CHANGELOG.md](CHANGELOG.md).

## License

MIT for the component itself, except `tpap/`, which is
GPL-3.0-or-later (copied from the unmerged python-kasa pull request #1592).
See [LICENSE](LICENSE).
