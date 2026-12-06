# kasa_klap_fix

**Kasa KLAP Fix (XOR-free)** — a fork of
[tnummy/homeassistant-kasa-klap-fix](https://github.com/tnummy/homeassistant-kasa-klap-fix)
at v1.1.2, released as v2.0.0 and developed independently from there.

Makes Kasa devices work in Home Assistant when KLAP authentication fails with
"Device response did not match our challenge", despite correct credentials, or
when a firmware update (for example HS200 1.4.0) replaced KLAP with TPAP and the
device went unavailable.

## What it does

Patches python-kasa at runtime with two fallbacks, each used only after a
device's normal login fails:

1. **KLAP v1 -> v2 hashes.** Legacy IOT devices that took a firmware update keep
   the IOT command set but move to v2 hashing. python-kasa hard-codes
   `"IOT.KLAP": (IotProtocol, KlapTransport)` (v1), so they fail. Upstream
   PR #1731 only fixes devices reporting `lv >= 2`; devices signalling with
   `new_klap: 1` are missed because `EncryptionScheme` drops that field.

2. **TPAP.** If a `SMART.*` device fails its KLAP or AES login and confirms it
   knows the TPAP login, that connection is switched to the TPAP transport in
   `tpap/`. Needs the TP-Link account; see "TPAP fallback" below.

It also asks every IOT-family device what type it is before creating it, so
strips, dimmers and wall switches reached this way are not created as a plain
plug.

A device that fails every supported protocol is left unconnected, with a
one-time warning in the log: this fork never connects a device without
authenticating.

Each decision is made per live connection, not from a list of IP addresses,
so it survives DHCP reassignment. Devices that authenticate normally are never
touched and take no extra round trip.

## Install

1. Copy this folder to `<config>/custom_components/kasa_klap_fix/`
2. Add to `configuration.yaml`:

       kasa_klap_fix:

3. Restart Home Assistant.

That is the whole configuration. A device that needs the TPAP fallback
(firmware that replaced KLAP with TPAP, for example HS200 1.4.0) also needs
the account, below.

## TPAP fallback (v1.1.0)

HS200 firmware 1.4.0 (and other `SMART.*` Kasa/Tapo firmware) replaces KLAP and
AES with TPAP, which no released python-kasa speaks. Home Assistant then shows
the device as unavailable while its entry still says "loaded", and the log has
`responded with unexpected klap response b'<html>...200 OK...'`.

With the TP-Link account configured, this component logs in to those devices
with TPAP instead:

    kasa_klap_fix:
      username: !secret tplink_username
      password: !secret tplink_password

- Decided per connection: a device is only moved to TPAP after its normal
  login fails and it confirms it knows the TPAP login. Devices that still log
  in normally are not touched.
- The password is needed because TPAP proves knowledge of the real account
  password; the hash Home Assistant stores is not enough. It is used in memory
  only and is not written into the device's config entry.
- If a device refuses the account, it is left alone for 6 hours, because
  repeated refusals lock the device.
- `secrets.yaml` is a plaintext file on the Home Assistant host and is included
  in backups.
- The TPAP code in `tpap/` is copied from the unmerged python-kasa pull request
  #1592 and is GPL-3.0-or-later; the rest of the component is MIT. Remove this
  fallback once Home Assistant ships a python-kasa with TPAP support.
- Tested against HS200(US) hardware 5.26 on firmware 1.4.0 with python-kasa
  0.10.2. Other models are untested.

## Security note

This fork makes no unauthenticated connections. A device that the supported
protocols (KLAP v1, KLAP v2, TPAP) cannot reach is left unconnected rather
than connected over the legacy unencrypted one; such a device needs the
upstream component instead.

## Verifying

After restart, check Settings > System > Logs for lines like:

    kasa_klap_fix: patch applied (TP-Link account for TPAP: not configured)

    192.168.1.50 failed KLAP v1 and v2 authentication; the legacy
    unauthenticated protocol is not supported in this fork, so it will not
    connect unless a supported protocol works.

    192.168.1.60 failed its login (Credentials must be supplied) and no
    further protocol fallback applies; it will not connect unless a
    supported protocol works.

A device that recovered through the v2 retry logs its login normally; a device
moved to TPAP logs `... using a TPAP login with the configured TP-Link
account`. A device that will not connect logs one of the warnings above once
and is not retried in that session.
