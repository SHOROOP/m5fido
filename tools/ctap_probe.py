#!/usr/bin/env python3
"""Browser-free FIDO2 BLE smoke test for the M5Stick FIDO2 firmware.

Install the only dependency:

    python -m pip install "bleak>=1.0"

Run (optionally pass the device name or its BLE address):

    python tools/ctap_probe.py
    python tools/ctap_probe.py "M5Stick FIDO2"
    python tools/ctap_probe.py AA:BB:CC:DD:EE:FF

The script connects and pairs over standard FIDO GATT, reads Control Point
Length and Service Revision, sends one CTAP2 authenticatorGetInfo request in a
CMD_MSG initiating frame, reassembles the fragmented status notification and
checks that the response advertises FIDO_2_0, BLE transport and ES256 (alg -7).
It sends no PIN, credential or other sensitive data. On Windows, the OS can
own the FIDO service 0xFFFD and deny direct GATT access; use Linux/BlueZ if
that occurs.
"""

import argparse
import asyncio
import sys

try:
    from bleak import BleakClient, BleakScanner
except ImportError:
    print("Missing dependency. Install it with: python -m pip install bleak")
    raise SystemExit(1)


DEVICE_NAME = "M5Stick FIDO2"

# Firmware advertises the 16-bit FIDO service 0xFFFD; the characteristics use
# the FIDO Alliance UUIDs below.
CONTROL_POINT_UUID = "F1D0FFF1-DEAA-ECEE-B42F-C9BA7ED623BB"
STATUS_UUID = "F1D0FFF2-DEAA-ECEE-B42F-C9BA7ED623BB"
LENGTH_UUID = "F1D0FFF3-DEAA-ECEE-B42F-C9BA7ED623BB"
REVISION_UUID = "F1D0FFF4-DEAA-ECEE-B42F-C9BA7ED623BB"

CMD_MSG = 0x83
GET_INFO_CBOR = bytes.fromhex("A1 01 04")  # CBOR {1: 4}
EXPECTED_LENGTH = 0x0200
EXPECTED_REVISION = 0x20


class MessageAssembler:
    """Reassembles FIDO BLE notification frames into one CTAP response."""

    def __init__(self):
        self.cmd = None
        self.expected = None
        self.payload = bytearray()
        self.next_seq = 0
        self.frames = []

    def feed(self, frame):
        frame = bytes(frame)
        if not frame:
            return None
        self.frames.append(frame)
        if frame[0] & 0x80:
            # Initiating frame: 0x83 | 16-bit big-endian payload length | data.
            if len(frame) < 3:
                raise ValueError("truncated initiating frame: %s" % frame.hex())
            self.cmd = frame[0]
            self.expected = int.from_bytes(frame[1:3], "big")
            self.payload = bytearray(frame[3:])
            self.next_seq = 0
        else:
            if self.expected is None:
                return None  # Ignore a stray continuation before any init.
            if frame[0] != self.next_seq:
                raise ValueError(
                    "unexpected sequence %d (wanted %d)"
                    % (frame[0], self.next_seq)
                )
            self.next_seq = (self.next_seq + 1) & 0x7F
            self.payload.extend(frame[1:])
        if self.expected is not None and len(self.payload) >= self.expected:
            return (
                self.cmd,
                bytes(self.payload[: self.expected]),
                list(self.frames),
            )
        return None


async def find_device(target):
    """Return a discovered BLEDevice, or the raw target string as a fallback."""
    for device in await BleakScanner.discover(timeout=5.0):
        name = device.name or ""
        if target.lower() in (name.lower(), str(device.address).lower()):
            return device
    print("Warning: %r not found by scanning; trying it as a direct address." % target)
    return target


def has_alg_minus_7(cbor):
    """Look for CBOR text(3) 'alg' followed by the negative integer -7 (0x26)."""
    marker = b"\x63alg"
    offset = 0
    while True:
        position = cbor.find(marker, offset)
        if position < 0:
            return False
        value_index = position + len(marker)
        if value_index < len(cbor) and cbor[value_index] == 0x26:
            return True
        offset = position + 1


def report(label, ok, detail):
    print("  [%s] %s: %s" % ("OK" if ok else "FAIL", label, detail))
    return ok


async def probe(target):
    device = await find_device(target)
    shown = getattr(device, "address", None) or str(device)
    print("Connecting to %s ..." % shown)

    async with BleakClient(device, timeout=30.0, pair=True) as client:
        length_raw = bytes(await client.read_gatt_char(LENGTH_UUID))
        revision_raw = bytes(await client.read_gatt_char(REVISION_UUID))
        print("Control Point Length: %s" % length_raw.hex(" "))
        print("Service Revision:     %s" % revision_raw.hex(" "))

        assembler = MessageAssembler()
        done = asyncio.Event()
        result = {}

        def on_status(_sender, data):
            if done.is_set():
                return
            try:
                assembled = assembler.feed(data)
            except ValueError as exc:
                result["error"] = str(exc)
                done.set()
                return
            if assembled is not None:
                result["message"] = assembled
                done.set()

        await client.start_notify(STATUS_UUID, on_status)
        try:
            initiating = bytes([CMD_MSG]) + len(GET_INFO_CBOR).to_bytes(
                2, "big"
            ) + GET_INFO_CBOR
            print("Request frame:        %s" % initiating.hex(" "))
            await client.write_gatt_char(CONTROL_POINT_UUID, initiating,
                                         response=False)
            await asyncio.wait_for(done.wait(), timeout=10.0)
        except asyncio.TimeoutError:
            print("ERROR: no status notification within 10 s")
            return False
        finally:
            await client.stop_notify(STATUS_UUID)

    if "error" in result:
        print("ERROR: reassembly failed: %s" % result["error"])
        return False
    if "message" not in result:
        print("ERROR: no complete response received")
        return False

    cmd, payload, frames = result["message"]
    print("Received %d fragment(s):" % len(frames))
    for index, frame in enumerate(frames):
        print("  frame %d: %s" % (index, frame.hex(" ")))
    status = payload[0] if payload else None
    cbor = payload[1:] if payload else b""
    print("Response cmd:    0x%02X" % cmd)
    print("Response frame:  0x%02X || %s" % (cmd, payload.hex(" ")))
    print("CTAP status:     0x%02X" % status if status is not None
          else "CTAP status:     <missing>")
    print("getInfo CBOR:    %s" % cbor.hex(" "))

    checks = [
        report("length 0x0200",
               length_raw[:2] == EXPECTED_LENGTH.to_bytes(2, "big"),
               length_raw.hex(" ")),
        report("revision 0x20", revision_raw[:1] == bytes([EXPECTED_REVISION]),
               revision_raw.hex(" ")),
        report("CMD_MSG response", cmd == CMD_MSG, "0x%02X" % cmd),
        report("CTAP status OK", status == 0x00,
               "0x%02X" % status if status is not None else "missing"),
        report("FIDO_2_0", b"FIDO_2_0" in cbor,
               "present" if b"FIDO_2_0" in cbor else "absent"),
        report("ble transport", b"\x63ble" in cbor,
               "present" if b"\x63ble" in cbor else "absent"),
        report("alg -7 (ES256)", has_alg_minus_7(cbor),
               "present" if has_alg_minus_7(cbor) else "absent"),
    ]
    return all(checks)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "target",
        nargs="?",
        default=DEVICE_NAME,
        help="BLE device name or address (default: %s)" % DEVICE_NAME,
    )
    args = parser.parse_args()
    try:
        ok = asyncio.run(probe(args.target))
    except Exception as exc:  # noqa: BLE001 - user-facing hardware script
        print("ERROR: %s" % exc)
        return 1
    if ok:
        print("PASS: FIDO2 BLE getInfo smoke test succeeded")
        return 0
    print("FAIL: FIDO2 BLE getInfo smoke test failed")
    return 1


if __name__ == "__main__":
    sys.exit(main())
