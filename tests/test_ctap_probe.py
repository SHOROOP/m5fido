import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools import ctap_probe
from tools.ctap_probe import CMD_MSG, MessageAssembler


class MessageAssemblerTest(unittest.TestCase):
    def test_initiating_command_keeps_high_bit(self):
        assembler = MessageAssembler()
        result = assembler.feed(bytes([CMD_MSG, 0x00, 0x01, 0x00]))
        self.assertIsNotNone(result)
        self.assertEqual(result[0], CMD_MSG)
        self.assertEqual(result[1], b"\x00")


class PairingProbeTest(unittest.IsolatedAsyncioTestCase):
    async def test_probe_pairs_before_gatt_access(self):
        cbor = b"FIDO_2_0\x63ble\x63alg\x26"

        class FakeClient:
            def __init__(self):
                self.events = []
                self.callback = None

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_args):
                return None

            async def pair(self):
                self.events.append("pair")
                return None

            async def read_gatt_char(self, uuid):
                self.events.append("read")
                if uuid == ctap_probe.LENGTH_UUID:
                    return b"\x02\x00"
                return b"\x20"

            async def start_notify(self, _uuid, callback):
                self.callback = callback

            async def stop_notify(self, _uuid):
                pass

            async def write_gatt_char(self, _uuid, _data, response=False):
                self.events.append("write")
                payload = b"\x00" + cbor
                frame = (bytes([CMD_MSG]) + len(payload).to_bytes(2, "big")
                         + payload)
                self.callback(None, frame)

        client = FakeClient()

        async def fake_find_device(_target):
            return object()

        with patch.object(ctap_probe, "find_device", fake_find_device), \
                patch.object(
                    ctap_probe, "BleakClient", return_value=client
                ) as client_type:
            self.assertTrue(await ctap_probe.probe("device"))
        self.assertTrue(client_type.call_args.kwargs.get("pair"))
        self.assertNotIn("pair", client.events)


if __name__ == "__main__":
    unittest.main()
