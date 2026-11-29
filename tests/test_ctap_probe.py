import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools.ctap_probe import CMD_MSG, MessageAssembler


class MessageAssemblerTest(unittest.TestCase):
    def test_initiating_command_keeps_high_bit(self):
        assembler = MessageAssembler()
        result = assembler.feed(bytes([CMD_MSG, 0x00, 0x01, 0x00]))
        self.assertIsNotNone(result)
        self.assertEqual(result[0], CMD_MSG)
        self.assertEqual(result[1], b"\x00")


if __name__ == "__main__":
    unittest.main()
