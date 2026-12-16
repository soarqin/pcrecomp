"""Run with python tools/disasm/test_blocks16.py. All images are synthetic."""

import unittest

from blocks16 import ax_switch_count, discover, near_table
from decode16 import Decoder


class Blocks(unittest.TestCase):
    def decode(self, hex_bytes, roots=(0,), **kwargs):
        return discover('test', 0x100, bytes.fromhex(hex_bytes),
                        [(0x100, ip) for ip in roots], **kwargs)

    def test_targets(self):
        # Call a second segment, then jump back into the first block.
        code, heads = self.decode('90 90 9a 0000 0101 75 f8 c3' + ' 00' * 6 + ' cb')
        self.assertEqual(heads, {(0x100, ip) for ip in (0, 1, 7, 9)} | {(0x101, 0)})
        self.assertEqual(code[0x101, 0].offset, 0x1010)
        self.assertEqual(code[0x101, 0].address, 0)

    def test_table(self):
        data = bytes.fromhex('0100 ff 0300')
        self.assertEqual(list(near_table(data, 2, 0, 2, 3)), [(2, 1), (2, 3)])
        with self.assertRaises(ValueError):
            list(near_table(data, 2, 0, 3))

    def test_switch_from_indirect_hook(self):
        # The table is relative to CS, one paragraph into the image.
        # JA skips the inline table, and entries 0 and 1 return separately.
        data = bytes(16) + bytes.fromhex('3d 0100 77 0c d1e0 93 2effa7 0d00 1200 1300 c3 c3 c3')

        def indirect(cs, inst, add):
            count = ax_switch_count(data, 0x100, inst)
            self.assertEqual(count, 2)
            for target in near_table(data, cs, 16 + inst.op1.disp, count):
                add(*target)

        code, heads = discover('test', 0x100, data, [(0x101, 0)], indirect=indirect)
        self.assertEqual(heads, {(0x101, ip) for ip in (0, 5, 17, 18, 19)})
        self.assertNotIn((0x101, 13), code)

    def test_switch_guard(self):
        def count(guard, jump='2effa7 0002', start=0):
            data = bytes.fromhex(guard + ' d1e0 93 ' + jump)
            decoder = Decoder(data[start:], base_offset=0x1000 + start)
            decoder.pos = len(bytes.fromhex(guard)) + 3 - start
            return ax_switch_count(data, 0x100, decoder.decode_one())

        self.assertEqual(count('3d 0a01 76 03 e9 0004'), 267)
        self.assertIsNone(count('3d 0100 76 02 e9 0004'))
        self.assertIsNone(count('3d 0100 77 00'))
        self.assertIsNone(count('3d 0100 76 03 e9 0300'))
        self.assertIsNone(count('3d 0100 77 20', 'ffa7 0002'))  # DS
        self.assertIsNone(count('3d 0100 77 20', '2effa0 0002'))  # BX+SI
        self.assertIsNone(count('3d 0100 77 20', '2eff97 0002'))  # CALL
        self.assertIsNone(count('90 ' * 13 + '3d 0100 77 20', start=16))
        with self.assertRaisesRegex(ValueError, 'wraps'):
            count('3d 0100 77 20', '2effa7 feff')

    def test_noreturn_calls(self):
        # Keep the callee, omit only the fallthrough, even for indirect calls.
        sites = {(0x100, 0)}
        code, heads = self.decode('e8 0100 90 c3', noreturn_calls=sites)
        self.assertEqual(heads, {(0x100, 0), (0x100, 4)})
        self.assertNotIn((0x100, 3), code)
        _, heads = self.decode('ff d0', noreturn_calls=sites)
        self.assertEqual(heads, sites)
        # A separate path can still branch to the instruction after the call.
        _, heads = self.decode('ff d0 c3 eb fd', roots=(0, 3), noreturn_calls=sites)
        self.assertIn((0x100, 2), heads)

    def test_indirect_and_replacement(self):
        def indirect(cs, inst, add):
            self.assertEqual(inst.mnemonic, 'call')
            add(cs, 5)

        def replace(cs, inst):
            if inst.address == 2:
                return 2, 'custom'

        code, heads = self.decode('ff d0 90 ff c3 cf', indirect=indirect, replace=replace)
        self.assertEqual(heads, {(0x100, ip) for ip in (0, 2, 4, 5)})
        self.assertEqual(code[0x100, 2].body, 'custom')
        self.assertNotIn((0x100, 3), code)

    def test_int(self):
        for end in ('cd20', 'b8 074c cd21', 'b4 4c cd21', 'b4 31 cd21', 'b8 0731 cd21'):
            self.decode(end)
        for image, roots, resume in [('b8 4c4c cd10 c3', (0,), 5),
                                     ('b8 4c4c cd21 c3', (0, 3), 5),
                                     ('b4 31 cd21 c3', (0, 2), 4),
                                     ('b4 09 cd21 c3', (0,), 4)]:
            _, heads = self.decode(image, roots)
            self.assertIn((0x100, resume), heads)

    def test_bounds(self):
        with self.assertRaisesRegex(ValueError, 'test.*0100:0001'):
            self.decode('90 b8')
        with self.assertRaisesRegex(ValueError, 'test.*0100:ffff'):
            self.decode('eb fd')
        with self.assertRaisesRegex(ValueError, 'invalid patch'):
            self.decode('90', replace=lambda cs, inst: (2, ''))


if __name__ == '__main__':
    unittest.main()
