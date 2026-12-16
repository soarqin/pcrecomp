"""Run with python tools/disasm/test_blocks16.py. All images are synthetic."""

import unittest

from blocks16 import discover, near_table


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
        for end in ('cd20', 'b8 074c cd21', 'b4 4c cd21'):
            self.decode(end)
        for image, roots, resume in [('b8 4c4c cd10 c3', (0,), 5),
                                     ('b8 4c4c cd21 c3', (0, 3), 5),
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
