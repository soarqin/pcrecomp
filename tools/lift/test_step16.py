"""Run with python tools/lift/test_step16.py. All images are synthetic."""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'disasm'))

from blocks16 import discover, stack_interrupt, writable_far
from step16 import lift_blocks


def lift(hex_bytes, **kwargs):
    code, heads = discover('test', 0x100, bytes.fromhex(hex_bytes), [(0x100, 0)], **kwargs)
    return {(cs, ip): body for cs, ip, body in lift_blocks(code, heads, interrupt='trap')}


class Step(unittest.TestCase):
    def test_calls(self):
        blocks = lift('e8 0100 c3 9a 0000 0101 cb' + ' 00' * 6 + ' ca 0400')
        self.assertEqual(blocks[0x100, 0], 'cpu->ip=4;push16(cpu,3);')
        self.assertIn('push16(cpu,cpu->cs);push16(cpu,9);cpu->cs=257;', blocks[0x100, 4])
        self.assertEqual(blocks[0x101, 0], 'cpu->ip=pop16(cpu);cpu->cs=pop16(cpu);cpu->sp+=4;')
        body = lift('ff 1e 0001 c3')[0x100, 0]
        self.assertLess(body.index('mem_read32'), body.index('push16'))
        self.assertIn('cpu->cs=target>>16;', body)

    def test_split_block_and_counter(self):
        blocks = lift('90 90 67 e2 fc c3')
        self.assertTrue(blocks[0x100, 0].endswith('cpu->ip=1;'))
        self.assertIn('(--cpu->ecx)?1:5;', blocks[0x100, 1])
        self.assertIn('if (zf(cpu)) break;', lift('f2 ae c3')[0x100, 0])
        self.assertNotIn('while', lift('f3 c3')[0x100, 0])

    def test_writable_far(self):
        blocks = lift('9a 0000 0000 2e ea 0000 0000', replace=lambda cs, i: writable_far(i))
        call, jump = blocks[0x100, 0], blocks[0x100, 5]
        self.assertLess(call.index('mem_read32(cpu,cpu->cs,0x1)'), call.index('push16'))
        self.assertIn('push16(cpu,cpu->cs);push16(cpu,5);cpu->cs=target>>16;', call)
        self.assertIn('mem_read32(cpu,cpu->cs,0x7)', jump)
        self.assertIn('cpu->ip=(uint16_t)target;cpu->cs=target>>16;', jump)
        self.assertNotIn('push16', jump)

    def test_stack_interrupt(self):
        for offset, expr in [(-12, 'cpu->bp - 0xC'), (6, 'cpu->bp + 0x6')]:
            def replace(cs, inst):
                if inst.address == 0:
                    stack_interrupt(inst, offset)

            body = lift('ff 5e fc c3', replace=replace)[0x100, 0]
            self.assertEqual(body, f'cpu->ip=3; trap(cpu,mem_read8(cpu, cpu->ss, (uint16_t)({expr})));')

    def test_interrupt(self):
        blocks = lift('cd 10 cf')
        self.assertEqual(blocks[0x100, 0], 'cpu->ip=2; trap(cpu,16);')
        self.assertTrue(blocks[0x100, 2].endswith('cpu->flags=pop16(cpu);'))

    def test_writes(self):
        # A byte store to the high half changes the whole immediate.
        body = lift('2e a2 0600 b9 0000 c3')[0x100, 0]
        self.assertIn('mem_read16(cpu, cpu->cs, 0x5)', body)
        self.assertNotIn('mem_read16', lift('a2 0500 b9 0000 c3')[0x100, 0])
        with self.assertRaisesRegex(ValueError, '0100:0004.*sign-extended'):
            lift('2e a2 0600 83 c0 00 c3')

    def test_errors_and_hooks(self):
        with self.assertRaisesRegex(ValueError, '0100:0000'):
            lift('66 c3')
        blocks = lift('90 c3', replace=lambda cs, i: (1, 'cpu->ip=1;') if not i.address else None)
        self.assertEqual(blocks[0x100, 0], 'cpu->ip=1;')


if __name__ == '__main__':
    unittest.main()
