"""Run with python tools/lift/test_step32.py. No game image required."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "disasm"))

from blocks32 import discover
from step32 import Step32


def decode(code, *offsets):
    data = bytes.fromhex(code)
    return discover(data, 0x1000, 0x1000 + len(data), {0x1000, *(0x1000 + o for o in offsets)})


def emit(code):
    return " ".join(Step32().lift(decode(code)[0x1000]))


class Discovery(unittest.TestCase):
    def test_split_backedge(self):
        blocks = decode("90 90 75 fd c3")
        self.assertEqual(list(blocks), [0x1000, 0x1001, 0x1004])
        self.assertEqual(list(map(len, blocks.values())), [1, 2, 1])
        self.assertIn("return 0x1001u;", list(Step32().lift(blocks[0x1000])))

    def test_overlapping_test_and_mov(self):
        # 66 A9 B0 01 tests AX. B0 01 is an alternate entry, MOV AL,1.
        blocks = decode("66 a9 b0 01 90 c3", 2)
        self.assertEqual(list(blocks), [0x1000, 0x1002, 0x1004])
        self.assertEqual([b[0].mnemonic for b in blocks.values()], ["test", "mov", "nop"])

    def test_call_target_and_return_address(self):
        self.assertEqual(list(decode("e8 01 00 00 00 c3 c3")), [0x1000, 0x1005, 0x1006])
        self.assertEqual(list(decode("ff 20")), [0x1000])

    def test_range_and_decode_errors(self):
        for code in ("eb 01", "90 0f", "90", "ea 00 10 00 00 08 00"):
            with self.subTest(code=code), self.assertRaises(ValueError):
                decode(code)


class Step(unittest.TestCase):
    def test_indirect_call_uses_old_esp(self):
        self.assertEqual(
            emit("ff 14 24 c3"), "next = MEM32(esp); PUSH32(esp, 0x1003u); return next;"
        )

    def test_branch_uses_saved_flags(self):
        self.assertIn("CC_E", emit("74 fe c3"))
        self.assertIn("--ecx", emit("e2 fe c3"))
        self.assertIn("SET_LO16(ecx", emit("67 e2 fd c3"))

    def test_interrupt_and_frame(self):
        self.assertIn("recomp_int(0x21)", emit("cd 21 c3"))
        self.assertIn("recomp_set_if", emit("cf"))
        self.assertIn("esp += 12", emit("cf"))
        self.assertIn("esp += 10", emit("ca 02 00"))
        with self.assertRaises(ValueError):
            emit("66 c3")
        self.assertIn("esp += 4", emit("f3 c3"))
        self.assertIn("esp += 106", emit("c2 66 00"))
        with self.assertRaises(ValueError):
            emit("f3 66 c3")

    def test_selector_instructions(self):
        self.assertIn("if (_ok) eax = _limit", emit("0f 03 c1 c3"))
        self.assertIn("dos32_selector_limit", emit("0f 00 e0 c3"))

    def test_string_comparison_flags(self):
        for code, shift in (("a6", 24), ("f3 a6", 24), ("66 f2 af", 16)):
            body = emit(code + " c3")
            self.assertIn(f"_flag_a = _a << {shift}", body)
            self.assertIn(f"FK_NARROW(FK_CMP, {shift})", body)
            self.assertIn("CMP_B(_a, _b)", body)
        self.assertIn("if (ecx)", emit("f3 a6 c3"))
        self.assertIn("_flag_k = FK_CMP;", emit("f2 af c3"))

    def test_signed_multiply_overflow(self):
        for code, width in (("6b c0 ff", 32), ("66 0f af c1", 16)):
            body = emit(code + " c3")
            self.assertIn(f"(int64_t)(int{width}_t)", body)
            self.assertIn(f"_cf = _product != (int{width}_t)_product", body)
            self.assertIn("_cf ? 0x801u", body)


if __name__ == "__main__":
    unittest.main()
