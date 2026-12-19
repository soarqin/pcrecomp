"""Run with python tools/lift/test_step32.py. No game image required."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "disasm"))

from blocks32 import audit_switch_tables, discover, interrupt_stubs, watcom_frames, watcom_stack_checks
from step32 import Step32


def decode(code, *offsets):
    data = bytes.fromhex(code)
    return discover(data, 0x1000, 0x1000 + len(data), {0x1000, *(0x1000 + o for o in offsets)})


def emit(code):
    return " ".join(Step32().lift(decode(code)[0x1000]))


class Discovery(unittest.TestCase):
    def test_isolated_loop_tails(self):
        # The first jump skips two complete back edges to the second NOP.
        code = bytes.fromhex("90 90 eb 07 eb fb e9 f6 ff ff ff c3")
        end = 0x1000 + len(code)
        self.assertEqual(list(discover(code, 0x1000, end, [0x1000])), [0x1000, 0x100b])
        blocks = discover(code, 0x1000, end, [0x1000], loop_tails_until=end)
        self.assertEqual(list(blocks), [0x1000, 0x1001, 0x1004, 0x1006, 0x100b])
        for a in (0x1004, 0x1006):
            self.assertEqual(blocks[a][0].get_branch_target(), 0x1001)
        # No partial matches, truncated jumps, forward edges or jumps into operands.
        for gap in ("eb fc cc", "eb fc e9", "eb 00", "eb fd", "eb fe"):
            data = bytes.fromhex(gap)
            code = bytes([0xeb, len(data)]) + data + b"\xc3"
            end = 0x1000 + len(code)
            blocks = discover(code, 0x1000, end, [0x1000], loop_tails_until=end)
            self.assertEqual(list(blocks), [0x1000, end - 1])
        with self.assertRaisesRegex(ValueError, "loop tail range"):
            discover(code, 0x1000, end, [0x1000], loop_tails_until=end + 1)

    def test_watcom_frames(self):
        frame = bytes.fromhex("55 89 e5 81 ec 00 01 00 00")
        data = b"\x51\x56" + frame + b"\x50" + frame + frame
        self.assertEqual(list(watcom_frames(data, 0x1000, 0x1000 + len(data))),
                         [0x1000, 0x1015])
        self.assertEqual(list(watcom_frames(data, 0x1000, 0x101d)), [0x1000])
        with self.assertRaises(ValueError):
            list(watcom_frames(data, 0x1000, 0x1020))

    def test_watcom_stack_checks(self):
        data = bytes.fromhex("68 0a 00 00 00 e8 0a 00 00 00 68 10 00 00 00 e8 ec ff ff ff")
        scan = lambda end, addr: list(watcom_stack_checks(data, 0x1000, end, addr))
        self.assertEqual(scan(0x1014, 0x1014), [0x1000])
        self.assertEqual(scan(0x1014, 0x1000), [0x100a])
        self.assertEqual(scan(0x1013, 0x1000), [])
        with self.assertRaises(ValueError):
            scan(0x1015, 0x1000)

    def test_switch_table_audit(self):
        def audit(gap, **options):
            data = b"\xc3" + bytes.fromhex(gap) + b"\x90\xc3"
            end = 0x1000 + len(data)
            blocks = discover(data, 0x1000, end, (0x1000, end - 2))
            audit_switch_tables(data, 0x1000, end - 1, blocks, **options)

        audit("8d4000 00100000 0c100000")
        audit("8d4000 00100000")
        audit("0000")
        for pad in ("", "90", "8bc0", "8d4000", "00", "0000", "000000"):
            audit(pad + " 00100000", unaligned=True)
        with self.assertRaisesRegex(ValueError, "alignment"):
            audit("90 00100000")
        with self.assertRaisesRegex(ValueError, "alignment"):
            audit("cc 00100000", unaligned=True)
        with self.assertRaisesRegex(ValueError, "Missing switch target .*00001002"):
            audit("90 01100000", unaligned=True)
        with self.assertRaisesRegex(ValueError, "Unclassified"):
            audit("8bc0", unaligned=True)
        audit("fe", skip={0x1001})
        audit("123456 00100000", table_starts={0x1001: 0x1004})
        with self.assertRaisesRegex(ValueError, "alignment"):
            audit("123456 00100000")
        with self.assertRaisesRegex(ValueError, "Missing switch target .*00001004"):
            audit("8d4000 01100000")
        for gap in ("8d4000", "8d4000 001000"):
            with self.assertRaisesRegex(ValueError, "Unclassified"):
                audit(gap)
        with self.assertRaisesRegex(ValueError, "Unclassified"):
            audit("123456 00100000", table_starts={0x1001: 0x1000})
        with self.assertRaisesRegex(ValueError, "Invalid audit range"):
            audit_switch_tables(bytes(4), 0x1000, 0x1005, {})

    def test_zero_aligned_switch_tables(self):
        def audit(padding, table):
            code = b"\x90" * (3 - len(padding)) + b"\xc3"
            data = code + padding + table
            end = 0x1000 + len(data)
            blocks = discover(data, 0x1000, end, (0x1000,))
            audit_switch_tables(data, 0x1000, end, blocks)

        target = (0x1000).to_bytes(4, "little")
        for length in (1, 2, 3):
            audit(bytes(length), target * 2)
        with self.assertRaisesRegex(ValueError, "alignment"):
            audit(b"\0\x90", target)
        with self.assertRaisesRegex(ValueError, "Unclassified"):
            audit(bytes(2), target[:-1])
        with self.assertRaisesRegex(ValueError, "Missing switch target"):
            audit(bytes(3), target + (0x1001).to_bytes(4, "little"))

    def test_interrupt_stubs(self):
        for stride in (3, 4):
            code = b"".join(bytes([0xcd, n, 0xc3, 0x90][:stride]) for n in range(256))
            self.assertEqual(interrupt_stubs(code, 0x1000, 0x1000, stride)[-1],
                             0x1000 + 255 * stride)
            padded = code.replace(b"\xcd\x03\xc3", b"\xcc\x90\xc3")
            self.assertEqual(len(interrupt_stubs(padded, 0x1000, 0x1000, stride)), 256)
            with self.assertRaises(ValueError):
                interrupt_stubs(code.replace(b"\xcd\x04", b"\xcc\x90"), 0x1000, 0x1000, stride)
            with self.assertRaises(ValueError):
                interrupt_stubs(code[:-2], 0x1000, 0x1000, stride)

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

    def test_call_over_inline_data(self):
        data = bytes.fromhex("e8 02 00 00 00 0f 0b 5f c3")
        blocks = discover(data, 0x1000, 0x1009, [0x1000], noreturn_calls={0x1000})
        self.assertEqual(list(blocks), [0x1000, 0x1007])
        self.assertIn("PUSH32(esp, 0x1005u);", list(Step32().lift(blocks[0x1000])))

    def test_checked_call_sites(self):
        data = bytes.fromhex("e8 01 00 00 00 c3 c3")
        # An explicit root after a non-returning call is still reachable.
        blocks = discover(data, 0x1000, 0x1007, [0x1000, 0x1005], noreturn_calls={0x1000})
        self.assertEqual(list(blocks), [0x1000, 0x1005, 0x1006])
        with self.assertRaisesRegex(ValueError, "00001001"):
            discover(data, 0x1000, 0x1007, [0x1000], noreturn_calls={0x1001})

    def test_range_and_decode_errors(self):
        for code in ("eb 01", "90 0f", "90", "ea 00 10 00 00 08 00"):
            with self.subTest(code=code), self.assertRaises(ValueError):
                decode(code)


class Step(unittest.TestCase):
    def test_vga_byte_sites(self):
        code = "8a 03 88 07 0f b6 03 66 89 07 8a 03 c3"
        block = decode(code)[0x1000]
        step = Step32(vga_byte=lambda i, mem: i.address < 0x1007 and mem.base)
        out = " ".join(step.lift(block))
        self.assertEqual(out.count("recomp_vga_read8("), 2)
        self.assertEqual(out.count("recomp_vga_write8("), 1)
        self.assertIn("MEM16(", out)
        self.assertIn("MEM8(", out)
        self.assertNotIn("recomp_vga_", emit(code))

    def test_rotate_full_width_carry(self):
        # ROL AH,8 and ROR AX,16 feed a subsequent RCL, even for a
        # complete turn. RCL/RCR include CF as an extra bit.
        for code in ("c0 c4 08", "66 c1 c8 10"):
            result = emit(code + " d1 d6 c3").split("/*")[0]
            self.assertIn("& 31)", result)
            self.assertNotIn("%", result)
            self.assertIn("_cf = _rb", result)
        self.assertIn("% 9u", emit("c0 d4 09 c3"))
        self.assertIn("% 17u", emit("66 c1 d8 11 c3"))

    def test_fprem_status(self):
        for code in ("d9 f8", "d9 f5"):
            result = emit(code + " df e0 c3")
            self.assertIn("remquo", result)
            self.assertIn("(_q & 4) << 6", result)
            self.assertIn("(_q & 2) << 13", result)
            self.assertIn("(_q & 1) << 9", result)
            self.assertEqual("--_q" in result, code == "d9 f8")

    def test_aam(self):
        self.assertIn("((_al / 10u) << 8) | (_al % 10u)", emit("d4 0a c3"))
        self.assertIn("FK_NARROW(FK_TEST, 24)", emit("d4 08 c3"))
        with self.assertRaises(ValueError):
            emit("d4 00 c3")

    def test_aad(self):
        for radix in (0, 10, 255):
            result = emit(f"d5 {radix:02x} c3")
            self.assertIn(f"SET_LO16(eax, (uint8_t)(_al + HI8(eax) * {radix}u))", result)
            self.assertIn("FK_NARROW(FK_TEST, 24)", result)

    def test_fpu_environment(self):
        self.assertIn("0u - (uint32_t)_fp_top", emit("d9 ee de d9 df e0 c3"))
        self.assertIn("0u - (uint32_t)_fp_top", emit("dd 38 c3"))
        self.assertIn("_fpu_cw |= 63", emit("d9 30 c3"))
        self.assertIn("fp_st80", emit("dd 30 c3"))
        self.assertIn("fp_ld80", emit("dd 20 c3"))
        with self.assertRaises(ValueError):
            emit("66 d9 30 c3")

    def test_narrow_shift_parity(self):
        for code in ("d0 e0 c3", "66 d1 e0 c3"):
            self.assertIn("recomp_parity8((uint8_t)", emit(code))

    def test_flat_control_registers(self):
        self.assertIn("eax = 0x11u", emit("0f 01 e0 c3"))
        self.assertIn("MEM16(DS_BASE + (eax)) = (uint16_t)(0x11u)", emit("0f 01 20 c3"))
        self.assertIn("eax = 0x11u", emit("0f 20 c0 c3"))
        self.assertIn("eax = 0u", emit("0f 20 d0 c3"))
        self.assertNotIn("unknown reg", emit("0f 20 d8 0f 22 d8 c3"))

    def test_ds_override_on_indirect_transfer(self):
        self.assertIn("next = MEM32(DS_BASE + (ebp + 0x76))", emit("3e ff 65 76"))
        self.assertEqual(list(decode("3e ff 10 c3")), [0x1000, 0x1003])

    def test_flat_far_transfer(self):
        call = decode("ff 1c 24 c3")[0x1000]
        with self.assertRaises(ValueError):
            list(Step32().lift(call))
        step = Step32(flat_far=True)
        self.assertEqual(" ".join(step.lift(call)),
                         "next = MEM32(esp); PUSH32(esp, _seg_cs); PUSH32(esp, 0x1003u); return next;")
        jump = decode("ff 28")[0x1000]
        self.assertEqual(" ".join(step.lift(jump)), "next = MEM32(DS_BASE + (eax)); return next;")

    def test_guest_idtr(self):
        block = decode("0f 01 0c 24 c3")[0x1000]
        with self.assertRaises(ValueError):
            list(Step32().lift(block))
        body = " ".join(Step32(idtr=(0x12345678, 0x7ff)).lift(block))
        self.assertIn("_addr = esp;", body)
        self.assertIn("MEM16(_addr) = 0x7ffu; MEM32(_addr + 2) = 0x12345678u;", body)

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
