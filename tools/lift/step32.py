"""One flat DOS32 block per dispatch, with real guest return addresses.

Use with blocks32.discover and recomp_types.h. The enclosing C function returns
uint32_t and supplies a uint32_t next, the usual flag and register bindings
(shared across steps), and dos32.h. CS and SS must stay flat. IRQs and far
callbacks return to their host through a flat frame.
"""

if __package__:
    from .lift32 import Lifter, _is_far_indirect
else:
    from lift32 import Lifter, _is_far_indirect


class Step32(Lifter):
    def __init__(self):
        super().__init__(dos=True, precise_carry=True, precise_sbb=True)
        # A selector loaded by another block may still be in effect.
        self._seg_fn = True

    def condition(self, i):
        m = i.mnemonic
        if m == "jecxz":
            return "!ecx"
        if m == "jcxz":
            return "!LO16(ecx)"
        if m.startswith("loop"):
            dec = "(SET_LO16(ecx, LO16(ecx) - 1), LO16(ecx))" if 0x67 in i.bytes[:-2] else "--ecx"
            if m == "loop":
                return dec
            cc = "je" if m in ("loope", "loopz") else "jne"
            return f"{dec} && ({self._make_condition(cc)})"
        cond = self._make_condition(m)
        if "unknown condition" in cond or "no flag state" in cond:
            raise ValueError(f"Unsupported condition at {i}")
        return cond

    def lift(self, block):
        """Yield statements executing a block and returning the next EIP."""
        if not block:
            raise ValueError("Empty block")
        self._flag_state = None
        self._prev_bytes = b""
        for i in block:
            m = i.mnemonic
            if i.is_ret or m == "iretd":
                if 0x66 in i.bytes[: len(i.bytes) - (3 if i.operands else 1)]:
                    raise ValueError(f"Non-flat return at {i}")
                size = {"ret": 4, "retn": 4, "retf": 8, "iretd": 12}[m]
                if i.operands:
                    size += i.operands[0].imm
                if m == "iretd":
                    yield "_flag_a = MEM32(esp + 8); _flag_b = 0; _flag_k = FK_EFLAGS;"
                    yield "_cf = _flag_a & 1; _df = (_flag_a & 1024) ? -1 : 1;"
                    yield "recomp_set_if(_flag_a & 512);"
                yield f"next = MEM32(esp); esp += {size}; return next;"
            elif i.is_call or i.is_uncond_jump:
                if _is_far_indirect(i) or i.operands[0].size != 4:
                    raise ValueError(f"Non-flat transfer at {i}")
                # Evaluate CALL [esp+disp] before changing the stack.
                yield f"next = {self._fmt_read(i.operands[0])};"
                if i.is_call:
                    yield f"PUSH32(esp, {i.end_address:#x}u);"
                yield "return next;"
            elif i.is_cond_jump:
                yield (
                    f"return ({self.condition(i)}) ? {i.get_branch_target():#x}u"
                    f" : {i.end_address:#x}u;"
                )
            elif m == "int3":
                yield "RECOMP_FLAGS_OUT(); RECOMP_REGS_OUT(); recomp_int(3);"
                yield "RECOMP_REGS_IN(); RECOMP_FLAGS_IN();"
                self._flag_state = None
            elif m in ("verr", "lsl"):
                sel = self._fmt_read(i.operands[-1])
                yield "{ uint32_t _limit;"
                yield f"  int _ok = dos32_selector_limit((uint16_t)({sel}), &_limit);"
                if m == "lsl":
                    yield f"  if (_ok) {self._fmt_write(i.operands[0], '_limit')};"
                yield "  _flag_a = (recomp_eflags(_flag_k, _flag_a, _flag_b, _cf, _df) & ~64u) | (_ok ? 64u : 0);"
                yield "  _flag_b = 0; _flag_k = FK_EFLAGS; }"
                self._flag_state = None
            else:
                for line in self.lift_instruction(i):
                    if "UNIMPLEMENTED" in line or "unknown condition" in line:
                        raise ValueError(f"{i}: {line}")
                    yield line
        if not (i.is_terminator or i.is_call or m == "iretd"):
            yield f"return {i.end_address:#x}u;"
