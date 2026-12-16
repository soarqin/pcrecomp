"""Discover real-mode basic blocks in a relocated image, without assuming
function boundaries, prologues, or a particular overlay manager.

Addresses are (CS, IP) pairs. Keep aliases distinct for near branches.
Instruction.offset is the linear guest address, Instruction.address the IP.
"""
# Copyright (c) 2026 DOS Ports contributors. MIT license, see LICENSE.

import struct

from decode16 import Decoder, OpType


RETURNS = ('ret', 'retf', 'iret')
TRANSFERS = ('call', 'call far', 'jmp', 'jmp far')
LOOPS = ('loop', 'loopz', 'loopnz', 'jcxz')


def conditional(m):
    return m in LOOPS or (m.startswith('j') and m not in TRANSFERS)


def near_table(data, cs, offset, count, stride=2):
    """Read count near pointers at an image-relative byte offset, as CS:IP roots."""
    if offset < 0 or count < 0 or stride < 2:
        raise ValueError('invalid near pointer table')
    if count and offset + (count - 1) * stride + 2 > len(data):
        raise ValueError(f'near pointer table outside image at {offset:#x}')
    for n in range(count):
        ip, = struct.unpack_from('<H', data, offset + n * stride)
        yield cs, ip


def _dos_exit(vector, previous):
    # Only infer AH from the preceding instruction on this path. A jump
    # directly to INT 21h can still enter it with another function number.
    if vector == 0x20:
        return True
    if vector != 0x21 or previous is None or previous.mnemonic != 'mov':
        return False
    dst, src = previous.op1, previous.op2
    if dst.type == OpType.REG8 and dst.reg == 4:  # AH
        return src.type == OpType.IMM8 and src.disp == 0x4C
    return (dst.type == OpType.REG16 and dst.reg == 0 and  # AX
            src.type == OpType.IMM16 and src.disp >> 8 == 0x4C)


def discover(module, base, data, heads, *, indirect=None, replace=None):
    """Return (instructions by CS:IP, block heads) for a DOS load image.

    module labels diagnostics. base is the segment at data[0]. Supply roots
    for handlers and address-taken code. indirect(cs, inst, add) can enqueue
    computed targets with add(cs, ip). replace(cs, inst) may return a pair
    (byte length, body) for a custom terminator that resumes after the span.
    """
    heads = set(heads)
    pending = list(heads)
    decoders = {}
    code = {}

    def add(cs, ip):
        if (cs, ip) not in heads:
            heads.add((cs, ip))
            pending.append((cs, ip))

    while pending:
        cs, ip = pending.pop()
        start = (cs - base) * 16
        if not (base <= cs <= 0xFFFF and 0 <= ip <= 0xFFFF and start + ip < len(data)):
            raise ValueError(f'{module}: out-of-image target {cs:04x}:{ip:04x}')
        if cs not in decoders:
            decoders[cs] = Decoder(data[start:start + 65536], base_offset=cs * 16)
        decoder = decoders[cs]
        previous = None
        while True:
            if (cs, ip) in code:
                # A second entry to a previously inferred DOS exit.
                inst = code[cs, ip]
                if inst.mnemonic == 'int' and not _dos_exit(inst.op1.disp, previous):
                    add(cs, (ip + inst.length) & 0xFFFF)
                break
            decoder.pos = ip
            inst = decoder.decode_one()
            if not inst or inst.mnemonic in ('db', '?'):
                raise ValueError(f'{module}: cannot decode {cs:04x}:{ip:04x}')
            code[cs, ip] = inst
            patch = replace(cs, inst) if replace else None
            if patch is not None:
                length, inst.body = patch
                if length <= 0 or ip + length > len(decoder.data):
                    raise ValueError(f'{module}: invalid patch at {cs:04x}:{ip:04x}')
                inst.length = length
                inst.mnemonic = 'patch'
                add(cs, (ip + length) & 0xFFFF)
                break
            m, op = inst.mnemonic, inst.op1
            nxt = (ip + inst.length) & 0xFFFF
            if m in RETURNS:
                break
            if m in TRANSFERS:
                if op.type == OpType.FAR:
                    add(op.far_seg, op.disp)
                elif op.type in (OpType.REL8, OpType.REL16):
                    add(cs, op.disp)
                elif indirect:
                    indirect(cs, inst, add)
                if m.startswith('call'):
                    add(cs, nxt)
                break
            if conditional(m):
                add(cs, op.disp)
                add(cs, nxt)
                break
            if m == 'int':
                if not _dos_exit(op.disp, previous):
                    add(cs, nxt)
                break
            previous, ip = inst, nxt
    return code, heads
