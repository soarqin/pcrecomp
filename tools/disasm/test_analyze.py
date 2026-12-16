#!/usr/bin/env python3
"""Input validation tests for the 16-bit DOS MZ analyzer.

Run: python3 tools/disasm/test_analyze.py
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import Analyzer, load_mz  # noqa: E402


def mz_image(*, signature=b'MZ', pages=1, last_page=64, header_paras=2,
             size=64):
    data = bytearray(size)
    if size >= 2:
        data[:2] = signature
    if size >= 10:
        struct.pack_into('<HHH', data, 2, last_page, pages, 0)
        struct.pack_into('<H', data, 8, header_paras)
    return bytes(data)


def rejects(data, message):
    try:
        Analyzer(data)
    except ValueError as exc:
        assert message in str(exc), (message, str(exc))
    else:
        raise AssertionError(f'expected ValueError containing {message!r}')


def test_load_mz():
    data = bytearray(mz_image() + b'overlay')
    struct.pack_into('<H', data, 6, 1)
    struct.pack_into('<6H', data, 14, 2, 0x1234, 0, 7, 1, 28)
    struct.pack_into('<HH', data, 28, 14, 1)
    struct.pack_into('<H', data, 62, 0xFFF0)
    original = bytes(data)
    assert load_mz(data, 0x20) == (bytes(30) + b'\x10\0', 0x22, 0x1234, 0x21, 7)
    assert data == original
    assert load_mz(mz_image(last_page=512, size=512), 0)[0] == bytes(480)
    for pos, value, error in [(24, 26, 'table'), (24, 29, 'table'), (28, 15, 'outside image')]:
        bad = bytearray(data)
        struct.pack_into('<H', bad, pos, value)
        try:
            load_mz(bad, 0x20)
        except ValueError as exc:
            assert error in str(exc), exc
        else:
            raise AssertionError(error)


def main():
    test_load_mz()
    # A 32-byte DOS header and 32-byte load module, matching the MZ size rules.
    analyzer = Analyzer(mz_image())
    assert analyzer.hdr_size == 32
    assert analyzer.img_size == 64
    full_page = Analyzer(mz_image(last_page=0, size=512))
    assert full_page.img_size == 512

    rejects(b'MZ', 'truncated MZ header')
    rejects(mz_image(signature=b'NE'), 'not an MZ executable')
    rejects(mz_image(pages=0), 'page count is zero')
    rejects(mz_image(last_page=513), 'exceeds 512')
    rejects(mz_image(header_paras=1), 'under 2 paragraphs')
    rejects(mz_image(pages=1, last_page=16, header_paras=2),
            'header extends past image')
    rejects(mz_image(size=48), 'declared image exceeds file size')

    print('analyze: ok (MZ headers and relocation)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
