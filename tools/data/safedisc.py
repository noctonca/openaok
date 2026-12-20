"""Reads the code of a game protected by SafeDisc 1.30.

On such a CD, EMPIRES2.EXE is only a loader; the game itself is EMPIRES2.ICD,
whose .text and .data are enciphered with TEA (32 rounds, 64-bit blocks from
the start of each section) under a 128-bit key that is one 32-bit word four
times. The same word is XORed into the KERNEL32 and USER32 import thunks,
whose hint/name entries are enciphered byte by byte, each byte XORed with the
previous enciphered byte, starting from (key >> 24) ^ 0xAB. The key is the one
word that turns every such thunk into an entry naming an API.

Later SafeDisc versions derive the key differently and add a layer of their
own; for them no word decodes the imports and nothing is returned.
"""

import re
import struct

MASK = 0xFFFFFFFF
TEA_DELTA = 0x9E3779B9
TEA_ROUNDS = 32
NAME_SEED = 0xAB         # XORed into the key's top byte to start the names
MAX_NAME = 64            # longest API name looked for


def _sections(blob):
    """(name, virtual size, rva, raw size, raw offset) of each section."""
    pe = struct.unpack_from('<I', blob, 0x3c)[0]
    count = struct.unpack_from('<H', blob, pe + 6)[0]
    first = pe + 24 + struct.unpack_from('<H', blob, pe + 20)[0]
    out = []
    for i in range(count):
        name, vsize, rva, rsize, raw = struct.unpack_from('<8sIIII', blob, first + 40 * i)
        out.append((name.rstrip(b'\0').decode('latin-1'), vsize, rva, rsize, raw))
    return pe, out


def _offset(sections, rva):
    """The file offset of an rva, or None outside the sections' raw data."""
    for _, _, start, rsize, raw in sections:
        if start <= rva < start + rsize:
            return raw + rva - start
    return None


def _names_api(blob, sections, rva, key):
    """Whether rva, deciphered with key, is a hint/name entry naming an API."""
    at = _offset(sections, rva)
    if at is None or at + 2 + MAX_NAME > len(blob):
        return False
    previous = ((key >> 24) ^ NAME_SEED) & 0xFF
    name = bytearray()
    for byte in blob[at + 2:at + 2 + MAX_NAME]:
        plain = byte ^ previous
        previous = byte
        if plain == 0:
            return re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]{2,}', name) is not None
        name.append(plain)
    return False


def _scrambled_thunks(blob, pe, sections):
    """Import thunks that are neither ordinals nor rvas inside the image."""
    directory = struct.unpack_from('<I', blob, pe + 24 + 104)[0]
    at = _offset(sections, directory)
    found = []
    while at is not None:
        name, thunks = struct.unpack_from('<I', blob, at + 12)[0], struct.unpack_from('<I', blob, at + 16)[0]
        at += 20
        if not name:
            break
        pos = _offset(sections, thunks)
        # A scrambled list may open with an empty slot; it ends at the next.
        first = True
        while pos is not None:
            value = struct.unpack_from('<I', blob, pos)[0]
            pos += 4
            if value == 0 and not first:
                break
            first = False
            if value and not value & 0x80000000 and _offset(sections, value) is None:
                found.append(value)
    return found


def find_key(blob):
    """The TEA key word of a SafeDisc 1.30 ICD, or None."""
    try:
        pe, sections = _sections(blob)
        thunks = _scrambled_thunks(blob, pe, sections)
    except struct.error:
        return None
    if not thunks:
        return None
    for _, _, start, rsize, _ in sections:
        for rva in range(start, start + rsize, 2):
            key = thunks[0] ^ rva
            if _names_api(blob, sections, rva, key) and \
                    all(_names_api(blob, sections, t ^ key, key) for t in thunks):
                return key
    return None


def _decipher_block(left, right, key):
    total = (TEA_DELTA * TEA_ROUNDS) & MASK
    for _ in range(TEA_ROUNDS):
        right = (right - ((((left << 4) + key) & MASK) ^ ((left + total) & MASK)
                          ^ (((left >> 5) + key) & MASK))) & MASK
        left = (left - ((((right << 4) + key) & MASK) ^ ((right + total) & MASK)
                        ^ (((right >> 5) + key) & MASK))) & MASK
        total = (total - TEA_DELTA) & MASK
    return left, right


def read_code(icd, start, end):
    """The ICD with file offsets [start, end) of .text deciphered, or None
    if it is not a SafeDisc 1.30 ICD. Only that stretch is deciphered."""
    key = find_key(icd)
    if key is None:
        return None
    _, sections = _sections(icd)
    text = next((s for s in sections if s[0] == '.text'), None)
    if text is None:
        return None
    _, _, _, rsize, raw = text
    # Blocks count from the section's start.
    first = raw + (max(start, raw) - raw) // 8 * 8
    last = min(end, raw + rsize - rsize % 8)
    out = bytearray(icd)
    for pos in range(first, last, 8):
        left, right = struct.unpack_from('<II', out, pos)
        struct.pack_into('<II', out, pos, *_decipher_block(left, right, key))
    return bytes(out)
