"""Build the files the behaviour vectors are measured against.

A fixture produced by the code it is meant to test proves only that the code agrees with itself, so
nothing under onlysign/ is imported here. Every header, table and sector below is written from the
format it belongs to, and the checksums are computed by this file's own arithmetic.

Every file is deterministic: running this twice produces the same bytes. That is what lets a vector
quote a digest of the output rather than describe how the output was made, and it is why none of the
builders below reads a clock, a random source or an environment variable.

    python tests/make-fixtures.py

The files land in tests/fixtures/ and are committed. They are small on purpose -- the largest is a
couple of KB -- because a fixture that is too big to read is one nobody checks when it stops making
sense.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent / "fixtures"

# The alignment a PE file uses on disk. Nothing here is loaded by a loader, so this only has to be
# the value real files use: a fixture laid out unusually would let a reader that assumes the usual
# layout pass by accident.
FILE_ALIGN = 0x200


# --------------------------------------------------------------------------- #
# PE
# --------------------------------------------------------------------------- #


def _dos_header(pe_offset: int = 0x40) -> bytearray:
    """The 64-byte DOS stub, of which only two fields are ever read."""
    stub = bytearray(64)
    stub[0:2] = b"MZ"
    struct.pack_into("<I", stub, 0x3C, pe_offset)
    return stub


def _coff_header(plus: bool, optional_size: int) -> bytearray:
    header = bytearray(20)
    struct.pack_into("<H", header, 0, 0x8664 if plus else 0x14C)   # machine: x64 or i386
    struct.pack_into("<H", header, 2, 1)                           # one section
    struct.pack_into("<H", header, 16, optional_size)
    struct.pack_into("<H", header, 18, 0x0002 | 0x0020)            # executable, large address aware
    return header


def _optional_header(plus: bool) -> bytearray:
    """A whole optional header, including the sixteen data-directory entries.

    The two widths differ by four bytes up to ImageBase and then re-align at offset 32, which is why
    CheckSum sits at the same offset in both and the data directory does not.
    """
    size = 240 if plus else 224
    header = bytearray(size)
    struct.pack_into("<H", header, 0, 0x20B if plus else 0x10B)
    header[2] = 14                                                  # linker version, cosmetic
    header[3] = 0
    struct.pack_into("<I", header, 16, 0x1000)                     # address of entry point
    struct.pack_into("<I", header, 20, 0x1000)                     # base of code
    if plus:
        struct.pack_into("<Q", header, 24, 0x140000000)            # image base
    else:
        struct.pack_into("<I", header, 24, 0x1000)                 # base of data
        struct.pack_into("<I", header, 28, 0x10000000)             # image base
    struct.pack_into("<I", header, 32, 0x1000)                     # section alignment
    struct.pack_into("<I", header, 36, FILE_ALIGN)                 # file alignment
    struct.pack_into("<H", header, 40, 6)                          # OS version
    struct.pack_into("<H", header, 48, 6)                          # subsystem version
    struct.pack_into("<I", header, 56, 0x2000)                     # size of image
    struct.pack_into("<I", header, 60, FILE_ALIGN)                 # size of headers
    struct.pack_into("<I", header, 64, 0)                          # checksum, filled in later
    struct.pack_into("<H", header, 68, 3)                          # console subsystem
    struct.pack_into("<I", header, 92 if not plus else 108, 16)     # data directory count
    return header


def _section_header(name: bytes, size: int, at: int) -> bytearray:
    header = bytearray(40)
    header[0:len(name)] = name
    struct.pack_into("<I", header, 8, size)                        # virtual size
    struct.pack_into("<I", header, 12, 0x1000)                     # virtual address
    struct.pack_into("<I", header, 16, size)                       # size of raw data
    struct.pack_into("<I", header, 20, at)                         # pointer to raw data
    struct.pack_into("<I", header, 36, 0x60000020)                 # code, executable, readable
    return header


def _directory_at(data: bytearray) -> int:
    """Where the sixteen data-directory entries begin."""
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    optional = pe_offset + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    return optional + (112 if magic == 0x20B else 96)


def _checksum_field_at(data: bytearray) -> int:
    """Where CheckSum lives. The same offset in both widths, which is worth not having to guess."""
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    return pe_offset + 24 + 64


def fill_checksum(data: bytearray) -> int:
    """Write the PE checksum and return it, from the format rather than from the tool.

    Every 16-bit word is summed with the carry folded back in, the four bytes of the field itself
    count as zero, and the file length is added at the end.
    """
    field = _checksum_field_at(data)
    total = 0
    length = len(data)
    for index in range(0, length - (length % 2), 2):
        if field <= index < field + 4:
            continue
        total += data[index] | (data[index + 1] << 8)
        total = (total & 0xFFFF) + (total >> 16)
    if length % 2:
        total += data[length - 1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    value = (total + length) & 0xFFFFFFFF
    struct.pack_into("<I", data, field, value)
    return value


def _pad_to(data: bytearray, alignment: int = FILE_ALIGN) -> bytearray:
    while len(data) % alignment:
        data.append(0)
    return data


def build_pe(plus: bool = False) -> bytearray:
    """One whole PE image with a single .text section, and no signature."""
    pe_offset = 0x40
    optional = _optional_header(plus)
    headers = bytearray()
    headers += _dos_header(pe_offset)
    headers += b"PE\0\0"
    headers += _coff_header(plus, len(optional))
    headers += optional
    body_at = FILE_ALIGN
    headers += _section_header(b".text", 0x200, body_at)
    _pad_to(headers)
    image = bytearray(headers)
    # The section body is NOPs, which matters for one fixture below: read as a WIN_CERTIFICATE
    # header, four 0x90 bytes are a length of 0x90909090 and a revision of 0x9090, so a stale entry
    # pointing here cannot be mistaken for a real table by any reader that checks the header.
    image += b"\x90" * 0x200
    fill_checksum(image)
    return image


def _write_directory_entry(data: bytearray, offset: int, size: int) -> None:
    struct.pack_into("<II", data, _directory_at(data) + 4 * 8, offset, size)


def with_signature(image: bytearray, payload: bytes = b"") -> bytearray:
    """Append a WIN_CERTIFICATE and point the directory entry at it.

    The payload is not a real PKCS#7 signature and does not claim to be one. Every reader in this
    tool treats the table as opaque bytes once the header has been checked, so a table that is
    correctly shaped is what these fixtures need; nothing here verifies a signature, and a fixture
    that could not be verified would be a worse lie than an obviously synthetic one.
    """
    if not payload:
        payload = bytes(range(64))
    out = _pad_to(bytearray(image))
    offset = len(out)
    length = 8 + len(payload)
    table = struct.pack("<IHH", length, 0x0200, 0x0002) + payload
    out += table
    _write_directory_entry(out, offset, len(table))
    fill_checksum(out)
    return out


def with_stale_entry(image: bytearray) -> bytearray:
    """A directory entry pointing into the section body, the way an appending packer leaves it.

    This is the shape a signed base image takes after something copies it and appends its own data
    without updating the entry: the offset now lands inside the image's own bytes, and everything
    from there to the end of the file is what a stripping routine would delete.
    """
    out = _pad_to(bytearray(image))
    _write_directory_entry(out, FILE_ALIGN, 4096)
    fill_checksum(out)
    return out


def with_empty_table_entry(image: bytearray) -> bytearray:
    """A directory entry naming eight zero bytes: a WIN_CERTIFICATE whose own length is zero.

    Different in kind from the stale entry above, and it needs the opposite answer. The entry says a
    table is there; the table says it holds nothing. No bytes may be dropped -- there is no table to
    drop -- so the repair is to clear the entry.
    """
    out = _pad_to(bytearray(image))
    out += bytes(0x400)                                   # slack, so the entry names real bytes
    where = len(out) - 0x100
    _write_directory_entry(out, where, 15688)             # the claim, left untouched on purpose
    fill_checksum(out)
    return out


def moved_headers(image: bytearray, new_offset: int = 0x80) -> bytearray:
    """Move the whole PE header block further into the file, and say where it went in the stub.

    A reader that hard-codes 0x40 instead of reading the DOS stub finds nothing here. That reader
    would work on almost every real file, which is exactly why the mistake survives until a fixture
    like this one asks about it.

    The block really is moved, and not only the pointer: a pointer into the middle of the old
    header would ask a weaker question, because the bytes there could still happen to look like a
    PE signature one day. Every offset inside the block shifts with it, which is the point.
    """
    stub = bytearray(image[:0x40])
    rest = bytearray(image[0x40:])
    out = stub + bytes(new_offset - 0x40) + rest
    struct.pack_into("<I", out, 0x3C, new_offset)
    fill_checksum(out)
    return out


# --------------------------------------------------------------------------- #
# compound files
# --------------------------------------------------------------------------- #

CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
SIGNATURE_STREAM = "\u0005DigitalSignature"

FREE = 0xFFFFFFFF
END = 0xFFFFFFFE
FAT = 0xFFFFFFFD


def build_cfb(payload: bytes, sector: int = 512, directory_loop: bool = False,
              claimed_size: int | None = None) -> bytes:
    """A whole compound file holding one stream, a few KB of it.

    Built at both sector sizes because the arithmetic that finds a sector only agrees between them
    when the sector is 512 bytes: a reader tested at 512 alone passed while reading every 4096-byte
    package wrongly.
    """
    shift = sector.bit_length() - 1
    header = bytearray(sector)
    header[0:8] = CFB_MAGIC
    struct.pack_into("<H", header, 24, 0x003E)                       # minor version
    struct.pack_into("<H", header, 26, 0x0004 if sector > 512 else 0x0003)
    struct.pack_into("<H", header, 28, 0xFFFE)                       # byte order
    struct.pack_into("<H", header, 30, shift)                        # sector shift
    struct.pack_into("<H", header, 32, 6)                            # mini sector shift
    struct.pack_into("<I", header, 40, 1 if sector > 512 else 0)     # directory sector count
    struct.pack_into("<I", header, 44, 1)                            # FAT sector count
    struct.pack_into("<I", header, 48, 0)                            # first directory sector
    struct.pack_into("<I", header, 56, 4096)                         # mini stream cutoff
    struct.pack_into("<I", header, 60, END)                          # first mini FAT sector
    struct.pack_into("<I", header, 68, END)                          # first DIFAT sector
    struct.pack_into("<I", header, 76, 1)                             # DIFAT[0]: the FAT lives at 1
    for index in range(1, 109):
        struct.pack_into("<I", header, 76 + 4 * index, FREE)

    directory = bytearray(sector)

    def entry(index: int, name: str, kind: int, start: int, size: int) -> None:
        base = index * 128
        raw = name.encode("utf-16-le") + bytes(2)
        directory[base:base + len(raw)] = raw
        struct.pack_into("<H", directory, base + 64, len(raw))
        directory[base + 66] = kind
        struct.pack_into("<I", directory, base + 116, start)
        struct.pack_into("<Q", directory, base + 120, size)

    entry(0, "Root Entry", 5, END, 0)
    entry(1, SIGNATURE_STREAM, 2, 2, len(payload) if claimed_size is None else claimed_size)

    count = (len(payload) + sector - 1) // sector
    # The first entry describes the directory sector, the second the FAT. The stream itself starts
    # at sector 2 and occupies `count` sectors, so its chain has to end at the entry describing
    # sector `count + 1`. Getting that off by one leaves a chain one sector too long, which is
    # invisible while the directory entry's length is believed and immediate once it is not: the
    # reader walks into the padding and reports 512 bytes that were never in the stream.
    #
    # A loop in the first entry is what a wrong stride looks like from inside a reader: sector 0
    # pointing back at itself, walked until a byte cap rather than until an end.
    values = [0 if directory_loop else END, FAT]
    values += [3 + index for index in range(count - 1)] + [END]
    values += [FREE] * (sector // 4 - len(values))
    fat = bytearray(sector)
    for index, value in enumerate(values):
        struct.pack_into("<I", fat, 4 * index, value)
    payload_padded = payload + bytes(sector - (len(payload) % sector or sector))
    return bytes(header) + bytes(directory) + bytes(fat) + payload_padded + bytes(sector)


# --------------------------------------------------------------------------- #
# the files themselves
# --------------------------------------------------------------------------- #


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)

    plain32 = build_pe(plus=False)
    plain64 = build_pe(plus=True)

    files: dict[str, bytes] = {
        # The two widths, unsigned. Everything else is built from these.
        "pe32-min.exe": bytes(plain32),
        "pe64-min.exe": bytes(plain64),
        # A correctly shaped certificate table appended after the section body.
        "pe32-signed.exe": bytes(with_signature(plain32)),
        # An entry that points into the section body: refusing is the only safe answer.
        "pe32-stale-entry.exe": bytes(with_stale_entry(plain32)),
        # An entry naming a table whose own length is zero: the entry is cleared, nothing dropped.
        "pe32-empty-table.exe": bytes(with_empty_table_entry(plain32)),
        # The same image with its whole header block past 0x80, so the stub has to be believed.
        "pe32-moved-headers.exe": bytes(moved_headers(plain32)),
        # One compound file per sector size, holding the same payload.
        "cfb-512.bin": build_cfb(bytes(range(256)) * 16, sector=512),
        "cfb-4096.bin": build_cfb(bytes(range(256)) * 16, sector=4096),
        # The two malformations a real reader has to survive.
        "cfb-directory-loop.bin": build_cfb(bytes(range(256)) * 16, sector=512, directory_loop=True),
        "cfb-claimed-length.bin": build_cfb(bytes(range(256)) * 16, sector=512,
                                            claimed_size=1 << 62),
        # Something with no magic of any kind.
        "notes.txt": b"not a PE file, and not a container either\n",
    }

    for name, data in files.items():
        (OUT / name).write_bytes(data)

    total = sum(len(data) for data in files.values())
    print(f"wrote {len(files)} fixture(s), {total} bytes, into {OUT}")
    for name, data in sorted(files.items()):
        print(f"  {len(data):>7}  {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
