"""A mark on a disk that is also a filesystem: the DOS case.

`bootmark` writes a sector that boots. Nothing else on that disk means anything -- a firmware jumps
to it, a person reads the line, and the rest is zeros. A DOS floppy is different in one respect that
matters: the first sector is not only the boot record, it is also the BPB, the table that says where
the filesystem begins. A disk that carries a mark but no geometry is a disk a DOS machine can boot
and cannot read, and reading is most of what a disk is for.

So this module writes the other half. The layout differs in exactly one place: the entry point moves
from offset 0 to offset 62, because offsets 3 through 61 are the OEM name and the BPB. The code moves
with it, and the one immediate in it that depends on where the text lands is recomputed rather than
copied -- `bootmark.code_at` does that, so the two offsets cannot drift apart. Everything the code
does, and both of the reasons it prints the line twice, are unchanged.

The geometry below is the one every DOS formatting tool has written for a 1.44 MB floppy since 1987.
The numbers are spelled out rather than derived from each other where DOS spells them out, because a
BPB is a set of numbers that have to agree, not a set that has to be short.
"""

from __future__ import annotations

import struct

from . import bootmark

# A 1.44 MB floppy: 18 sectors to a track, two heads, eighty tracks.
SECTOR = 512
SECTORS_PER_TRACK = 18
HEADS = 2
TRACKS = 80
TOTAL_SECTORS = SECTORS_PER_TRACK * HEADS * TRACKS      # 2880
RESERVED = 1
FAT_COUNT = 2
ROOT_ENTRIES = 224
MEDIA_DESCRIPTOR = 0xF0
SECTORS_PER_FAT = 9
SECTORS_PER_CLUSTER = 1

ROOT_SECTORS = ROOT_ENTRIES * 32 // SECTOR               # 14
DATA_START = RESERVED + FAT_COUNT * SECTORS_PER_FAT + ROOT_SECTORS
DATA_CLUSTERS = TOTAL_SECTORS - DATA_START
IMAGE_BYTES = TOTAL_SECTORS * SECTOR
CLUSTER_BYTES = SECTOR * SECTORS_PER_CLUSTER

OEM_NAME = b"ONLYSIGN"
VOLUME_LABEL = b"ONLYSIGN   "
FILESYSTEM_TYPE = b"FAT12   "
VOLUME_SERIAL = 0x0E1A57B1

# The whole layout difference from `bootmark`: `EB 3C` is a jump over the header, `90` keeps the
# three-byte shape DOS tools expect, then the OEM name and the BPB occupy offsets 3 through 61.
CODE_OFFSET = 62
JUMP = b"\xEB\x3C\x90"

TEXT_OFFSET = CODE_OFFSET + len(bootmark.CODE)           # 130
CODE = bootmark.code_at(bootmark.LOAD_ADDRESS + TEXT_OFFSET)
TEXT_IMMEDIATE_AT = CODE_OFFSET + bootmark.SI_IMMEDIATE_AT + 1
MAX_TEXT_BYTES = bootmark.SIGNATURE_OFFSET - TEXT_OFFSET - len(bootmark.LINE_ENDING) - 1

FILE_NAME = b"ONLYSIGN"
FILE_EXTENSION = b"TXT"
FILE_ATTR = 0x20                                          # archive: a plain file
FIRST_CLUSTER = 2


class MarkDoesNotFit(ValueError):
    """Raised when the text is longer than this layout can carry."""


def bpb() -> bytes:
    """The fifty-one bytes at offset 11 that say where the filesystem is.

    Written as a field list rather than a hex blob, because every number here has to agree with a
    constant above and a reader should be able to check that it does.
    """
    return b"".join([
        struct.pack("<H", SECTOR),                    # 11: bytes per sector
        bytes([SECTORS_PER_CLUSTER]),                 # 13: sectors per cluster
        struct.pack("<H", RESERVED),                  # 14: reserved sectors
        bytes([FAT_COUNT]),                           # 16: number of FATs
        struct.pack("<H", ROOT_ENTRIES),              # 17: root directory entries
        struct.pack("<H", TOTAL_SECTORS),             # 19: total sectors, 16-bit
        bytes([MEDIA_DESCRIPTOR]),                    # 21: media descriptor
        struct.pack("<H", SECTORS_PER_FAT),           # 22: sectors per FAT
        struct.pack("<H", SECTORS_PER_TRACK),         # 24: sectors per track
        struct.pack("<H", HEADS),                     # 26: head count
        struct.pack("<I", 0),                         # 28: hidden sectors
        struct.pack("<I", 0),                         # 32: total sectors, 32-bit (unused here)
        bytes([0x00]),                                # 36: drive number
        bytes([0x00]),                                # 37: reserved
        bytes([0x29]),                                # 38: extended boot signature
        struct.pack("<I", VOLUME_SERIAL),             # 39: volume serial number
        VOLUME_LABEL,                                 # 43: volume label, 11 bytes
        FILESYSTEM_TYPE,                              # 54: filesystem type, 8 bytes
    ])


def boot_sector(text: str) -> bytes:
    """One sector: jump, OEM name, BPB, code, text, signature. Refuses rather than truncates."""
    encoded = text.encode("ascii", "strict")
    if len(encoded) > MAX_TEXT_BYTES:
        raise MarkDoesNotFit(
            f"{len(encoded)} bytes of text will not fit in a DOS boot sector: the jump, the OEM name "
            f"and the BPB take {CODE_OFFSET} bytes ahead of the code, the code {len(CODE)}, the line "
            f"ending {len(bootmark.LINE_ENDING)}, the terminating NUL 1 and the signature 2, which "
            f"leaves {MAX_TEXT_BYTES}"
        )
    head = JUMP + OEM_NAME + bpb()
    if len(head) != CODE_OFFSET:
        raise ValueError(f"the head of the boot record is {len(head)} bytes, not {CODE_OFFSET}")
    sector = bytearray(bootmark.SECTOR_SIZE)
    sector[0:CODE_OFFSET] = head
    sector[CODE_OFFSET:TEXT_OFFSET] = CODE
    body = encoded + bootmark.LINE_ENDING + b"\x00"
    sector[TEXT_OFFSET:TEXT_OFFSET + len(body)] = body
    sector[bootmark.SIGNATURE_OFFSET:] = bootmark.BOOT_SIGNATURE
    return bytes(sector)


def set_fat12(fat: bytearray, cluster: int, value: int) -> None:
    """Write one 12-bit FAT entry. One and a half bytes, which is why this is the fiddly one."""
    at = cluster + cluster // 2
    if cluster & 1:
        fat[at] = (fat[at] & 0x0F) | ((value & 0x0F) << 4)
        fat[at + 1] = (value >> 4) & 0xFF
    else:
        fat[at] = value & 0xFF
        fat[at + 1] = (fat[at + 1] & 0xF0) | ((value >> 8) & 0x0F)


def fat12(chain: int) -> bytes:
    """A FAT with the two reserved entries, and `chain` clusters chained to one file if asked.

    The first entry carries the media descriptor and the second the end-of-chain mark; those two are
    not free space, and a FAT that omits them reads as a disk with two used clusters that belong to
    nothing.
    """
    fat = bytearray(SECTORS_PER_FAT * SECTOR)
    set_fat12(fat, 0, 0xF00 | MEDIA_DESCRIPTOR)
    set_fat12(fat, 1, 0xFFF)
    for index in range(chain):
        last = index == chain - 1
        set_fat12(fat, FIRST_CLUSTER + index, 0xFFF if last else FIRST_CLUSTER + index + 1)
    return bytes(fat)


def directory_entry(name: bytes, extension: bytes, attr: int,
                    first_cluster: int, size: int) -> bytes:
    """One thirty-two byte root directory entry. Times are zero, which is the DOS epoch."""
    entry = bytearray(32)
    entry[0:8] = name.ljust(8)[:8]
    entry[8:11] = extension.ljust(3)[:3]
    entry[11] = attr
    struct.pack_into("<H", entry, 26, first_cluster)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def build_image(text: str) -> bytes:
    """A 1.44 MB floppy that boots to `text` and reads back as a FAT12 filesystem carrying it.

    The text appears twice on the disk on purpose, the same way it appears twice on the screen and
    the serial line: once in the sector the firmware prints before any operating system exists, and
    once as a file, for the operating system that arrives afterwards. Those are different readers and
    neither can see the other's copy.
    """
    content = text.encode("ascii", "strict") + bootmark.LINE_ENDING
    clusters = max(1, -(-len(content) // CLUSTER_BYTES))
    if clusters > DATA_CLUSTERS:
        raise MarkDoesNotFit(f"{len(content)} bytes of text needs {clusters} clusters, "
                            f"and this disk has {DATA_CLUSTERS}")
    image = bytearray(IMAGE_BYTES)
    image[0:SECTOR] = boot_sector(text)

    fat = fat12(clusters)
    for index in range(FAT_COUNT):
        at = (RESERVED + index * SECTORS_PER_FAT) * SECTOR
        image[at:at + len(fat)] = fat

    root_at = (RESERVED + FAT_COUNT * SECTORS_PER_FAT) * SECTOR
    entry = directory_entry(FILE_NAME, FILE_EXTENSION, FILE_ATTR, FIRST_CLUSTER, len(content))
    image[root_at:root_at + len(entry)] = entry

    data_at = DATA_START * SECTOR
    image[data_at:data_at + len(content)] = content
    return bytes(image)


def describe() -> str:
    """One line about the geometry, for a caller that has not read the constants above."""
    return (f"{TOTAL_SECTORS} sectors x {SECTOR} bytes = {IMAGE_BYTES} bytes, "
            f"FAT {SECTORS_PER_FAT} x {FAT_COUNT} sector(s), root {ROOT_SECTORS} sector(s), "
            f"data at sector {DATA_START}, {DATA_CLUSTERS} cluster(s), "
            f"{MAX_TEXT_BYTES} bytes of text")
