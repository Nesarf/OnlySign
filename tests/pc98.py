"""Build a PC-98 1.2 MB floppy image, byte by byte.

The geometry is the whole point. A PC-9800 1.2 MB floppy has 1024-byte sectors, eight to a track,
two heads and seventy-seven tracks: 1232 sectors, 1,261,568 bytes, FAT12, one reserved sector, two
FATs, 192 root entries, data starting at sector 11.

That is why mtools cannot make one for us. `mformat -f 1200` produces the ISO variant instead --
512-byte sectors, 15 per track -- and passing this geometry by hand runs into mtools' limit on
argument count. So the BPB and the FAT are written here, and mtools is used the other way round: as
an independent reader that says whether the bytes describe a filesystem at all.

The image itself is not committed. A megabyte of zeros with a header on it is a build product, not a
contract; what belongs in the repository is the code that makes it and the check that reads it back.
"""

from __future__ import annotations

import struct

SECTOR = 1024
SECTORS_PER_TRACK = 8
HEADS = 2
TRACKS = 77
TOTAL_SECTORS = SECTORS_PER_TRACK * HEADS * TRACKS          # 1232
RESERVED = 1
FAT_COUNT = 2
ROOT_ENTRIES = 192
SECTORS_PER_CLUSTER = 1

MEDIA_DESCRIPTOR = 0xF9                                      # 1.2 MB class
VOLUME_SERIAL = 0x0E1A57B1
VOLUME_LABEL = b"PC98 MEDIA "
FILESYSTEM_TYPE = b"FAT12   "

ROOT_SECTORS = (ROOT_ENTRIES * 32 + SECTOR - 1) // SECTOR


def fat_sectors_for(total_sectors: int) -> int:
    """Sectors one FAT12 needs, given the layout that the FAT size itself is part of.

    The FAT must hold one 12-bit entry per data cluster, and the number of data clusters depends on
    how many sectors the FAT occupies. Fixed point, found by iterating until the answer stops growing.
    """
    guess = 1
    while True:
        clusters = total_sectors - RESERVED - FAT_COUNT * guess - ROOT_SECTORS
        needed = ((clusters + 2) * 3 + 1) // 2
        sectors = (needed + SECTOR - 1) // SECTOR
        if sectors <= guess:
            return guess
        guess = sectors


FAT_SECTORS = fat_sectors_for(TOTAL_SECTORS)
DATA_START = RESERVED + FAT_COUNT * FAT_SECTORS + ROOT_SECTORS
DATA_CLUSTERS = TOTAL_SECTORS - DATA_START


def bpb() -> bytes:
    """The first sector: a boot record that describes the filesystem and refuses to be booted."""
    boot = bytearray(SECTOR)
    boot[0:3] = b"\xeb\x3c\x90"                             # jmp short +0x3c, nop
    boot[3:11] = b"ONLYSIGN"                                # OEM name, eight bytes exactly
    struct.pack_into("<H", boot, 11, SECTOR)                # bytes per sector: the PC-98 part
    boot[13] = SECTORS_PER_CLUSTER
    struct.pack_into("<H", boot, 14, RESERVED)
    boot[16] = FAT_COUNT
    struct.pack_into("<H", boot, 17, ROOT_ENTRIES)
    struct.pack_into("<H", boot, 19, TOTAL_SECTORS if TOTAL_SECTORS < 0x10000 else 0)
    boot[21] = MEDIA_DESCRIPTOR
    struct.pack_into("<H", boot, 22, FAT_SECTORS)
    struct.pack_into("<H", boot, 24, SECTORS_PER_TRACK)
    struct.pack_into("<H", boot, 26, HEADS)
    struct.pack_into("<I", boot, 28, 0)                     # hidden sectors
    struct.pack_into("<I", boot, 32, 0)                     # total sectors 32-bit, unused here
    boot[36] = 0x00                                         # drive number
    boot[37] = 0x00                                         # reserved
    boot[38] = 0x29                                         # extended boot signature
    struct.pack_into("<I", boot, 39, VOLUME_SERIAL)
    boot[43:54] = VOLUME_LABEL.ljust(11)                    # label, eleven bytes
    boot[54:62] = FILESYSTEM_TYPE
    # The 0x55AA signature is left out on purpose. This image is a filesystem: writing the signature
    # would make it look like a bootable sector that does nothing when booted, and the difference
    # between "carries a mark" and "pretends to be bootable" is one this project cares about.
    return bytes(boot)


def empty_fat() -> bytes:
    """Cluster 0 and 1, then nothing allocated. FAT12 packs two entries into three bytes."""
    fat = bytearray(FAT_SECTORS * SECTOR)
    fat[0:3] = bytes([MEDIA_DESCRIPTOR, 0xFF, 0xFF])        # media byte, then two end-of-chain marks
    return bytes(fat)


def directory_entry(name: str, extension: str, attr: int, first_cluster: int, size: int) -> bytes:
    entry = bytearray(32)
    entry[0:8] = name.encode("ascii").ljust(8)
    entry[8:11] = extension.encode("ascii").ljust(3)
    entry[11] = attr
    struct.pack_into("<H", entry, 26, first_cluster)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def build() -> bytes:
    """The whole image: boot sector, two FATs, a root directory with one entry, then zeros."""
    image = bytearray(TOTAL_SECTORS * SECTOR)
    image[0:SECTOR] = bpb()
    for index in range(FAT_COUNT):
        at = (RESERVED + index * FAT_SECTORS) * SECTOR
        image[at:at + FAT_SECTORS * SECTOR] = empty_fat()
    root_at = (RESERVED + FAT_COUNT * FAT_SECTORS) * SECTOR
    image[root_at:root_at + 32] = directory_entry("ONLYSIGN", "TXT", 0x20, 0, 0)
    return bytes(image)


def describe() -> str:
    return (
        f"{TOTAL_SECTORS} sectors x {SECTOR} bytes = {TOTAL_SECTORS * SECTOR} bytes, "
        f"FAT {FAT_SECTORS} sector(s), root {ROOT_SECTORS} sector(s), "
        f"data at sector {DATA_START}, {DATA_CLUSTERS} cluster(s)"
    )


if __name__ == "__main__":
    import sys

    out = sys.argv[1] if len(sys.argv) > 1 else "pc98.img"
    with open(out, "wb") as handle:
        handle.write(build())
    print(f"{out}: {describe()}")
