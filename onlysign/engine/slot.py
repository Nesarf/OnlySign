"""Where a signature sits, described as byte ranges rather than as a file format.

Everything above this line has known two kinds of file, and each keeps its signature in its own
shape: a PE appends a table after everything else, an MSI embeds a stream in a compound file. So
every operation that touches a signature has been written twice, once per format, and a third format
would have made it three times.

This module answers the one question both cases can be asked: which bytes of this file *are* the
signature, and which bytes decide whether they count. The answer is a list of (offset, length)
ranges and nothing else -- no header fields, no allocation tables -- because a machine with one C
compiler can act on exactly that: read a range, write a range.

Two lists rather than one, and the difference is not decoration:

* `payload` is where the signature's bytes are. Reading those ranges and truncating to
  `payload_size` gives the signature blob, and that is what a verifier needs.
* `control` is where the bytes are that make the payload count. Clearing those is what makes a file
  un-signed, and it is not the same bytes: a PE's table entry is eight bytes in the header, while
  its payload is the whole tail of the file.

`truncate_at` is the third thing, and it is the one that has no analogue in the other format. A PE's
signature is appended, so its removal *is* a truncation and leaving the tail behind would leave a
file that still contains a signature table nothing points at. An MSI's signature is inside, so its
removal drops no bytes at all, and a caller that truncated on it would destroy the package.

What this layer deliberately does not do: recompute a checksum, rewrite an allocation table, or
verify anything. It says where things are and lets a caller move bytes. That is the whole job -- a
layer that also decided what to do would be a third implementation of the engine, in a place meant
to have none.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field

from . import container, pe

# The window read when only the header is wanted. A PE's optional header sits well inside this; a
# file whose headers are further out is one no linker produces, and the slot is then reported absent
# rather than guessed at from a partial read.
HEADER_WINDOW = 4096


@dataclass(frozen=True)
class Range:
    """A run of bytes in a file, named by where it starts and how long it is."""

    offset: int
    length: int

    @property
    def end(self) -> int:
        return self.offset + self.length


@dataclass
class SignatureSlot:
    """Where a signature sits in one file, as offsets rather than as a format."""

    kind: str
    payload: list[Range]
    payload_size: int
    control: list[Range]
    truncate_at: int | None
    note: str = ""

    @property
    def appended(self) -> bool:
        """Whether the payload is at the end of the file, so its removal is a truncation."""
        return self.truncate_at is not None


# --------------------------------------------------------------------------- #
# finding it
# --------------------------------------------------------------------------- #


def _pe_table_entry(path: str | os.PathLike[str]) -> Range | None:
    """The eight bytes of the data directory entry that names the certificate table."""
    with open(path, "rb") as handle:
        data = handle.read(HEADER_WINDOW)
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset <= 0 or pe_offset + 24 + 2 > len(data):
        return None
    if data[pe_offset:pe_offset + 4] != b"PE\0\0":
        return None
    optional = pe_offset + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic not in (0x10B, 0x20B):
        return None
    directory = optional + (112 if magic == 0x20B else 96)
    entry = directory + 4 * 8
    if entry + 8 > len(data):
        return None
    return Range(entry, 8)


def _locate_pe(path: str | os.PathLike[str]) -> SignatureSlot | None:
    table = pe.pe_certificate_table(path)
    if table is None:
        return None
    offset, _claimed = table
    total = os.path.getsize(path)
    if offset >= total:
        return None
    entry = _pe_table_entry(path)
    if entry is None:
        return None
    # The payload is everything from the table to the end of the file, because that is what removing
    # it truncates. The entry's own length field is a claim about that span; the span itself is what
    # a verifier hashes, so this reports the span and leaves the claim to whoever checks it.
    return SignatureSlot(
        kind=pe.KIND_PE,
        payload=[Range(offset, total - offset)],
        payload_size=total - offset,
        control=[entry],
        truncate_at=offset,
        note="the table is appended after everything else, so removing it shortens the file",
    )


def _locate_msi(path: str | os.PathLike[str]) -> SignatureSlot | None:
    with open(path, "rb") as handle:
        data = handle.read()
    entry = container.signature_entry_offset(data)
    if entry is None:
        return None
    length = struct.unpack_from("<Q", data, entry + 120)[0]
    if not length:
        return None
    try:
        parsed = container.CompoundFile(data)
        sectors = parsed.stream_sectors(container.MSI_SIGNATURE_STREAM)
    except container.NotAContainer:
        # A stream small enough to live in the mini stream has no sectors of its own, so it cannot
        # be described as ranges in this file. Reported as absent rather than as a wrong list.
        return None
    if not sectors:
        return None
    sector_size = parsed.sector_size
    capacity = len(sectors) * sector_size
    return SignatureSlot(
        kind=pe.KIND_MSI,
        payload=[Range((index + 1) * sector_size, sector_size) for index in sectors],
        payload_size=min(int(length), capacity),
        control=[Range(entry + 116, 12)],
        truncate_at=None,
        note="the stream is inside the package, so removing it drops no bytes",
    )


def locate(path: str | os.PathLike[str]) -> SignatureSlot | None:
    """Where this file's signature sits, or None when it carries none this layer can describe."""
    if not os.path.isfile(path):
        return None
    kind = pe.identify(path)
    if kind == pe.KIND_PE:
        return _locate_pe(path)
    if kind == pe.KIND_MSI:
        return _locate_msi(path)
    return None


# --------------------------------------------------------------------------- #
# moving bytes through it
# --------------------------------------------------------------------------- #


def read(path: str | os.PathLike[str], slot: SignatureSlot) -> bytes:
    """The signature bytes, assembled from the ranges the slot names and cut to their length."""
    out = bytearray()
    with open(path, "rb") as handle:
        for part in slot.payload:
            if len(out) >= slot.payload_size:
                break
            handle.seek(part.offset)
            out += handle.read(part.length)
    return bytes(out[:slot.payload_size])


def clear(path: str | os.PathLike[str], slot: SignatureSlot) -> bool:
    """Make the signature stop counting, using only the control ranges and the truncation point.

    Nothing here knows what a certificate table is or what a directory entry is; it zeroes the
    ranges the slot named and truncates where the slot said to. That is the property worth having:
    a format added later needs only to say where its bytes are.
    """
    with open(path, "r+b") as handle:
        data = bytearray(handle.read())
        for part in slot.control:
            if part.offset + part.length > len(data):
                return False
            data[part.offset:part.offset + part.length] = bytes(part.length)
        if slot.truncate_at is not None:
            del data[slot.truncate_at:]
        handle.seek(0)
        handle.write(bytes(data))
        handle.truncate()
    return True


def describe(slot: SignatureSlot) -> str:
    """One line for a report: what this slot is, in the words of a format rather than of offsets."""
    ranges = " + ".join(f"{part.offset}+{part.length}" for part in slot.payload)
    control = " + ".join(f"{part.offset}+{part.length}" for part in slot.control)
    return (f"{slot.kind}: payload {slot.payload_size} byte(s) at {ranges}; "
            f"control {control}; {'truncated at ' + str(slot.truncate_at) if slot.appended else 'no truncation'}")
