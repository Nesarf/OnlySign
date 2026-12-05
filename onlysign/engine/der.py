"""Enough ASN.1 to read a signature, and no more.

Authenticode signatures are PKCS#7 / CMS: a nest of SEQUENCEs, SETs and OCTET STRINGs whose meaning
is decided by object identifiers. Reading one means walking that nest, and the walk is the same walk
whether the platform underneath is Windows, Linux or a machine that has never had a trust store.

There is no ASN.1 library here on purpose. The alternative would be a dependency this tool does not
have anywhere else, for a parser that is a few dozen lines because it only ever reads structures it
already expects. What it does *not* do is as important as what it does: no BER indefinite lengths,
no constructed strings, no character sets, no schema. A signature that needs any of those is a
signature this reader refuses, and refusing is the safe direction for a parser whose answers decide
whether something is trusted.
"""

from __future__ import annotations

from dataclasses import dataclass, field


class DerError(ValueError):
    """The bytes are not the structure the caller expected."""


# Tags this module knows by name. Everything else is carried as a number and refused by the caller
# that wanted something specific.
INTEGER = 0x02
BIT_STRING = 0x03
OCTET_STRING = 0x04
NULL = 0x05
OBJECT_ID = 0x06
UTF8_STRING = 0x0C
PRINTABLE_STRING = 0x13
IA5_STRING = 0x16
UTC_TIME = 0x17
GENERALIZED_TIME = 0x18
SEQUENCE = 0x30
SET = 0x31

# Context-specific tags, constructed and primitive. A signature is full of these: `[0] IMPLICIT`
# wraps the authenticated attributes of a signer, and that detail decides how they are hashed.
CONTEXT_0 = 0xA0
CONTEXT_1 = 0xA1
CONTEXT_3 = 0xA3


@dataclass
class Node:
    """One TLV, with its children already parsed when the tag says it has any."""

    tag: int
    value: bytes
    children: list["Node"] = field(default_factory=list)
    # The whole TLV, header included. Needed because a digest is taken over bytes as they appear,
    # not over the value alone.
    raw: bytes = b""

    def where(self, tag: int) -> "Node | None":
        """The first child with this tag, or None. The common shape of every lookup below."""
        for child in self.children:
            if child.tag == tag:
                return child
        return None

    def need(self, tag: int, what: str = "") -> "Node":
        found = self.where(tag)
        if found is None:
            label = what or f"tag 0x{tag:02x}"
            raise DerError(f"expected {label}, and the structure does not have it")
        return found

    def at(self, index: int) -> "Node":
        if index >= len(self.children):
            raise DerError(f"expected a child at position {index}, and there are only "
                           f"{len(self.children)}")
        return self.children[index]


def _length(data: bytes, offset: int) -> tuple[int, int]:
    """(length, bytes consumed by the length field). Indefinite lengths are refused."""
    if offset >= len(data):
        raise DerError("the length field runs past the end of the bytes")
    first = data[offset]
    if first < 0x80:
        return first, 1
    if first == 0x80:
        raise DerError("an indefinite length is BER, not DER, and this reader does not take it")
    count = first & 0x7F
    if count > 4:
        raise DerError(f"a {count}-byte length is not something a signature carries")
    if offset + 1 + count > len(data):
        raise DerError("the length field runs past the end of the bytes")
    length = int.from_bytes(data[offset + 1:offset + 1 + count], "big")
    return length, 1 + count


def parse(data: bytes, offset: int = 0) -> tuple[Node, int]:
    """One TLV starting at ``offset``, and where the next one begins."""
    if offset >= len(data):
        raise DerError("nothing to read at this offset")
    tag = data[offset]
    length, header = _length(data, offset + 1)
    start = offset + 1 + header
    end = start + length
    if end > len(data):
        raise DerError(f"a value at offset {offset} claims {length} bytes and the bytes end "
                       f"{end - len(data)} short of that")

    node = Node(tag=tag, value=data[start:end], raw=data[offset:end])

    # A constructed type holds TLVs. The bit says so for universal tags; for the context-specific
    # ones a signature uses, the range 0xA0-0xBF is constructed by definition.
    constructed = (tag & 0x20) != 0
    if constructed:
        node.children = parse_all(node.value)
    return node, end


def parse_all(data: bytes) -> list[Node]:
    nodes: list[Node] = []
    offset = 0
    while offset < len(data):
        node, offset = parse(data, offset)
        nodes.append(node)
    return nodes


def parse_one(data: bytes) -> Node:
    """The whole of ``data`` as exactly one TLV. Trailing bytes are an error, not a shrug."""
    node, end = parse(data, 0)
    if end != len(data):
        raise DerError(f"{len(data) - end} byte(s) follow the structure, and a signature block is "
                       f"exactly one structure")
    return node


def oid(node: Node) -> str:
    """A dotted object identifier, out of the bytes DER stores."""
    if node.tag != OBJECT_ID:
        raise DerError(f"asked for an object identifier at tag 0x{node.tag:02x}")
    if not node.value:
        raise DerError("an empty object identifier")
    first = node.value[0]
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for byte in node.value[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def integer(node: Node) -> int:
    if node.tag != INTEGER:
        raise DerError(f"asked for an integer at tag 0x{node.tag:02x}")
    return int.from_bytes(node.value, "big", signed=True)


def octets(node: Node) -> bytes:
    if node.tag != OCTET_STRING:
        raise DerError(f"asked for an octet string at tag 0x{node.tag:02x}")
    return node.value


def bits(node: Node) -> bytes:
    """A BIT STRING's payload, with the unused-bit count dropped.

    Only a zero unused-bit count is accepted: a signature or a public key is a whole number of
    bytes, so a non-zero count means this is not one of those, and shifting it into place would be
    guessing.
    """
    if node.tag != BIT_STRING:
        raise DerError(f"asked for a bit string at tag 0x{node.tag:02x}")
    if not node.value:
        raise DerError("an empty bit string")
    if node.value[0] != 0:
        raise DerError(f"a bit string with {node.value[0]} unused bit(s) is not a key or a signature")
    return node.value[1:]
