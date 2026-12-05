"""Verifying a signature without asking any operating system whether it trusts anything.

`signtool verify` and `Get-AuthenticodeSignature` answer one question: does *this machine* accept
this signature. That answer mixes two others together -- is the signature mathematically sound, and
does this machine's trust store contain its issuer -- and it can only be given on Windows, because
the trust store is the platform's.

This module answers the first of those two on its own. Given the bytes of a signature block, it says
whether that block was produced by the key its own embedded certificate names, over exactly the
content the block carries, and it says which certificate that is. It never looks at a trust store,
so its answer is the same on every machine that can run arithmetic.

What it does not answer, and says so in every report: whether the content the signature covers is
the content of *this* file. In Authenticode that link is a second step -- the signed content names a
digest of the image, and comparing that against the image's own bytes is `authenticode.py`'s job.
Keeping the two apart matters because a report that blurred them would say "valid" about a file
nobody checked.

The arithmetic is RSA PKCS#1 v1.5 over SHA-1 and the SHA-2 family, which is what Authenticode uses.
Python's integers do the modular exponentiation, so there is no dependency here either.
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass, field

from . import der

# --- object identifiers this module has to recognise ------------------------------------------- #

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_RSA = "1.2.840.113549.1.1.1"
OID_SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"

# Digest algorithm OID -> (name, constructor). The names are the ones Python's own hash objects use,
# because they end up in reports a person reads.
DIGESTS = {
    "1.3.14.3.2.26": ("sha1", hashlib.sha1),
    "2.16.840.1.101.3.4.2.1": ("sha256", hashlib.sha256),
    "2.16.840.1.101.3.4.2.2": ("sha384", hashlib.sha384),
    "2.16.840.1.101.3.4.2.3": ("sha512", hashlib.sha512),
    "2.16.840.1.101.3.4.2.4": ("sha224", hashlib.sha224),
}

# The DER of DigestInfo for a digest, minus the digest itself. Written out rather than assembled:
# this is a fixed structure per algorithm, and assembling it would mean writing an encoder to
# produce bytes that never change.
DIGEST_INFO_PREFIX = {
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha224": bytes.fromhex("302d300d06096086480165030402040500041c"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}

# The same table read the other way: a name from a report back to the function that produces it.
DIGEST_CONSTRUCTORS = {name: constructor for name, constructor in DIGESTS.values()}

NAME_OIDS = {
    "2.5.4.3": "CN",
    "2.5.4.4": "SN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.9": "street",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.12": "title",
    "1.2.840.113549.1.9.1": "E",
}


class NotASignature(ValueError):
    """The bytes are not a PKCS#7 SignedData block this module can read."""


@dataclass
class Signer:
    """What the signature block says about who signed, and what the arithmetic said about it."""

    subject: str = ""
    issuer: str = ""
    serial: int = 0
    digest_algorithm: str = ""
    key_bits: int = 0
    message_digest: bytes = b""
    signed_attributes: bool = False
    signature_ok: bool = False
    content_type: str = ""
    failures: list[str] = field(default_factory=list)


@dataclass
class Report:
    """The answer, in two parts that a caller has to keep apart.

    ``signature_ok`` means the block was produced by the key its certificate names, over the
    content it carries. ``content_identified`` is always False here and is set by the caller that
    has gone on to compare the signed digest against a file -- the report says which of the two
    questions it has answered instead of leaving the reader to assume both.
    """

    ok: bool = False
    parsed: bool = False
    signer: Signer = field(default_factory=Signer)
    content_size: int = 0
    content_identified: bool = False
    problems: list[str] = field(default_factory=list)
    caveat: str = ""

    def describe(self) -> str:
        if not self.parsed:
            return "the signature block could not be read: " + "; ".join(self.problems)
        who = self.signer.subject or self.signer.issuer or "an unnamed certificate"
        if not self.ok:
            return f"the signature does not hold: {'; '.join(self.problems)}"
        text = (f"signed by {who}, {self.signer.digest_algorithm} over "
                f"{self.content_size} byte(s) of signed content")
        if self.content_identified:
            text += "; the digest it carries is this file's"
        else:
            text += ("; the signature holds, and the content it covers has not been compared with "
                     "any file here")
        return text


# --- reading the block -------------------------------------------------------------------------- #

def _skip_win_certificate(blob: bytes) -> bytes:
    """The PKCS#7 inside a WIN_CERTIFICATE, given either the whole record or just the structure.

    A certificate-table entry is eight bytes -- a length, a revision and a type -- followed by the
    structure and then zero padding to an eight-byte boundary.

    The declared length is *not* used to find the end, and that is a measurement rather than a
    preference: on three real signed binaries it covered the padding as well, so trusting it leaves
    the structure followed by three, four or seven zero bytes and a strict parser refuses all three.
    The structure's own DER length is the authority; what remains after it is checked to be zero.
    """
    if len(blob) >= 8:
        revision = int.from_bytes(blob[4:6], "little")
        kind = int.from_bytes(blob[6:8], "little")
        if revision in (0x0100, 0x0200) and kind in (0x0001, 0x0002) and blob[8] == der.SEQUENCE:
            return blob[8:]
    # A caller that trimmed the header itself passes a bare structure through.
    return blob


def _name(node: der.Node) -> str:
    """A Name rendered the way a certificate page renders it, innermost first."""
    parts: list[str] = []
    for rdn in node.children:
        for attribute in rdn.children:
            if len(attribute.children) < 2:
                continue
            key = der.oid(attribute.at(0))
            value = attribute.at(1).value.decode("utf-8", "replace")
            parts.append(f"{NAME_OIDS.get(key, key)}={value}")
    return ", ".join(parts)


def _algorithm(node: der.Node) -> str:
    """The object identifier of an AlgorithmIdentifier SEQUENCE."""
    return der.oid(node.need(der.OBJECT_ID, "an algorithm identifier"))


def _attributes(node: der.Node) -> dict[str, bytes]:
    """The authenticated attributes, keyed by attribute type, values as raw DER."""
    found: dict[str, bytes] = {}
    for attribute in node.children:
        if len(attribute.children) < 2:
            continue
        kind = der.oid(attribute.at(0))
        values = attribute.at(1)
        found[kind] = values.at(0).raw if values.children else values.raw
    return found


def _certificates(signed_data: der.Node) -> list[der.Node]:
    holder = signed_data.where(der.CONTEXT_0)
    return holder.children if holder else []


def _public_key(certificate: der.Node) -> tuple[int, int, int]:
    """(modulus, exponent, bit length) out of a certificate's subjectPublicKeyInfo."""
    tbs = certificate.at(0)
    # tbsCertificate starts with an optional [0] version. Everything after it shifts by one when it
    # is there, which is why this is found by tag rather than by position.
    index = 1 if tbs.children and tbs.children[0].tag == der.CONTEXT_0 else 0
    info = tbs.at(index + 5)          # serial, signature, issuer, validity, subject, spki
    key_algorithm = _algorithm(info.at(0))
    if key_algorithm != OID_RSA:
        raise NotASignature(f"the signer's key is {key_algorithm}, and only RSA is read here")
    key = der.parse_one(der.bits(info.at(1)))
    modulus = der.integer(key.at(0))
    exponent = der.integer(key.at(1))
    return modulus, exponent, modulus.bit_length()


def _match_certificate(certificates: list[der.Node], issuer: der.Node, serial: int) -> der.Node:
    """The certificate whose issuer and serial number the signer names."""
    for certificate in certificates:
        tbs = certificate.at(0)
        index = 1 if tbs.children and tbs.children[0].tag == der.CONTEXT_0 else 0
        if der.integer(tbs.at(index)) != serial:
            continue
        if tbs.at(index + 2).raw == issuer.raw:
            return certificate
    raise NotASignature("the signer names a serial and issuer that no certificate in the block "
                        "matches")


def _rsa_holds(modulus: int, exponent: int, signature: bytes,
               digest_name: str, expected: bytes) -> tuple[bool, str]:
    """PKCS#1 v1.5 verification: raise the signature to the public exponent and compare the block.

    Comparing the whole block rather than searching it for the digest is the difference between
    verifying a signature and finding bytes that look like one. The padding is part of what was
    signed.
    """
    prefix = DIGEST_INFO_PREFIX.get(digest_name)
    if prefix is None:
        return False, f"{digest_name} is not a digest this verifier knows"
    digest_info = prefix + expected
    size = (modulus.bit_length() + 7) // 8
    if len(signature) != size:
        return False, (f"the signature is {len(signature)} bytes and the key is {size} bytes; a "
                       f"signature that is not the length of its modulus was not made by it")
    raised = pow(int.from_bytes(signature, "big"), exponent, modulus).to_bytes(size, "big")
    padding = size - len(digest_info) - 3
    if padding < 8:
        return False, "the key is too small to hold this digest with PKCS#1 padding"
    if raised != b"\x00\x01" + b"\xff" * padding + b"\x00" + digest_info:
        return False, ("the recovered block is not the PKCS#1 encoding of this digest, so the "
                       "signature does not belong to this content or this key")
    return True, ""


def read(blob: bytes, *, require_content: bool = True) -> tuple[der.Node, der.Node | None, der.Node]:
    """(SignedData, its content, the first SignerInfo) out of a signature block.

    ``require_content=False`` is for a detached signature. Its SignedData names the *type* of the
    content and not the content itself, which is exactly what the shape is meant to be -- so asking
    for the content there would report a malformed block where the block is right.
    """
    data = _skip_win_certificate(blob)
    try:
        info, end = der.parse(data, 0)
    except der.DerError as exc:
        raise NotASignature(f"the block is not DER: {exc}") from exc

    # What follows the structure is padding, and it is required to be nothing but zeros. Accepting
    # arbitrary trailing bytes would be accepting a block that carries something a reader cannot see.
    trailing = data[end:]
    if trailing and any(trailing):
        raise NotASignature(f"{len(trailing)} byte(s) follow the signature structure and are not "
                            f"padding")

    # ContentInfo: contentType is a bare object identifier, not an AlgorithmIdentifier, which is why
    # this reads it directly instead of going through `_algorithm`.
    content_type = der.oid(info.at(0))
    if content_type != OID_SIGNED_DATA:
        raise NotASignature(f"the block holds {content_type}, not SignedData")
    signed_data = info.need(der.CONTEXT_0, "the SignedData body").at(0)

    # SignedData: version, digestAlgorithms, contentInfo, certificates?, crls?, signerInfos
    content_holder = signed_data.at(2)
    if len(content_holder.children) < 2:
        if require_content:
            raise NotASignature(
                "the block carries no content, so there is nothing here for the signature to be "
                "about; a detached signature says what kind of content it covers and expects the "
                "content to be supplied separately")
        content = None
    else:
        content = content_holder.at(1)
        if content.tag == der.CONTEXT_0:
            content = content.at(0)

    # signerInfos is the last field of SignedData, and it is found by position rather than by tag.
    # Both digestAlgorithms and signerInfos are SETs, so the first SET in the structure is the
    # digest list -- taking it produced a signer that was really an AlgorithmIdentifier, and the
    # failure surfaced three fields later as "expected a child at position 2".
    signers = signed_data.children[-1]
    if signers.tag != der.SET or not signers.children:
        raise NotASignature("the block carries no signers")
    return signed_data, content, signers.at(0)


def verify(blob: bytes) -> Report:
    """Whether the signature holds over the content it carries, and nothing beyond that."""
    report = Report()
    try:
        signed_data, content, signer_info = read(blob)
    except (NotASignature, der.DerError) as exc:
        report.problems.append(str(exc))
        return report

    report.parsed = True
    report.content_size = len(content.raw)

    try:
        _verify_signer(report, signed_data, content, signer_info)
    except (NotASignature, der.DerError) as exc:
        report.problems.append(str(exc))
        return report

    report.ok = report.signer.signature_ok and not report.problems
    report.caveat = ("this says the signature block holds; it does not say the signed digest is "
                     "the digest of any particular file")
    return report


def verify_detached(blob: bytes, data: bytes) -> Report:
    """Whether a detached signature is a signature over these bytes.

    The shape is the one ``signtool sign /p7 <dir> /p7co 1.2.840.113549.1.7.1`` writes: a
    SignedData that names the content's type and does not include it, and a signer whose
    messageDigest was computed over the file. That content type is the reason this can be checked
    at all without Windows -- id-data signs the bytes themselves, where Authenticode's default
    content type signs a hash structure that only its own machinery can interpret.

    Everything below the content check is shared with `verify`: the signature is over the same
    authenticated attributes either way, so only "which bytes does the digest cover" differs.
    """
    report = Report()
    try:
        signed_data, content, signer_info = read(blob, require_content=False)
    except (NotASignature, der.DerError) as exc:
        report.problems.append(str(exc))
        return report

    report.parsed = True
    report.content_size = len(data)

    try:
        _verify_signer(report, signed_data, content, signer_info, covered=data)
    except (NotASignature, der.DerError) as exc:
        report.problems.append(str(exc))
        return report

    report.ok = report.signer.signature_ok and not report.problems
    # The bytes were supplied by the caller, so the digest has been compared with a particular
    # file and not merely with whatever the block happened to carry.
    report.content_identified = report.ok
    report.caveat = ""
    return report


def _verify_signer(report: Report, signed_data: der.Node, content: der.Node | None,
                   signer_info: der.Node, covered: bytes | None = None) -> None:
    signer = report.signer

    # SignerInfo: version, issuerAndSerialNumber, digestAlgorithm, [0] attributes?,
    #             digestEncryptionAlgorithm, encryptedDigest, [1] unsigned attributes?
    issuer_and_serial = signer_info.at(1)
    algorithm_node = signer_info.at(2)
    digest_oid = _algorithm(algorithm_node)
    if digest_oid not in DIGESTS:
        raise NotASignature(f"the signer used digest algorithm {digest_oid}, which this verifier "
                            f"does not know")
    digest_name, digest_constructor = DIGESTS[digest_oid]
    signer.digest_algorithm = digest_name

    index = 3
    attributes: dict[str, bytes] = {}
    if signer_info.children[index].tag == der.CONTEXT_0:
        holder = signer_info.at(index)
        attributes = _attributes(holder)
        signer.signed_attributes = True
        # The authenticated attributes are hashed with their implicit tag replaced by the SET tag
        # they would have had if they were not optional. This one substitution is the classic way to
        # get a signature verification that only ever fails.
        signed_bytes = bytes([der.SET]) + holder.raw[1:]
        index += 1
    else:
        # What the digest covers is the content's *value*, not its whole TLV. Measured against a
        # real Authenticode signature: hashing the complete SEQUENCE produces a digest that matches
        # nothing, while hashing the value matches the messageDigest attribute exactly. The rule is
        # one rule for both cases -- a signature covers what a structure carries, never the wrapper
        # saying what kind of structure it is.
        signed_bytes = content.value

    signature_algorithm = _algorithm(signer_info.at(index))
    if signature_algorithm not in (OID_RSA, "1.2.840.113549.1.1.5", "1.2.840.113549.1.1.11",
                                   "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13",
                                   "1.2.840.113549.1.1.14"):
        raise NotASignature(f"the signature algorithm is {signature_algorithm}, and only RSA is read")
    signature = der.octets(signer_info.at(index + 1))

    if OID_CONTENT_TYPE in attributes:
        try:
            signer.content_type = der.oid(der.parse_one(attributes[OID_CONTENT_TYPE]))
        except der.DerError:
            signer.content_type = ""

    issued_by = issuer_and_serial.at(0)
    serial = der.integer(issuer_and_serial.at(1))
    signer.serial = serial

    certificate = _match_certificate(_certificates(signed_data), issued_by, serial)
    tbs = certificate.at(0)
    start = 1 if tbs.children and tbs.children[0].tag == der.CONTEXT_0 else 0
    signer.issuer = _name(tbs.at(start + 2))
    signer.subject = _name(tbs.at(start + 4))

    modulus, exponent, bits = _public_key(certificate)
    signer.key_bits = bits

    # What the signature is a signature *of*: the authenticated attributes when they exist, the
    # content when they do not.
    expected = digest_constructor(signed_bytes).digest()

    if OID_MESSAGE_DIGEST in attributes:
        try:
            signer.message_digest = der.octets(der.parse_one(attributes[OID_MESSAGE_DIGEST]))
        except der.DerError:
            signer.message_digest = b""
        # What the digest covers: the content the block carries, or -- for a detached signature --
        # the bytes the caller brought. Those are the same rule from the signer's side, which is
        # why the two paths share everything below here.
        body = covered if covered is not None else (content.value if content is not None else None)
        if body is None:
            raise NotASignature("the block carries neither content nor bytes to check it against")
        content_digest = digest_constructor(body).digest()
        if signer.message_digest and signer.message_digest != content_digest:
            # Two failures that look alike and are not. Embedded, the attributes and the content
            # travel in one block, so a digest that does not match the content means somebody
            # swapped the attributes. Detached, the attributes are where the signature left them
            # and the bytes are whatever the caller brought -- so the same sentence would blame
            # the wrong party, and the caller would go looking for a tampered attribute where the
            # real answer is "this signature was made for a different content".
            if covered is not None:
                signer.failures.append(
                    "the digest inside the signature is not the digest of the bytes handed in, so "
                    "this signature was made for a different content")
            else:
                signer.failures.append(
                    "the digest inside the authenticated attributes is not the digest of the "
                    "content the block carries, so the attributes were moved to a different content")
            report.problems.extend(signer.failures)
            return

    holds, why = _rsa_holds(modulus, exponent, signature, digest_name, expected)
    signer.signature_ok = holds
    if not holds:
        signer.failures.append(why)
        report.problems.extend(signer.failures)


# --- the file the signature is about ------------------------------------------------------------ #

# Authenticode signs a structure that names a digest of the image, not the image itself. Computing
# that digest means leaving three ranges out rather than hashing the bytes as they lie: the four-byte
# checksum field, the eight-byte certificate-table entry, and the certificate table itself.
#
# All three, or every real signature fails while every real file still looks fine -- and the person
# reading the report has no reason to suspect the runner rather than the artifact. So the list is
# written out here instead of being remembered, and the self-test proves it against a real signature:
# the digest the block carries can only match if all three were skipped correctly.

def _pe_layout(data: bytes) -> tuple[int, int, int, int]:
    """(checksum offset, table-entry offset, table offset, table size) out of a PE image."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise NotASignature("this file is not a PE image")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset <= 0 or pe_offset + 24 >= len(data) or data[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise NotASignature("the DOS header does not point at a PE header")
    optional = pe_offset + 24
    if optional + 2 > len(data):
        raise NotASignature("the optional header runs past the end of the bytes")
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic == 0x10B:
        directory = optional + 96
    elif magic == 0x20B:
        directory = optional + 112
    else:
        raise NotASignature(f"optional-header magic 0x{magic:04x} is neither PE32 nor PE32+")
    checksum = optional + 64
    entry = directory + 4 * 8
    if entry + 8 > len(data) or checksum + 4 > len(data):
        raise NotASignature("the data directory runs past the end of the bytes")
    table_offset, table_size = struct.unpack_from("<II", data, entry)
    return checksum, entry, table_offset, table_size


def authenticode_digest(data: bytes, algorithm: str = "sha256") -> bytes:
    """The digest Authenticode signs: the image with those three ranges left out."""
    constructor = DIGEST_CONSTRUCTORS.get(algorithm)
    if constructor is None:
        raise NotASignature(f"{algorithm} is not a digest this verifier knows")
    checksum, entry, table_offset, table_size = _pe_layout(data)

    holes = [(checksum, checksum + 4), (entry, entry + 8)]
    if table_size and table_offset:
        holes.append((table_offset, table_offset + table_size))
    holes.sort()

    # Hashing the pieces in order is the same value as hashing one buffer with the holes cut out,
    # and it does not require a second copy of the file.
    hasher = constructor()
    cursor = 0
    for start, end in holes:
        hasher.update(data[cursor:start])
        cursor = end
    hasher.update(data[cursor:])
    return hasher.digest()


def signed_image_digest(blob: bytes) -> tuple[str, bytes]:
    """The digest algorithm and value the signature says the *image* has.

    ``SpcIndirectDataContent ::= SEQUENCE { data, messageDigest DigestInfo }``. The second field is
    about the file; the block's own messageDigest attribute is about this structure. Two digests, two
    questions, and only this one is about the artifact.
    """
    _signed_data, content, _signer = read(blob)
    digest_info = content.at(1)
    algorithm = der.oid(digest_info.at(0).at(0))
    name = DIGESTS.get(algorithm, ("", None))[0]
    return name, der.octets(digest_info.at(1))


def verify_file(path: str | os.PathLike[str]) -> Report:
    """Both halves: the signature holds, and the digest it carries is this file's."""
    with open(path, "rb") as fh:
        data = fh.read()

    report = Report()
    try:
        _checksum, _entry, table_offset, table_size = _pe_layout(data)
    except NotASignature as exc:
        report.problems.append(str(exc))
        return report
    if not table_size or not table_offset:
        report.problems.append("this file carries no embedded signature")
        return report

    blob = data[table_offset:table_offset + table_size]
    report = verify(blob)
    if not report.ok:
        return report

    try:
        name, expected = signed_image_digest(blob)
    except (NotASignature, der.DerError) as exc:
        report.ok = False
        report.problems.append(f"the digest inside the signed structure is not readable: {exc}")
        return report
    if not name:
        report.ok = False
        report.problems.append("the signed structure names a digest algorithm this verifier does "
                               "not know")
        return report

    if authenticode_digest(data, name) != expected:
        report.ok = False
        report.problems.append(f"the signature carries the {name} digest of a different image, so "
                               f"this file is not the one it was made for")
        return report

    report.content_identified = True
    return report
