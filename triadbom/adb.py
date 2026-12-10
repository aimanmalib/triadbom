"""The signed ``packages.adb`` that apk feeds publish next to ``index.json`` (apk-tools v3 database format).

Rule S11 compares installed versions with the feed's ``index.json``, which carries no signature. This module reads
the signed database, verifies its signature with the publisher's public key (for OpenWrt, the key every image ships
in ``/etc/apk/keys``) and lists the packages it names, so the plain index can be checked against signed data.

Format (apk-tools v3): optional ``ADBd`` + raw deflate; then ``ADB.`` + a 4-byte schema; then 8-byte aligned blocks
whose little-endian header holds the type in its top two bits and the size (header included) below. Block 0 is the
database; a signature block is ``[version, hash algorithm, 16-byte key id, signature]`` over
``schema + those 18 header bytes + hash(database block)``, verified as ECDSA with SHA-512. Only ECDSA keys are
handled (OpenWrt's apk keys are P-256); another key type is reported as unsupported, not as verified.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

DEFLATE_MAGIC = b"ADBd"
MAGIC = b"ADB."
BLOCK_ADB, BLOCK_SIG = 0, 1
HASH_ALGS = {3: "sha256", 4: "sha512"}  # apk_digest_alg values a signature may name for the database hash
SIG_HEADER = 18  # version, hash algorithm, key id
# Value types (top four bits of a 32-bit value) and the index schema fields read here.
T_INT, T_BLOB8, T_BLOB16, T_BLOB32, T_ARRAY, T_OBJECT = 0x1, 0x8, 0x9, 0xA, 0xD, 0xE
NDX_PACKAGES, PI_NAME, PI_VERSION, PI_TAGS = 2, 1, 2, 21
ABI_TAG = "openwrt:abiversion="


class AdbError(ValueError):
    pass


@dataclass
class Signature:
    version: int
    hash_alg: int
    key_id: bytes
    header: bytes
    value: bytes


@dataclass
class Adb:
    schema: bytes
    payload: bytes  # the database block
    signatures: list[Signature] = field(default_factory=list)


def decompress(data: bytes) -> bytes:
    if data[:4] == DEFLATE_MAGIC:
        try:
            return zlib.decompress(data[4:], -15)
        except zlib.error as exc:
            raise AdbError(f"bad deflate stream: {exc}") from exc
    if data[:4] == MAGIC:
        return data
    raise AdbError(f"not an apk v3 database (magic {data[:4]!r})")


def parse(data: bytes) -> Adb:
    raw = decompress(data)
    if len(raw) < 12:
        raise AdbError("truncated header")
    out, off, payload = Adb(raw[4:8], b""), 8, None
    while off + 4 <= len(raw):
        (type_size,) = struct.unpack_from("<I", raw, off)
        kind, size = type_size >> 30, type_size & 0x3FFFFFFF
        if size < 4 or off + size > len(raw):
            raise AdbError(f"block at {off} overruns the file")
        body = raw[off + 4:off + size]
        if kind == BLOCK_ADB and payload is None:
            payload = body
        elif kind == BLOCK_SIG:
            if len(body) <= SIG_HEADER:
                raise AdbError("truncated signature block")
            out.signatures.append(Signature(body[0], body[1], body[2:18], body[:SIG_HEADER], body[SIG_HEADER:]))
        off += (size + 7) & ~7
    if payload is None:
        raise AdbError("no database block")
    out.payload = payload
    return out


def key_id(key) -> bytes | None:
    """The 16-byte id apk-tools gives an EC public key: SHA-512 of the uncompressed point, truncated."""
    if not isinstance(key, ec.EllipticCurvePublicKey):
        return None
    point = key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return hashlib.sha512(point).digest()[:16]


def load_key(pem: bytes):
    return serialization.load_pem_public_key(pem)


def verify(db: Adb, keys: list) -> dict:
    """Signature status of ``db`` against trusted public ``keys``: verified, invalid, no-matching-key,
    unsupported or unsigned, with the key id the signature names."""
    if not db.signatures:
        return {"status": "unsigned"}
    result = {"status": "no-matching-key"}
    for sig in db.signatures:
        result = {"status": "no-matching-key", "key_id": sig.key_id.hex()}
        algo = HASH_ALGS.get(sig.hash_alg)
        if sig.version != 0 or algo is None:
            result["status"] = "unsupported"
            continue
        message = db.schema + sig.header + hashlib.new(algo, db.payload).digest()
        for key in keys:
            if key_id(key) != sig.key_id:
                continue
            try:
                key.verify(sig.value, message, ec.ECDSA(hashes.SHA512()))
                return {"status": "verified", "key_id": sig.key_id.hex(), "hash": algo}
            except InvalidSignature:
                result["status"] = "invalid"
    return result


class _Reader:
    def __init__(self, payload: bytes):
        self.b = payload

    def u32(self, off: int) -> int:
        if off + 4 > len(self.b):
            raise AdbError(f"value offset {off} out of range")
        return struct.unpack_from("<I", self.b, off)[0]

    def blob(self, val: int) -> bytes:
        kind, off = val >> 28, val & 0x0FFFFFFF
        if kind == T_BLOB8:
            return self.b[off + 1:off + 1 + self.b[off]]
        if kind == T_BLOB16:
            return self.b[off + 2:off + 2 + struct.unpack_from("<H", self.b, off)[0]]
        if kind == T_BLOB32:
            return self.b[off + 4:off + 4 + self.u32(off)]
        raise AdbError(f"value {val:#x} is not a blob")

    def slots(self, val: int) -> list[int]:
        """Slots 1..n of an object or array (slot 0 holds the count); a missing slot reads as 0 (null)."""
        if val == 0:
            return []
        if val >> 28 not in (T_ARRAY, T_OBJECT):
            raise AdbError(f"value {val:#x} is not an object or array")
        off = val & 0x0FFFFFFF
        return [self.u32(off + 4 * i) for i in range(1, self.u32(off))]


def _field(slots: list[int], index: int) -> int:
    return slots[index - 1] if len(slots) >= index else 0


def index_name(name: str, tags: list[str]) -> str:
    """The name ``index.json`` lists a package under: an ABI-versioned name loses its ABI suffix (and the '-'
    that separates a suffix following a digit)."""
    for tag in tags:
        if tag.startswith(ABI_TAG):
            abi = tag[len(ABI_TAG):]
            if abi and name.endswith(abi):
                return name[:-len(abi)].rstrip("-") or name
    return name


def packages(db: Adb) -> dict[str, str]:
    """{name as index.json lists it: version} of an index database (schema ``indx``)."""
    if db.schema != b"indx":
        raise AdbError(f"schema {db.schema!r} is not a package index")
    r = _Reader(db.payload)
    root = r.slots(r.u32(4))  # payload header: compat, version, reserved (4 bytes), root value
    out: dict[str, str] = {}
    for val in r.slots(_field(root, NDX_PACKAGES)):
        pkg = r.slots(val)
        tags = [r.blob(t).decode("utf-8", "replace") for t in r.slots(_field(pkg, PI_TAGS))]
        name = r.blob(_field(pkg, PI_NAME)).decode("utf-8", "replace")
        out[index_name(name, tags)] = r.blob(_field(pkg, PI_VERSION)).decode("utf-8", "replace")
    return out


def check_index(index: dict[str, str], signed: bytes, keys: list) -> dict:
    """Signature status of ``signed`` plus whether the unsigned ``index`` ({name: version}) lists exactly the
    packages and versions it signs."""
    db = parse(signed)
    out = verify(db, keys)
    names = packages(db)
    differ = sorted(n for n in set(names) | set(index) if names.get(n) != index.get(n))
    out.update({"packages": len(names), "matches": not differ})
    if differ:
        out["differ"] = differ[:10]
    return out
