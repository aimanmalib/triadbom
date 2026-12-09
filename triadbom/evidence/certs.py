"""Certificates and private keys found in an image (paper Sec. 3), parsed with ``cryptography``.

PEM blocks are found anywhere (any file up to ``files.max_bytes``, or a whole monolithic image); DER is
tried only for files whose extension says certificate or key. Key material never leaves this module:
results carry type, size, location and the SHA-256 of the containing file.
"""

from __future__ import annotations

import binascii
import hashlib
import re
import warnings
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa

from triadbom.model import Evidence
from triadbom.rootfs import image_path, walk_files

KEY_SUFFIX = "PRIVATE KEY"
CERT_LABELS = ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE")


@dataclass
class CertInfo:
    path: str
    offset: int | None
    file_sha256: str
    subject: str
    issuer: str
    serial: str
    not_before: str
    not_after: str
    signature_hash: str | None  # md5, sha1, sha256, ... ; None for EdDSA
    key_type: str  # RSA | EC | DSA | Ed25519 | ...
    key_bits: int
    self_signed: bool
    is_ca: bool
    fingerprint: str  # SHA-256 of the DER certificate

    def evidence(self, attribute: str, value) -> Evidence:
        return Evidence("certificate", self.subject, attribute, value, self.path, self.offset, self.file_sha256,
                        "x509")

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class KeyInfo:
    path: str
    offset: int | None
    file_sha256: str
    label: str  # PEM label or "DER"
    key_type: str | None  # None when the key could not be parsed (encrypted, unknown format)
    key_bits: int | None
    reason: str = ""

    def evidence(self) -> Evidence:
        return Evidence("private-key", self.key_type or self.label, "present", self.key_bits, self.path, self.offset,
                        self.file_sha256, "pem" if self.label != "DER" else "der")

    def to_dict(self) -> dict:
        return asdict(self)


def key_shape(key) -> tuple[str, int]:
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return "RSA", key.key_size
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return "EC", key.curve.key_size
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return "DSA", key.key_size
    if isinstance(key, (dh.DHPublicKey, dh.DHPrivateKey)):
        return "DH", key.key_size
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return "Ed25519", 256
    if isinstance(key, (ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
        return "Ed448", 456
    return type(key).__name__, 0


def _self_signed(cert: x509.Certificate) -> bool:
    if cert.issuer != cert.subject:
        return False
    try:
        cert.verify_directly_issued_by(cert)
    except InvalidSignature:
        return False
    except (UnsupportedAlgorithm, ValueError, TypeError):
        pass  # e.g. a SHA-1 self-signature the library will not verify: same subject and issuer decides
    return True


def cert_info(cert: x509.Certificate, path: str, offset: int | None, file_sha256: str) -> CertInfo:
    try:
        sig = cert.signature_hash_algorithm
        sig_name = sig.name if sig is not None else None
    except UnsupportedAlgorithm:
        sig_name = None
    try:
        key_type, bits = key_shape(cert.public_key())
    except (UnsupportedAlgorithm, ValueError):
        key_type, bits = "unknown", 0
    try:
        is_ca = bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except (x509.ExtensionNotFound, ValueError):
        is_ca = False
    return CertInfo(path, offset, file_sha256, cert.subject.rfc4514_string(), cert.issuer.rfc4514_string(),
                    format(cert.serial_number, "x"), cert.not_valid_before_utc.isoformat(),
                    cert.not_valid_after_utc.isoformat(), sig_name, key_type, bits, _self_signed(cert), is_ca,
                    hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest())


def _private_key(block: bytes, label: str) -> tuple[str | None, int | None, str]:
    try:
        if label.startswith("OPENSSH"):
            key = serialization.load_ssh_private_key(block, password=None)
        else:
            key = serialization.load_pem_private_key(block, password=None)
    except TypeError:
        return None, None, "encrypted"
    except (ValueError, UnsupportedAlgorithm):
        return None, None, "unparsed"
    key_type, bits = key_shape(key)
    return key_type, bits, ""


PEM_BODY = re.compile(rb"\s*(?:[A-Za-z-]+: [^\r\n]*\r?\n)*\s*[A-Za-z0-9+/=\r\n]{16,}\s*")


def pem_blocks(data: bytes, begin: str, label_max: int, body_max: int):
    """(offset, label, block bytes) of each PEM block whose body is PEM text.

    Crypto libraries carry the BEGIN/END marker strings themselves (a parser's string table); the
    bytes between such markers are not base64 and are skipped.
    """
    pattern = re.compile(re.escape(begin.encode()) + rb"([A-Z0-9 ]{1,%d})-----" % label_max)
    for match in pattern.finditer(data):
        label = match.group(1)
        end = data.find(b"-----END " + label + b"-----", match.end(), match.end() + body_max)
        if end == -1 or not PEM_BODY.fullmatch(data, match.end(), end):
            continue
        yield match.start(), label.decode(), data[match.start(): end + len(label) + 14]


def quiet(func):
    """Real CA bundles hold certificates with non-positive serial numbers; cryptography warns on each."""
    def wrapper(*args, **kwargs):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            return func(*args, **kwargs)
    return wrapper


@quiet
def scan_bytes(data: bytes, shown_as: str, file_sha256: str, cfg: dict) -> tuple[list[CertInfo], list[KeyInfo]]:
    certs, keys = [], []
    for offset, label, block in pem_blocks(data, cfg["pem_begin"], cfg["pem_label_max"], cfg["pem_body_max"]):
        if label in CERT_LABELS:
            try:
                certs.append(cert_info(x509.load_pem_x509_certificate(block), shown_as, offset, file_sha256))
            except (ValueError, binascii.Error):
                continue
        elif label.endswith(KEY_SUFFIX):
            key_type, bits, reason = _private_key(block, label)
            keys.append(KeyInfo(shown_as, offset, file_sha256, label, key_type, bits, reason))
    return certs, keys


@quiet
def scan_der(data: bytes, shown_as: str, file_sha256: str) -> tuple[list[CertInfo], list[KeyInfo]]:
    if not data.startswith(b"\x30"):
        return [], []
    try:
        return [cert_info(x509.load_der_x509_certificate(data), shown_as, 0, file_sha256)], []
    except ValueError:
        pass
    try:
        key = serialization.load_der_private_key(data, password=None)
    except TypeError:
        return [], [KeyInfo(shown_as, 0, file_sha256, "DER", None, None, "encrypted")]
    except (ValueError, UnsupportedAlgorithm):
        return [], []
    key_type, bits = key_shape(key)
    return [], [KeyInfo(shown_as, 0, file_sha256, "DER", key_type, bits)]


def scan_rootfs(root: Path, cfg: dict) -> tuple[list[CertInfo], list[KeyInfo]]:
    certs, keys = [], []
    begin = cfg["pem_begin"].encode()
    for path in walk_files(root):
        try:
            if path.stat().st_size > cfg["max_bytes"]:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        shown = image_path(root, path)
        found: tuple[list, list] = ([], [])
        if begin in data:
            found = scan_bytes(data, shown, hashlib.sha256(data).hexdigest(), cfg)
        elif path.suffix.lower() in cfg["der_extensions"]:
            found = scan_der(data, shown, hashlib.sha256(data).hexdigest())
        certs += found[0]
        keys += found[1]
    return certs, keys


def expired(cert: CertInfo, now: datetime) -> bool:
    return datetime.fromisoformat(cert.not_after) < now


def days_left(cert: CertInfo, now: datetime) -> int:
    return (datetime.fromisoformat(cert.not_after) - now).days

