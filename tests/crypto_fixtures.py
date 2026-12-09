"""Certificates and keys generated at test time with ``cryptography`` (nothing secret is committed)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

SHA256_RSA = bytes.fromhex("06092a864886f70d01010b")  # OID sha256WithRSAEncryption
SHA1_RSA = bytes.fromhex("06092a864886f70d010105")  # OID sha1WithRSAEncryption
NOW = datetime(2026, 12, 9, tzinfo=timezone.utc)
_KEYS: dict[tuple, object] = {}


def key(kind: str = "rsa", bits: int = 2048):
    """Generated once per (kind, bits) per test run; RSA generation is the slow part."""
    if (kind, bits) not in _KEYS:
        _KEYS[(kind, bits)] = (rsa.generate_private_key(public_exponent=65537, key_size=bits) if kind == "rsa"
                               else ec.generate_private_key(ec.SECP256R1()))
    return _KEYS[(kind, bits)]


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def cert(cn: str, subject_key, issuer_cn: str | None = None, issuer_key=None, days: tuple[int, int] = (-30, 365),
         ca: bool = False, digest=None) -> x509.Certificate:
    """Self-signed when ``issuer_key`` is None; validity is relative to NOW."""
    signer = issuer_key or subject_key
    builder = (x509.CertificateBuilder()
               .subject_name(_name(cn))
               .issuer_name(_name(issuer_cn or cn))
               .public_key(subject_key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(NOW + timedelta(days=days[0]))
               .not_valid_after(NOW + timedelta(days=days[1]))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    return builder.sign(signer, digest or hashes.SHA256())


def pem(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def der(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.DER)


def key_pem(private_key, password: bytes | None = None, fmt=serialization.PrivateFormat.TraditionalOpenSSL) -> bytes:
    encryption = (serialization.BestAvailableEncryption(password) if password
                  else serialization.NoEncryption())
    return private_key.private_bytes(serialization.Encoding.PEM, fmt, encryption)


def sha1_cert(cn: str, subject_key, issuer_cn: str | None = None, issuer_rsa=None, **kw) -> x509.Certificate:
    """A sha1WithRSAEncryption certificate. ``cryptography`` refuses to build one, so a SHA-256 certificate
    is rewritten: both algorithm OIDs are swapped (same length) and the new TBS is re-signed with SHA-1."""
    signer = issuer_rsa or subject_key
    data = der(cert(cn, subject_key, issuer_cn, issuer_rsa, **kw))
    tbs = x509.load_der_x509_certificate(data).tbs_certificate_bytes.replace(SHA256_RSA, SHA1_RSA)
    signature = signer.sign(tbs, padding.PKCS1v15(), hashes.SHA1())
    rewritten = data.replace(SHA256_RSA, SHA1_RSA)
    return x509.load_der_x509_certificate(rewritten[:-len(signature)] + signature)
