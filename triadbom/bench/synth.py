"""Synthetic artefacts for the mutation benchmark and the tests: TFLite flatbuffers, certificates and keys.

Everything is generated at run time with ``flatbuffers`` and ``cryptography``; no key material is stored.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import flatbuffers
import tflite
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

INT8, UINT8 = tflite.TensorType.INT8, tflite.TensorType.UINT8


def _vector(b: flatbuffers.Builder, items: list, prepend: str, size: int) -> int:
    b.StartVector(size, len(items), size)
    for item in reversed(items):
        getattr(b, prepend)(item)
    return b.EndVector()


def _tensor(b, shape, dtype, buffer, name, scale=None, zero=None) -> int:
    name_off, shape_off = b.CreateString(name), _vector(b, shape, "PrependInt32", 4)
    quant = None
    if scale is not None:
        s, z = _vector(b, [scale], "PrependFloat32", 4), _vector(b, [zero], "PrependInt64", 8)
        b.StartObject(4)
        b.PrependUOffsetTRelativeSlot(2, s, 0)
        b.PrependUOffsetTRelativeSlot(3, z, 0)
        quant = b.EndObject()
    b.StartObject(5)
    b.PrependUOffsetTRelativeSlot(0, shape_off, 0)
    b.PrependInt8Slot(1, dtype, 0)
    b.PrependUint32Slot(2, buffer, 0)
    b.PrependUOffsetTRelativeSlot(3, name_off, 0)
    if quant is not None:
        b.PrependUOffsetTRelativeSlot(4, quant, 0)
    return b.EndObject()


def build_tflite(ops=("CONV_2D", "FULLY_CONNECTED"), payload: bytes = b"\x07" * 64, version: int = 3,
                 description: str = "synthetic", subgraphs: int = 1) -> bytes:
    """A small, schema-valid TFLite model: one subgraph, one operator per op code, two buffers."""
    b = flatbuffers.Builder(1024)
    desc = b.CreateString(description)
    data = b.CreateByteVector(payload)
    b.StartObject(3)
    b.PrependUOffsetTRelativeSlot(0, data, 0)
    buf1 = b.EndObject()
    b.StartObject(3)
    buf0 = b.EndObject()
    buffers = _vector(b, [buf0, buf1], "PrependUOffsetTRelative", 4)
    codes = []
    for op in ops:
        code = getattr(tflite.BuiltinOperator, op)
        b.StartObject(4)
        b.PrependInt8Slot(0, min(code, 127), 0)
        b.PrependInt32Slot(2, 1, 1)
        b.PrependInt32Slot(3, code, 0)
        codes.append(b.EndObject())
    op_codes = _vector(b, codes, "PrependUOffsetTRelative", 4)
    graphs = []
    for _ in range(subgraphs):
        t_in = _tensor(b, [1, 3, 40], INT8, 0, "input", 0.1, -128)
        t_out = _tensor(b, [1, 1], UINT8, 1, "output", 0.00390625, 0)
        tensors = _vector(b, [t_in, t_out], "PrependUOffsetTRelative", 4)
        operators = []
        for index in range(len(ops)):
            ins, outs = _vector(b, [0], "PrependInt32", 4), _vector(b, [1], "PrependInt32", 4)
            b.StartObject(3)
            b.PrependUint32Slot(0, index, 0)
            b.PrependUOffsetTRelativeSlot(1, ins, 0)
            b.PrependUOffsetTRelativeSlot(2, outs, 0)
            operators.append(b.EndObject())
        op_vec = _vector(b, operators, "PrependUOffsetTRelative", 4)
        ins, outs = _vector(b, [0], "PrependInt32", 4), _vector(b, [1], "PrependInt32", 4)
        name = b.CreateString("main")
        b.StartObject(5)
        b.PrependUOffsetTRelativeSlot(0, tensors, 0)
        b.PrependUOffsetTRelativeSlot(1, ins, 0)
        b.PrependUOffsetTRelativeSlot(2, outs, 0)
        b.PrependUOffsetTRelativeSlot(3, op_vec, 0)
        b.PrependUOffsetTRelativeSlot(4, name, 0)
        graphs.append(b.EndObject())
    sub_vec = _vector(b, graphs, "PrependUOffsetTRelative", 4)
    b.StartObject(5)
    b.PrependUint32Slot(0, version, 0)
    b.PrependUOffsetTRelativeSlot(1, op_codes, 0)
    b.PrependUOffsetTRelativeSlot(2, sub_vec, 0)
    b.PrependUOffsetTRelativeSlot(3, desc, 0)
    b.PrependUOffsetTRelativeSlot(4, buffers, 0)
    b.Finish(b.EndObject(), file_identifier=b"TFL3")
    return bytes(b.Output())


def new_key(kind: str = "rsa", bits: int = 2048):
    return (rsa.generate_private_key(public_exponent=65537, key_size=bits) if kind == "rsa"
            else ec.generate_private_key(ec.SECP256R1()))


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def cert(cn: str, subject_key, now: datetime, issuer_cn: str | None = None, issuer_key=None,
         days: tuple[int, int] = (-30, 365), ca: bool = False, digest=None) -> x509.Certificate:
    """Self-signed when ``issuer_key`` is None; validity is relative to ``now``."""
    signer = issuer_key or subject_key
    builder = (x509.CertificateBuilder()
               .subject_name(_name(cn))
               .issuer_name(_name(issuer_cn or cn))
               .public_key(subject_key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now + timedelta(days=days[0]))
               .not_valid_after(now + timedelta(days=days[1]))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    return builder.sign(signer, digest or hashes.SHA256())


def pem(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def key_pem(private_key, password: bytes | None = None, fmt=serialization.PrivateFormat.TraditionalOpenSSL) -> bytes:
    encryption = (serialization.BestAvailableEncryption(password) if password
                  else serialization.NoEncryption())
    return private_key.private_bytes(serialization.Encoding.PEM, fmt, encryption)
