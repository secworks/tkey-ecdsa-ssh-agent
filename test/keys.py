# SPDX-FileCopyrightText: 2026 Tillitis AB <tillitis.se>
# SPDX-License-Identifier: BSD-2-Clause

import hmac
import subprocess
from base64 import b64encode
from enum import Enum
from hashlib import blake2s
from pathlib import Path

from .tt.drivers.tkey import TKeyType
from .tt.models.cdi import calc_cdi_bellatrix, calc_cdi_castor_direct

DEVICE_APP = Path("../cmd/tkey-ecdsa-ssh-agent/device-app/tkey-ecdsa-signer.bin")
P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffff"
    "c7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    16,
)
SHA256_DIGEST_BYTES = 32
SCALAR_BYTES = 48
POINT_BYTES = 1 + 2 * SCALAR_BYTES
KEY_TYPE = b"ecdsa-sha2-nistp384"


def derive_scalar(cdi: bytes) -> bytes:
    # Match the device app's seed, including the C string terminator and curve ID.
    seed = b"TKey ECDSA scalar v1\x00\x02" + cdi
    key = bytes(SHA256_DIGEST_BYTES)
    value = b"\x01" * SHA256_DIGEST_BYTES
    for separator in (b"\x00", b"\x01"):
        key = hmac.digest(key, value + separator + seed, "sha256")
        value = hmac.digest(key, value, "sha256")

    # HMAC-DRBG generates a candidate and updates its state after each request.
    while True:
        first = hmac.digest(key, value, "sha256")
        second = hmac.digest(key, first, "sha256")
        candidate = (first + second)[:SCALAR_BYTES]
        if 0 < int.from_bytes(candidate, "big") < P384_ORDER:
            return candidate
        key = hmac.digest(key, second + b"\x00", "sha256")
        value = hmac.digest(key, second, "sha256")


def encode_public_key(scalar: bytes) -> str:
    # SEC 1 ECPrivateKey with a named secp384r1 curve and no public point.
    sec1 = (
        bytes.fromhex("303e0201010430") + scalar + bytes.fromhex("a00706052b81040022")
    )
    result = subprocess.run(
        ["openssl", "ec", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=sec1,
        capture_output=True,
        check=True,
    )
    # SubjectPublicKeyInfo header for an uncompressed secp384r1 point.
    header = bytes.fromhex("3076301006072a8648ce3d020106052b81040022036200")
    point = result.stdout[len(header) :]
    if (
        not result.stdout.startswith(header)
        or len(point) != POINT_BYTES
        or not point.startswith(b"\x04")
    ):
        msg = "OpenSSL did not return an uncompressed P-384 public point"
        raise ValueError(msg)
    fields = (KEY_TYPE, b"nistp384", point)
    wire_key = b"".join(len(field).to_bytes(4, "big") + field for field in fields)
    return f"{KEY_TYPE.decode('ascii')} {b64encode(wire_key).decode('ascii')}"


class FullUss(Enum):
    NO = False
    YES = True


def derive_expected_pubkey(
    tkey_type: TKeyType, uss_phrase: str | None, full_uss: FullUss | None = None
) -> str:
    user_uss = (uss_phrase or "").encode("utf-8")
    uss_digest = blake2s(b"tkey-ecdsa-ssh-agent:v1:p384\x00" + user_uss).digest()
    if tkey_type != TKeyType.CastorPre and full_uss != FullUss.YES:
        uss_digest = uss_digest[1:] + b"\x00"

    app = DEVICE_APP.read_bytes()
    match tkey_type:
        case TKeyType.Bellatrix | TKeyType.BellatrixUnlocked:
            cdi = calc_cdi_bellatrix(app, uss_digest=uss_digest)
        case TKeyType.CastorPre:
            cdi = calc_cdi_castor_direct(app, uss_digest=uss_digest)

    return encode_public_key(derive_scalar(cdi))
