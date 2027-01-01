# SPDX-License-Identifier: Apache-2.0
"""Verify the standalone Rust consumer with independent host implementations."""
import hashlib
import hmac
import subprocess
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils, x25519


def verify(executable):
    lines = subprocess.check_output([executable], text=True).splitlines()
    results = {name: bytes.fromhex(value) for name, value in map(str.split, lines)}

    def check(name, expected):
        if results[name] != expected:
            raise ValueError(f"{name} mismatch")

    message = b"abc"
    for algorithm in ("sha256", "sha512"):
        check(algorithm, hashlib.new(algorithm, message).digest())
    for algorithm in ("sha1", "sha256", "sha512"):
        for n in (0, 63, 64, 65, 127, 128, 129, 131):
            check(f"hmac-{algorithm}-{n}", hmac.digest(b"\xaa" * n, message, algorithm))
    check("keccak", bytes.fromhex("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"))

    private = bytes(range(1, 33))
    public = ec.derive_private_key(int.from_bytes(private, "big"), ec.SECP256K1()).public_key()
    check("secp256k1", public.public_bytes(serialization.Encoding.X962,
                                         serialization.PublicFormat.UncompressedPoint)[1:])
    raw = results["ecdsa"]
    signature = utils.encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    # Prehashed supplies the digest width to OpenSSL. It never hashes Keccak again.
    public.verify(signature, results["keccak"], ec.ECDSA(utils.Prehashed(hashes.SHA256())))

    ed = ed25519.Ed25519PrivateKey.from_private_bytes(private).public_key()
    check("ed25519", ed.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    ed.verify(results["eddsa"], message)
    x = x25519.X25519PrivateKey.from_private_bytes(private)
    check("x25519", x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    check("agreement", x.exchange(x25519.X25519PublicKey.from_public_bytes(b"\x42" * 32)))


if __name__ == "__main__":
    verify(sys.argv[1])
    print("Rust native interop passed")
