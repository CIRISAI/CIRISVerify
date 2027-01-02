#!/usr/bin/env python3
"""Recovery copies made without Verify's code: Python's hashlib and the
`cryptography` package (Argon2id from OpenSSL, AES-256-GCM, Ed25519).

    python3 gen_recovery_copy.py     writes recovery_copy_v1.json beside itself

`src/recovery_copy.rs` states the format. Every seed here is a test value."""

import hashlib
import json
import pathlib
import unicodedata

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

FORMAT = "ciris-agent-recovery-copy/1"


def copy(seed, password, salt, nonce, memory_kib=65536, passes=3, lanes=4,
         public=None, **other):
    """The members of one copy; `other` states a member otherwise than it is."""
    public = public or Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    aad = FORMAT.encode() + b"\0" + public
    for n in (memory_kib, passes, lanes):
        aad += n.to_bytes(4, "big")
    aad += salt
    key = Argon2id(salt=salt, length=32, iterations=passes, lanes=lanes,
                   memory_cost=memory_kib).derive(unicodedata.normalize("NFC", password).encode())
    sealed = AESGCM(key).encrypt(nonce, seed, aad)
    made = {
        "format": FORMAT,
        "public_key": public.hex(),
        "kdf": "argon2id",
        "memory_kib": memory_kib,
        "passes": passes,
        "lanes": lanes,
        "salt": salt.hex(),
        "cipher": "aes-256-gcm",
        "nonce": nonce.hex(),
        "sealed": sealed.hex(),
        "check": hashlib.sha256(aad + nonce + sealed).hexdigest(),
    }
    return {**made, **other}


def text(members):
    return json.dumps(members, indent=2) + "\n"


def main():
    a, b = bytes([1]) * 32, bytes([2]) * 32
    salt, nonce = bytes(range(16)), bytes(range(12))
    word = "correct horse battery"
    # One password in two spellings: e and a combining acute, and the one letter.
    accented, composed = "cafe\u0301 au lait 12", "caf\u00e9 au lait 12"
    plain = copy(a, word, salt, nonce)
    light = dict(memory_kib=64, passes=1, lanes=1)
    small = copy(a, word, salt, nonce, **light)

    def changed(member, value):
        return text({**small, member: value})

    flipped = small["sealed"][:-1] + ("0" if small["sealed"][-1] != "0" else "1")
    own_key = Ed25519PrivateKey.from_private_bytes(a).public_key().public_bytes_raw()
    other_key = Ed25519PrivateKey.from_private_bytes(b).public_key().public_bytes_raw()
    opens = [
        ("as_written", text(plain), word, salt, nonce),
        ("accented_password", text(copy(a, accented, salt, nonce)), composed, salt, nonce),
        ("another_cost", text(small), word, None, None),
        ("one_line", json.dumps(small), word, None, None),
    ]
    refused = [
        ("another_password", text(small), word + "!", "wrong_password"),
        ("empty_password", text(small), "", "wrong_password"),
        ("sealed_changed", changed("sealed", flipped), word, "damaged"),
        ("public_key_changed", changed("public_key", other_key.hex()), word, "damaged"),
        ("cost_changed", changed("passes", 2), word, "damaged"),
        ("cut_off", text(small)[:-120], word, "damaged"),
        ("member_missing", text({k: v for k, v in small.items() if k != "salt"}), word, "damaged"),
        ("member_added", changed("note", "x"), word, "damaged"),
        ("no_check", changed("check", "00" * 32), word, "damaged"),
        ("sealed_shorter", changed("sealed", small["sealed"][:-2]), word, "damaged"),
        ("two_seeds", text(copy(a + b, word, salt, nonce, public=own_key, **light)), word, "damaged"),
        ("public_key_of_another",
         text(copy(a, word, salt, nonce, public=other_key, **light)), word, "damaged"),
        ("cost_too_high",
         text(copy(a, word, salt, nonce, memory_kib=262145, passes=1, lanes=1)), word,
         "unknown_form"),
        ("another_kdf", changed("kdf", "scrypt"), word, "unknown_form"),
        ("another_cipher", changed("cipher", "chacha20-poly1305"), word, "unknown_form"),
        ("a_later_format", changed("format", "ciris-agent-recovery-copy/2"), word, "unknown_form"),
        ("another_file", json.dumps({"format": "x"}), word, "not_a_copy"),
        ("no_json", "-----BEGIN PRIVATE KEY-----", word, "not_a_copy"),
        ("empty", "", word, "not_a_copy"),
    ]
    vectors = {
        "format": FORMAT,
        "seed": a.hex(),
        "opens": [
            {"name": name, "copy": made, "password": password,
             **({"salt": s.hex(), "nonce": n.hex()} if s else {})}
            for name, made, password, s, n in opens
        ],
        "refused": [
            {"name": name, "copy": made, "password": password, "reason": reason}
            for name, made, password, reason in refused
        ],
    }
    out = pathlib.Path(__file__).with_name("recovery_copy_v1.json")
    out.write_text(json.dumps(vectors, indent=1, ensure_ascii=True) + "\n")


if __name__ == "__main__":
    main()
