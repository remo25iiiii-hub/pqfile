"""pqfile: encrypt files with ML-KEM-768 + AES-256-GCM. Educational project."""
import argparse
import getpass
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

KEY_MAGIC = b"PQK1"
FILE_MAGIC = b"PQF1"
SALT_LEN, NONCE_LEN, KEM_CT_LEN = 16, 12, 1088


def _password_key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode())


def _file_key(shared_secret: bytes) -> bytes:
    return HKDF(algorithm=SHA256(), length=32, salt=None, info=b"pqfile v1").derive(shared_secret)


def generate_keys(password: str) -> tuple[bytes, bytes]:
    """Return (public key bytes, password-encrypted private key bytes)."""
    private = mlkem.MLKEM768PrivateKey.generate()
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    sealed = AESGCM(_password_key(password, salt)).encrypt(nonce, private.private_bytes_raw(), KEY_MAGIC)
    return private.public_key().public_bytes_raw(), KEY_MAGIC + salt + nonce + sealed


def load_private_key(data: bytes, password: str) -> mlkem.MLKEM768PrivateKey:
    if data[:4] != KEY_MAGIC:
        raise ValueError("not a pqfile private key")
    salt = data[4:4 + SALT_LEN]
    nonce = data[4 + SALT_LEN:4 + SALT_LEN + NONCE_LEN]
    sealed = data[4 + SALT_LEN + NONCE_LEN:]
    try:
        seed = AESGCM(_password_key(password, salt)).decrypt(nonce, sealed, KEY_MAGIC)
    except InvalidTag:
        raise ValueError("wrong password or damaged key file") from None
    return mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)


def encrypt(plaintext: bytes, public_key: bytes) -> bytes:
    public = mlkem.MLKEM768PublicKey.from_public_bytes(public_key)
    shared_secret, kem_ct = public.encapsulate()
    nonce = os.urandom(NONCE_LEN)
    header = FILE_MAGIC + kem_ct + nonce
    return header + AESGCM(_file_key(shared_secret)).encrypt(nonce, plaintext, header)


def decrypt(blob: bytes, private: mlkem.MLKEM768PrivateKey) -> bytes:
    header_len = 4 + KEM_CT_LEN + NONCE_LEN
    if blob[:4] != FILE_MAGIC or len(blob) < header_len + 16:
        raise ValueError("not a pqfile encrypted file")
    header = blob[:header_len]
    shared_secret = private.decapsulate(header[4:4 + KEM_CT_LEN])
    try:
        return AESGCM(_file_key(shared_secret)).decrypt(header[-NONCE_LEN:], blob[header_len:], header)
    except InvalidTag:
        raise ValueError("wrong key, or the file was modified") from None


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _write_new(path: str, data: bytes, mode: int = 0o644) -> None:
    """Create a file and refuse to overwrite an existing one."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="pqfile", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("keygen", help="create my.pub and my.key")
    enc = sub.add_parser("encrypt", help="encrypt a file")
    enc.add_argument("file")
    enc.add_argument("--pub", default="my.pub")
    dec = sub.add_parser("decrypt", help="decrypt a .pq file")
    dec.add_argument("file")
    dec.add_argument("--key", default="my.key")
    dec.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    try:
        if args.command == "keygen":
            for path in ("my.pub", "my.key"):
                if os.path.exists(path):
                    raise ValueError(f"{path} already exists")
            password = getpass.getpass("New password: ")
            if len(password) < 8:
                raise ValueError("password must be at least 8 characters")
            if password != getpass.getpass("Repeat password: "):
                raise ValueError("passwords do not match")
            public, private = generate_keys(password)
            _write_new("my.key", private, 0o600)
            _write_new("my.pub", public)
            print("Created my.pub (share it) and my.key (keep it secret).")
        elif args.command == "encrypt":
            _write_new(args.file + ".pq", encrypt(_read(args.file), _read(args.pub)))
            print(f"Encrypted to {args.file}.pq")
        else:
            private = load_private_key(_read(args.key), getpass.getpass("Password: "))
            _write_new(args.out, decrypt(_read(args.file), private), 0o600)
            print(f"Decrypted to {args.out}")
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
