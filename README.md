# pqfile

A small command-line tool that encrypts files using post-quantum cryptography:
ML-KEM-768 (NIST FIPS 203) with AES-256-GCM, using the `cryptography` library.

> **Educational project.** It has not been security audited. Do not use it to protect real secrets.
> The first version was written with the help of an AI assistant (Claude).

## Usage

```bash
pip install -r requirements.txt
python pqfile.py keygen                      # creates my.pub and my.key
python pqfile.py encrypt note.txt            # creates note.txt.pq
python pqfile.py decrypt note.txt.pq --out note-decrypted.txt
```

## How it works

1. ML-KEM creates a shared secret for the recipient's public key.
2. HKDF turns that secret into an AES key, and AES-GCM encrypts the file.
3. The private key is stored encrypted with your password (scrypt).

## Limitations

- The whole file is loaded into memory.
- Files are not signed, so you cannot tell who encrypted them.
- ML-KEM only (no hybrid with classical cryptography yet).

## Next steps

- [ ] Hybrid mode (X25519 + ML-KEM)
- [ ] Signatures with ML-DSA
- [ ] Streaming for large files
