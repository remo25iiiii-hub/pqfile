import pytest

import pqfile

PASSWORD = "correct horse battery"


@pytest.fixture(scope="module")
def keys():
    public, sealed = pqfile.generate_keys(PASSWORD)
    return public, sealed, pqfile.load_private_key(sealed, PASSWORD)


@pytest.mark.parametrize("data", [b"", b"hello", bytes(range(256)) * 1000])
def test_roundtrip(keys, data):
    public, _, private = keys
    assert pqfile.decrypt(pqfile.encrypt(data, public), private) == data


@pytest.mark.parametrize("position", [10, 1095, -1])
def test_tampering_is_detected(keys, position):
    public, _, private = keys
    blob = bytearray(pqfile.encrypt(b"secret", public))
    blob[position] ^= 1
    with pytest.raises(ValueError):
        pqfile.decrypt(bytes(blob), private)


def test_wrong_password(keys):
    with pytest.raises(ValueError):
        pqfile.load_private_key(keys[1], "wrong password")


def test_other_key_cannot_decrypt(keys):
    blob = pqfile.encrypt(b"secret", keys[0])
    _, sealed = pqfile.generate_keys(PASSWORD)
    with pytest.raises(ValueError):
        pqfile.decrypt(blob, pqfile.load_private_key(sealed, PASSWORD))


def test_command_line(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(pqfile.getpass, "getpass", lambda prompt: PASSWORD)
    (tmp_path / "note.txt").write_bytes(b"my note")
    assert pqfile.main(["keygen"]) == 0
    assert pqfile.main(["encrypt", "note.txt"]) == 0
    assert pqfile.main(["decrypt", "note.txt.pq", "--out", "out.txt"]) == 0
    assert (tmp_path / "out.txt").read_bytes() == b"my note"
    assert pqfile.main(["keygen"]) == 1
