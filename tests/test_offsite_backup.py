import pytest
from cryptography.exceptions import InvalidTag

from offsite_backup import decrypt_file, encrypt_file, load_key


def test_encrypted_backup_round_trip_and_no_plaintext(tmp_path):
    source = tmp_path / "backup.sqlite3"
    encrypted = tmp_path / "backup.sqlite3.enc"
    restored = tmp_path / "restored.sqlite3"
    source.write_bytes(b"private hunterai database contents")
    key = bytes(range(32))

    encrypt_file(source, encrypted, key)

    assert encrypted.read_bytes() != source.read_bytes()
    assert source.read_bytes() not in encrypted.read_bytes()
    assert encrypted.stat().st_mode & 0o777 == 0o600
    decrypt_file(encrypted, restored, key)
    assert restored.read_bytes() == source.read_bytes()


def test_encrypted_backup_rejects_wrong_key_and_tampering(tmp_path):
    source = tmp_path / "backup.sqlite3"
    encrypted = tmp_path / "backup.sqlite3.enc"
    source.write_bytes(b"database")
    encrypt_file(source, encrypted, bytes(range(32)))

    with pytest.raises(InvalidTag):
        decrypt_file(encrypted, tmp_path / "wrong.sqlite3", bytes(reversed(range(32))))

    damaged = bytearray(encrypted.read_bytes())
    damaged[-1] ^= 1
    encrypted.write_bytes(damaged)
    with pytest.raises(InvalidTag):
        decrypt_file(encrypted, tmp_path / "damaged.sqlite3", bytes(range(32)))


def test_key_requires_32_bytes():
    with pytest.raises(ValueError):
        load_key("abcd")
