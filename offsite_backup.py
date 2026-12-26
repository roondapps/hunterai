#!/usr/bin/env python3
"""Create a verified SQLite backup, encrypt it, and upload it to S3-compatible storage."""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

import boto3
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MAGIC = b"HAIENC1"
NONCE_SIZE = 12


def load_key(value: str | None = None) -> bytes:
    raw = value if value is not None else os.getenv("HUNTERAI_BACKUP_ENCRYPTION_KEY", "")
    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError("HUNTERAI_BACKUP_ENCRYPTION_KEY must be 64 hexadecimal characters") from exc
    if len(key) != 32:
        raise ValueError("HUNTERAI_BACKUP_ENCRYPTION_KEY must decode to exactly 32 bytes")
    return key


def encrypt_file(source: Path, destination: Path, key: bytes) -> Path:
    if not source.is_file():
        raise FileNotFoundError(f"Backup source does not exist: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    nonce = os.urandom(NONCE_SIZE)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(MAGIC)
    fd, temp_name = tempfile.mkstemp(prefix=".hunterai-encrypted-", dir=destination.parent)
    os.close(fd)
    temporary = Path(temp_name)
    try:
        with source.open("rb") as input_file, temporary.open("wb") as output_file:
            output_file.write(MAGIC + nonce)
            while chunk := input_file.read(1024 * 1024):
                output_file.write(encryptor.update(chunk))
            output_file.write(encryptor.finalize())
            output_file.write(encryptor.tag)
            output_file.flush()
            os.fsync(output_file.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    return destination


def decrypt_file(source: Path, destination: Path, key: bytes) -> Path:
    payload = source.read_bytes()
    header_size = len(MAGIC) + NONCE_SIZE
    if not source.is_file() or source.stat().st_size <= header_size + 16:
        raise ValueError("Invalid HunterAI encrypted backup format")
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".hunterai-decrypted-", dir=destination.parent)
    os.close(fd)
    temporary = Path(temp_name)
    try:
        with source.open("rb") as input_file, temporary.open("wb") as output_file:
            header = input_file.read(header_size)
            if len(header) != header_size or header[:len(MAGIC)] != MAGIC:
                raise ValueError("Invalid HunterAI encrypted backup format")
            nonce = header[len(MAGIC):]
            input_file.seek(-16, os.SEEK_END)
            tag = input_file.read(16)
            input_file.seek(header_size)
            remaining = source.stat().st_size - header_size - 16
            decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
            decryptor.authenticate_additional_data(MAGIC)
            while remaining:
                chunk = input_file.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise ValueError("Truncated encrypted backup")
                remaining -= len(chunk)
                output_file.write(decryptor.update(chunk))
            output_file.write(decryptor.finalize())
            output_file.flush()
            os.fsync(output_file.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    return destination


def upload_file(source: Path, bucket: str, object_key: str, endpoint_url: str | None = None,
                region: str | None = None) -> None:
    if not bucket or not object_key:
        raise ValueError("S3 bucket and object key are required")
    client = boto3.client("s3", endpoint_url=endpoint_url or None, region_name=region or None)
    client.upload_file(str(source), bucket, object_key,
                       ExtraArgs={"ServerSideEncryption": "AES256"})


def run() -> Path:
    from backup_restore import create_backup

    database = Path(os.getenv("HUNTERAI_DB_PATH", "/data/hunterai.db"))
    backup_dir = Path(os.getenv("HUNTERAI_BACKUP_DIR", "/backups"))
    encrypted_dir = Path(os.getenv("HUNTERAI_ENCRYPTED_BACKUP_DIR", "/backups/encrypted"))
    retention = int(os.getenv("HUNTERAI_BACKUP_RETENTION_DAYS", "14"))
    bucket = os.getenv("HUNTERAI_S3_BUCKET", "")
    prefix = os.getenv("HUNTERAI_S3_PREFIX", "hunterai")
    key = load_key()
    plain = create_backup(database, backup_dir, retention)
    encrypted = encrypt_file(plain, encrypted_dir / f"{plain.name}.enc", key)
    object_key = f"{prefix.strip('/')}/{encrypted.name}".lstrip("/")
    upload_file(encrypted, bucket, object_key, os.getenv("HUNTERAI_S3_ENDPOINT_URL"),
                os.getenv("HUNTERAI_S3_REGION"))
    encrypted.unlink(missing_ok=True)
    plain.unlink(missing_ok=True)
    print(f"Encrypted backup uploaded: s3://{bucket}/{object_key}")
    return encrypted


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--decrypt", nargs=2, metavar=("ENCRYPTED_FILE", "OUTPUT_FILE"),
                        help="decrypt an encrypted backup for the existing verified restore workflow")
    args = parser.parse_args()
    try:
        if args.decrypt:
            result = decrypt_file(Path(args.decrypt[0]), Path(args.decrypt[1]), load_key())
            print(f"Encrypted backup decrypted: {result}")
        else:
            run()
        return 0
    except Exception as exc:
        print(f"Off-site backup failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
