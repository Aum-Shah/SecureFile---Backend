from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes

# ── Wire format constants ─────────────────────────────────────────────────────
MAGIC        = b'SFILE'   # 5-byte magic prefix on all SecureFile-encrypted files
ALGO_AES     = 0x01       # algorithm identifier stored in byte[5]
ALGO_CAESAR  = 0x02

HEADER_SIZE  = 6          # MAGIC(5) + ALGO(1)
SALT_SIZE    = 16
KEY_SIZE     = 32         # AES-256

# AES wire format:
#   MAGIC(5) | ALGO_AES(1) | salt(16) | nonce(16) | tag(16) | ciphertext
# Caesar wire format:
#   MAGIC(5) | ALGO_CAESAR(1) | shifted_content


def is_encrypted(data: bytes) -> bool:
    """True if data starts with our magic header."""
    return len(data) >= HEADER_SIZE and data[:5] == MAGIC


def get_algorithm(data: bytes) -> str | None:
    """Return 'AES' | 'Caesar' | 'Unknown' for encrypted data, None otherwise."""
    if not is_encrypted(data):
        return None
    algo_byte = data[5]
    return {ALGO_AES: 'AES', ALGO_CAESAR: 'Caesar'}.get(algo_byte, 'Unknown')


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    return PBKDF2(passphrase.encode(), salt, dkLen=KEY_SIZE, count=100_000)


def aes_encrypt(data: bytes, passphrase: str) -> bytes:
    if is_encrypted(data):
        algo = get_algorithm(data)
        raise ValueError(
            f"This file is already encrypted by SecureFile "
            f"({'using ' + algo if algo else ''}). Decrypt it first."
        )
    salt = get_random_bytes(SALT_SIZE)
    key = _derive_key(passphrase, salt)
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return MAGIC + bytes([ALGO_AES]) + salt + cipher.nonce + tag + ciphertext


def aes_decrypt(data: bytes, passphrase: str) -> bytes:
    if not is_encrypted(data):
        raise ValueError(
            "This file does not appear to be encrypted by SecureFile."
        )
    stored_algo = get_algorithm(data)
    if stored_algo != 'AES':
        raise ValueError(
            f"Algorithm mismatch: this file was encrypted with {stored_algo}, "
            f"but you selected AES. Switch to the correct algorithm."
        )
    body = data[HEADER_SIZE:]
    if len(body) < 48:
        raise ValueError("File is too short — it appears to be corrupted.")
    salt, body  = body[:SALT_SIZE], body[SALT_SIZE:]
    nonce, body = body[:16],        body[16:]
    tag, ciphertext = body[:16],    body[16:]
    key = _derive_key(passphrase, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise ValueError(
            "Decryption failed: wrong passphrase or corrupted file."
        )
