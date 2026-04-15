from crypto.aes import MAGIC, ALGO_CAESAR, HEADER_SIZE, is_encrypted, get_algorithm

def caesar_encrypt(data: bytes, shift: int) -> bytes:
    if is_encrypted(data):
        algo = get_algorithm(data)
        raise ValueError(
            f"This file is already encrypted by SecureFile "
            f"({'using ' + algo if algo else ''}). Decrypt it first."
        )
    header = MAGIC + bytes([ALGO_CAESAR])
    payload = bytes((b + shift) % 256 for b in data)
    return header + payload


def caesar_decrypt(data: bytes, shift: int) -> bytes:
    if not is_encrypted(data):
        raise ValueError(
            "This file does not appear to be encrypted by SecureFile."
        )
    stored_algo = get_algorithm(data)
    if stored_algo != 'Caesar':
        raise ValueError(
            f"Algorithm mismatch: this file was encrypted with {stored_algo}, "
            f"but you selected Caesar. Switch to the correct algorithm."
        )
    payload = data[HEADER_SIZE:]
    return bytes((b - shift) % 256 for b in payload)