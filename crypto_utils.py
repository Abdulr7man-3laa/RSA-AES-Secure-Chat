"""
crypto_utils.py
All encryption code is in one file. The web app is in another file (app.py).

The idea (Hybrid Encryption):
  - RSA: We use it only once to send the AES key safely.
  - AES: We use it for all chat messages (it is much faster than RSA).
"""
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

AES_KEY_SIZE = 32   # 32 bytes = AES-256
RSA_KEY_BITS = 2048  # Minimum safe key size


# ---------------------------------------------------------------- RSA
def generate_rsa_keypair():
    """Return (private_key, public_key) as bytes (PEM format)."""
    key = RSA.generate(RSA_KEY_BITS)
    return key.export_key(), key.publickey().export_key()


def rsa_encrypt(public_key_pem: bytes, data: bytes) -> bytes:
    """Encrypt data with the public key. Used only for the AES key (RSA cannot encrypt large messages)."""
    cipher = PKCS1_OAEP.new(RSA.import_key(public_key_pem))  # OAEP = safe padding
    return cipher.encrypt(data)


def rsa_decrypt(private_key_pem: bytes, data: bytes) -> bytes:
    """Decrypt data with the private key."""
    cipher = PKCS1_OAEP.new(RSA.import_key(private_key_pem))
    return cipher.decrypt(data)


# ---------------------------------------------------------------- AES
def generate_aes_key() -> bytes:
    return get_random_bytes(AES_KEY_SIZE)


def aes_encrypt(key: bytes, plaintext: str) -> bytes:
    """
    AES-CBC encryption.
    - A new random IV for each message (not a secret; sent before the ciphertext).
    - pad: makes the message length a multiple of 16 bytes.
    Result: IV (16 bytes) + ciphertext
    """
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext.encode("utf-8"), AES.block_size))
    return iv + ciphertext


def aes_decrypt(key: bytes, data: bytes) -> str:
    iv, ciphertext = data[:16], data[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size).decode("utf-8")


# ---------------------------------------------------------------- self test
if __name__ == "__main__":
    # RSA
    priv, pub = generate_rsa_keypair()
    k = generate_aes_key()
    assert rsa_decrypt(priv, rsa_encrypt(pub, k)) == k
    # AES
    msg = "اهلا hello 123"
    assert aes_decrypt(k, aes_encrypt(k, msg)) == msg
    # Encrypting the same message twice gives a different ciphertext (because of the random IV)
    assert aes_encrypt(k, msg) != aes_encrypt(k, msg)
    print("crypto_utils OK")
