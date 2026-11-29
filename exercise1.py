from typing import Tuple
from Cryptodome.Random import get_random_bytes
from Cryptodome.Util.strxor import strxor


class VernamCipher:
    """
    The Vernam cipher has a structure similar to that of a stream cipher.
    However, the keystream is a random byte sequence which is exactly as long as the plaintext and is only used once.

    If no key is supplied the cipher is initialised for encryption. Otherwise, the cipher is initialised for decryption.

    Attributes:
        key (bytes): The key to use for encryption/decryption
    """

    def __init__(self, key: bytes = None) -> None:
        if key is not None:
            self.key = key

    def encrypt(self, plaintext: bytes) -> Tuple[bytes, bytes]:
        """
        Enciphers a plaintext.
        """
        # Generate a random key matching the plaintext length
        key = get_random_bytes(len(plaintext))

        # XOR plaintext with the key
        ciphertext = strxor(plaintext, key)

        return (ciphertext, key)

    def decrypt(self, ciphertext: bytes) -> bytes:
        """
        Deciphers a ciphertext.
        """
        if not hasattr(self, "key"):
            raise ValueError("No key supplied for decryption")

        if len(ciphertext) != len(self.key):
            raise ValueError("Ciphertext and key must have the same length")

        # XOR ciphertext with the key
        plaintext = strxor(ciphertext, self.key)

        return plaintext


def main():
    alice_cipher = VernamCipher()
    message = b"Hello World!"

    ciphertext, key_bytes = alice_cipher.encrypt(message)
    print("Ciphertext:", ciphertext)
    print("Key:", key_bytes)

    bob_cipher = VernamCipher(key_bytes)
    plaintext = bob_cipher.decrypt(ciphertext)
    print("Decrypted:", plaintext)

    assert plaintext == message


if __name__ == "__main__":
    main()
