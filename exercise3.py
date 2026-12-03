from Cryptodome.Random import get_random_bytes
from Cryptodome.Util.strxor import strxor


class ARC4:
    """
    Attributes:
        S (list): The internal state of the ARC4 cipher. It is an array of 256 8-bit unsigned integers.
    """

    def __init__(self, key: bytes) -> None:
        """
        Initialise the ARC4 cipher.
        """
        if not 5 <= len(key) <= 256:
            raise ValueError("Key must be between 5 and 256 bytes")

        self.S = list(range(256))

        j = 0
        for i in range(256):
            j = (j + self.S[i] + key[i % len(key)]) % 256

            self.S[i], self.S[j] = self.S[j], self.S[i]

    def prga(self, keystream_length: int) -> bytes:
        """
        Generate the ARC4 keystream.
        """
        i = 0
        j = 0
        keystream = bytearray()

        for _ in range(keystream_length):
            i = (i + 1) % 256
            j = (j + self.S[i]) % 256

            self.S[i], self.S[j] = self.S[j], self.S[i]

            t = (self.S[i] + self.S[j]) % 256
            keystream.append(self.S[t])

        return bytes(keystream)

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Encrypt the plaintext using ARC4.
        """
        keystream = self.prga(len(plaintext))
        ciphertext = strxor(plaintext, keystream)

        return ciphertext

    def decrypt(self, ciphertext: bytes) -> bytes:
        """
        Decrypt the ciphertext using ARC4.
        """
        keystream = self.prga(len(ciphertext))
        plaintext = strxor(ciphertext, keystream)

        return plaintext


def main():
    key = get_random_bytes(32)

    alice_cipher = ARC4(key)
    message = b"Hello World!"

    ciphertext = alice_cipher.encrypt(message)
    print("Ciphertext:", ciphertext)

    bob_cipher = ARC4(key)
    plaintext = bob_cipher.decrypt(ciphertext)
    print("Plaintext:", plaintext)

    assert plaintext == message


if __name__ == "__main__":
    main()
