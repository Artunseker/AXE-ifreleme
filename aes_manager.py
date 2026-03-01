# ============================================================
# aes_manager.py — OPSIYONEL DEMO MODÜLÜ
# Bu dosya Python'un yerleşik 'cryptography' kütüphanesini kullanır.
# Kullanmak için: pip install axe_security[full]
# axe_security paketi (cipher.py, hashing.py) ZEROdependency çalışır.
# ============================================================

import os
import base64
from typing import Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class AESCipher:
    """
    A professional-grade wrapper for AES-GCM encryption using the `cryptography` library.
    
    AES-GCM (Galois/Counter Mode) provides both confidentiality (encryption) and 
    authenticity (integrity checks), making it suitable for modern secure applications.
    """

    @staticmethod
    def generate_key() -> bytes:
        """
        Generates a secure random 256-bit (32-byte) AES key.

        Returns:
            bytes: The generated 32-byte key.
        """
        return AESGCM.generate_key(bit_length=256)

    def __init__(self, key: bytes):
        """
        Initializes the AESCipher with a provided key.

        Args:
            key (bytes): A 256-bit (32-byte) AES key.

        Raises:
            ValueError: If the key length is invalid.
        """
        if len(key) != 32:
            raise ValueError("Key must be exactly 32 bytes (256 bits) long.")
        
        self.key = key
        self.aesgcm = AESGCM(key)

    def encrypt(self, plaintext: str) -> str:
        """
        Encrypts a plaintext string using AES-GCM.

        Mechanism:
        1. Generates a random 12-byte Nonce (Number used once).
        2. Encrypts the data using the key and nonce.
        3. Appends the nonce to the ciphertext (needed for decryption).
        4. Encodes the result in Base64 for safe transport/storage.

        Args:
            plaintext (str): The secret message to encrypt.

        Returns:
            str: Base64 encoded string containing (Nonce + Ciphertext + Tag).
        """
        nonce = os.urandom(12)  # NIST recommends 96-bit (12-byte) IV for GCM
        data_bytes = plaintext.encode('utf-8')
        
        # encrypt() returns ciphertext + authentication tag attached
        ciphertext = self.aesgcm.encrypt(nonce, data_bytes, associated_data=None)
        
        # Combine nonce + ciphertext for storage (nonce is public, not secret)
        combined = nonce + ciphertext
        return base64.b64encode(combined).decode('utf-8')

    def decrypt(self, encrypted_data: str) -> str:
        """
        Decrypts a Base64 encoded encrypted string.

        Mechanism:
        1. Decodes the Base64 string.
        2. Extracts the 12-byte Nonce from the beginning.
        3. Decrypts the remaining ciphertext using the key and extracted nonce.
        4. Validates the integrity tag automatically (raises exception if tampered).

        Args:
            encrypted_data (str): The Base64 encoded encrypted string.

        Returns:
            str: The original plaintext message.

        Raises:
            ValueError: If decryption fails (invalid key, tampered data, or corrupted format).
        """
        try:
            decoded_data = base64.b64decode(encrypted_data)
            
            if len(decoded_data) < 12:
                raise ValueError("Invalid data length.")

            nonce = decoded_data[:12]
            ciphertext = decoded_data[12:]
            
            # decrypt() verifies the tag automatically. If verification fails, it raises InvalidTag.
            plaintext_bytes = self.aesgcm.decrypt(nonce, ciphertext, associated_data=None)
            return plaintext_bytes.decode('utf-8')
            
        except Exception as e:
            # Re-raising as a ValueError to abstract library-specific exceptions if desired
            raise ValueError(f"Decryption failed: {str(e)}") from e
