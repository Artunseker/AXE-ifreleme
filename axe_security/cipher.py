import os
import hashlib
import hmac
import base64
import time
from . import aes_core

class SecretCipher:
    def __init__(self, key_hex: str):
        try:
            self.master_key = bytes.fromhex(key_hex)
        except ValueError:
            raise ValueError("Key must be a valid hex string.")
            
        if len(self.master_key) != 32:
            raise ValueError("Key must be 32 bytes (256 bits).")
        
        self.round_keys = aes_core._expand_key(self.master_key)

    @staticmethod
    def generate_key() -> str:
        return os.urandom(32).hex()

    def encrypt(self, plain_text: str) -> str:
        nonce = os.urandom(16)
        
        keystream = b''
        plaintext_bytes = plain_text.encode('utf-8')
        
        block_count = (len(plaintext_bytes) + 15) // 16
        
        counter = int.from_bytes(nonce, 'big')
        
        for _ in range(block_count):
            counter_block = counter.to_bytes(16, 'big')
            
            # Encrypt the counter block using AES Code
            encrypted_counter = aes_core.aes_encrypt_block(counter_block, self.round_keys)
            
            keystream += encrypted_counter
            counter += 1
            
        ciphertext = bytes(a ^ b for a, b in zip(plaintext_bytes, keystream))
        
        data_to_sign = nonce + ciphertext
        mac_tag = hmac.new(self.master_key, data_to_sign, hashlib.sha256).digest()
        
        final_payload = nonce + ciphertext + mac_tag
        return base64.urlsafe_b64encode(final_payload).decode('utf-8')

    def decrypt(self, encrypted_token: str) -> str:
        try:
            raw_data = base64.urlsafe_b64decode(encrypted_token)
            
            if len(raw_data) < 48:
                raise ValueError("Token corrupted.")
            
            nonce = raw_data[:16]
            mac_tag = raw_data[-32:]             
            ciphertext = raw_data[16:-32]        
            
            data_to_check = nonce + ciphertext
            calculated_tag = hmac.new(self.master_key, data_to_check, hashlib.sha256).digest()
            
            if not hmac.compare_digest(mac_tag, calculated_tag):
                raise ValueError("Integrity check failed! Data has been tampered with.")
            
            keystream = b''
            block_count = (len(ciphertext) + 15) // 16
            counter = int.from_bytes(nonce, 'big')
            
            for _ in range(block_count):
                counter_block = counter.to_bytes(16, 'big')
                encrypted_counter = aes_core.aes_encrypt_block(counter_block, self.round_keys)
                keystream += encrypted_counter
                counter += 1
            
            plaintext_bytes = bytes(a ^ b for a, b in zip(ciphertext, keystream))
            
            return plaintext_bytes.decode('utf-8')
            
        except Exception as e:
            raise ValueError(f"Decryption failed: {str(e)}")
