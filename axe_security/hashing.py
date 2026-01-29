import hashlib
import os
import hmac
import base64

class PasswordHasher:
    """
    AxeSecurity Hashing Module
    ----------------------------
    Implements a custom secure password hashing scheme using PBKDF2-HMAC-SHA256.
    Zero external dependencies. Pure Python Standard Library.
    """

    # Configuration constants
    ITERATIONS = 100_000  # NIST recommended minimum for PBKDF2 is often cited around 10k-100k+
    SALT_SIZE = 16        # 16 bytes (128 bits) is standard
    ALGORITHM = 'sha256'
    
    @staticmethod
    def _generate_salt() -> bytes:
        """Generates a cryptographically strong random salt."""
        return os.urandom(PasswordHasher.SALT_SIZE)

    @staticmethod
    def hash_password(plain_password: str) -> str:
        """
        Hashes a password using PBKDF2-HMAC-SHA256.
        
        Format:
        $axe$v1$<iterations>$<salt_hex>$<hash_hex>
        """
        salt = PasswordHasher._generate_salt()
        
        # PBKDF2 (Password-Based Key Derivation Function 2)
        # Allows us to make brute-force attacks slower by increasing iterations.
        dk = hashlib.pbkdf2_hmac(
            hash_name=PasswordHasher.ALGORITHM,
            password=plain_password.encode('utf-8'),
            salt=salt,
            iterations=PasswordHasher.ITERATIONS
        )
        
        # Construct the storage string
        salt_hex = salt.hex()
        hash_hex = dk.hex()
        
        return f"$axe$v1${PasswordHasher.ITERATIONS}${salt_hex}${hash_hex}"

    @staticmethod
    def verify_password(plain_password: str, stored_hash: str) -> bool:
        """
        Verifies a password against the stored hash format.
        Safe against timing attacks.
        """
        try:
            # Parse the stored string
            parts = stored_hash.split('$')
            if len(parts) != 6 or parts[1] != 'axe' or parts[2] != 'v1':
                # Unknown format or corrupted
                return False
            
            iterations = int(parts[3])
            salt = bytes.fromhex(parts[4])
            original_hash = bytes.fromhex(parts[5])
            
            # Re-compute hash with the same parameters
            new_hash = hashlib.pbkdf2_hmac(
                hash_name=PasswordHasher.ALGORITHM,
                password=plain_password.encode('utf-8'),
                salt=salt,
                iterations=iterations
            )
            
            # Constant-time comparison to prevent timing attacks
            return hmac.compare_digest(original_hash, new_hash)
            
        except Exception:
            # Any error (parsing, value error) means validation failure
            return False
