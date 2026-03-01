"""
test_cipher.py
--------------
SecretCipher (AES-256-CTR + HMAC-SHA256) için unit testler.
Çalıştırmak için: pytest tests/
"""

import pytest
from axe_security import SecretCipher


# ===========================================================
# YARDIMCI: Geçerli bir test anahtarı üret
# ===========================================================
@pytest.fixture
def cipher():
    key_hex = SecretCipher.generate_key()
    return SecretCipher(key_hex)


# ===========================================================
# TEMEL ŞİFRELEME / ÇÖZME TESTLERİ
# ===========================================================
class TestEncryptDecrypt:

    def test_encrypt_returns_string(self, cipher):
        """Şifreleme bir string döndürmeli."""
        token = cipher.encrypt("Merhaba Dünya")
        assert isinstance(token, str)

    def test_decrypt_returns_original(self, cipher):
        """Çözülen metin orijinalle aynı olmalı."""
        original = "Gizli Mesaj 123!"
        token = cipher.encrypt(original)
        assert cipher.decrypt(token) == original

    def test_encrypt_is_nondeterministic(self, cipher):
        """Aynı metin iki kez şifrelendiğinde farklı token üretmeli (nonce sayesinde)."""
        msg = "tekrar eden mesaj"
        token1 = cipher.encrypt(msg)
        token2 = cipher.encrypt(msg)
        assert token1 != token2

    def test_unicode_support(self, cipher):
        """Türkçe ve emoji karakterleri desteklenmeli."""
        message = "Şifrele beni 🔐 — ğüşiöç"
        assert cipher.decrypt(cipher.encrypt(message)) == message

    def test_empty_string(self, cipher):
        """Boş string şifrelenip çözülebilmeli."""
        assert cipher.decrypt(cipher.encrypt("")) == ""

    def test_long_message(self, cipher):
        """Uzun metinler doğru çözülmeli."""
        long_msg = "A" * 10_000
        assert cipher.decrypt(cipher.encrypt(long_msg)) == long_msg


# ===========================================================
# BÜTÜNLÜK (TAMPER) TESTLERİ
# ===========================================================
class TestIntegrity:

    def test_tampered_token_raises(self, cipher):
        """Bozulmuş token çözülmeye çalışıldığında ValueError fırlatmalı."""
        token = cipher.encrypt("güvenli veri")
        tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
        with pytest.raises(ValueError):
            cipher.decrypt(tampered)

    def test_wrong_key_raises(self):
        """Yanlış anahtarla çözme denenmesi ValueError fırlatmalı."""
        key1 = SecretCipher.generate_key()
        key2 = SecretCipher.generate_key()
        cipher1 = SecretCipher(key1)
        cipher2 = SecretCipher(key2)

        token = cipher1.encrypt("gizli")
        with pytest.raises(ValueError):
            cipher2.decrypt(token)

    def test_garbage_input_raises(self, cipher):
        """Rastgele çöp string çözülmeye çalışıldığında ValueError fırlatmalı."""
        with pytest.raises(ValueError):
            cipher.decrypt("bu_gecersiz_bir_token!!!")


# ===========================================================
# ANAHTAR ÜRETİMİ TESTLERİ
# ===========================================================
class TestKeyGeneration:

    def test_generate_key_format(self):
        """Üretilen anahtar geçerli bir hex string olmalı (64 karakter = 32 byte)."""
        key = SecretCipher.generate_key()
        assert isinstance(key, str)
        assert len(key) == 64
        # Geçerli hex mi?
        int(key, 16)

    def test_generate_key_is_random(self):
        """Her çağrıda farklı anahtar üretilmeli."""
        keys = {SecretCipher.generate_key() for _ in range(10)}
        assert len(keys) == 10

    def test_invalid_key_length_raises(self):
        """32 byte'tan kısa/uzun anahtar ValueError fırlatmalı."""
        with pytest.raises(ValueError):
            SecretCipher("aabbcc")  # çok kısa

    def test_non_hex_key_raises(self):
        """Hex olmayan karakter içeren anahtar ValueError fırlatmalı."""
        with pytest.raises(ValueError):
            SecretCipher("z" * 64)  # z hex değil
