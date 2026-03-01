"""
test_hashing.py
---------------
PasswordHasher (PBKDF2-HMAC-SHA256) için unit testler.
Çalıştırmak için: pytest tests/
"""

import pytest
from axe_security import PasswordHasher


# ===========================================================
# HASHLEME TESTLERİ
# ===========================================================
class TestHashPassword:

    def test_hash_returns_string(self):
        """hash_password bir string döndürmeli."""
        result = PasswordHasher.hash_password("sifre123")
        assert isinstance(result, str)

    def test_hash_format(self):
        """Hash formatı $axe$v1$<iter>$<salt>$<hash> şeklinde olmalı."""
        hashed = PasswordHasher.hash_password("test")
        parts = hashed.split("$")
        assert len(parts) == 6
        assert parts[1] == "axe"
        assert parts[2] == "v1"

    def test_hash_is_nondeterministic(self):
        """Aynı şifre iki kez hashlense farklı sonuçlar üretmeli (farklı salt)."""
        h1 = PasswordHasher.hash_password("ayni_sifre")
        h2 = PasswordHasher.hash_password("ayni_sifre")
        assert h1 != h2

    def test_hash_unicode_password(self):
        """Türkçe karakter içeren şifre hashlenebilmeli."""
        hashed = PasswordHasher.hash_password("şifrE_ğÜİ_123")
        assert "$axe$" in hashed

    def test_hash_empty_password(self):
        """Boş şifre de hashlenebilmeli."""
        hashed = PasswordHasher.hash_password("")
        assert "$axe$" in hashed


# ===========================================================
# DOĞRULAMA TESTLERİ
# ===========================================================
class TestVerifyPassword:

    def test_correct_password_returns_true(self):
        """Doğru şifre verify_password True döndürmeli."""
        password = "dogru_sifre_123"
        hashed = PasswordHasher.hash_password(password)
        assert PasswordHasher.verify_password(password, hashed) is True

    def test_wrong_password_returns_false(self):
        """Yanlış şifre verify_password False döndürmeli."""
        hashed = PasswordHasher.hash_password("gercek_sifre")
        assert PasswordHasher.verify_password("yanlis_sifre", hashed) is False

    def test_empty_password_verify(self):
        """Boş şifre doğrulama doğru çalışmalı."""
        hashed = PasswordHasher.hash_password("")
        assert PasswordHasher.verify_password("", hashed) is True
        assert PasswordHasher.verify_password("bos_degil", hashed) is False

    def test_corrupted_hash_returns_false(self):
        """Bozuk hash string'i False döndürmeli, exception fırlatmamalı."""
        assert PasswordHasher.verify_password("sifre", "bozuk_hash_verisi") is False

    def test_empty_hash_returns_false(self):
        """Boş hash string'i False döndürmeli."""
        assert PasswordHasher.verify_password("sifre", "") is False

    def test_timing_safety(self):
        """hmac.compare_digest kullanımı — sadece True/False dönmeli, exception değil."""
        hashed = PasswordHasher.hash_password("sifre")
        result = PasswordHasher.verify_password("yanlis", hashed)
        assert result is False

    def test_unicode_password_verify(self):
        """Türkçe karakterli şifre doğrulama çalışmalı."""
        password = "şifrÖğü_123!"
        hashed = PasswordHasher.hash_password(password)
        assert PasswordHasher.verify_password(password, hashed) is True
        assert PasswordHasher.verify_password("yanlis", hashed) is False
