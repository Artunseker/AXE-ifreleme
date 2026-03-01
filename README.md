# 🔐 AXE Security

**Pure Python şifreleme kütüphanesi. Sıfır harici bağımlılık.**

`axe_security`, modern kriptografi standartlarını kullanarak veri şifreleme ve parola hashleme işlemlerini sağlayan profesyonel bir Python paketidir. Çekirdeği tamamen standart kütüphane ile yazılmıştır — **hiçbir harici bağımlılık gerektirmez**.

---

## 📦 İçerik

| Modül | Açıklama |
|---|---|
| `SecretCipher` | AES-256-CTR + HMAC-SHA256 ile veri şifreleme |
| `PasswordHasher` | PBKDF2-HMAC-SHA256 ile güvenli parola hashleme |

---

## ⚙️ Kurulum

### Sadece çekirdek (Sıfır bağımlılık):
```bash
pip install .
```

### AES-GCM demo modülü dahil (opsiyonel):
```bash
pip install ".[full]"
```

---

## 🚀 Kullanım

### 1. Veri Şifreleme (`SecretCipher`)

```python
from axe_security import SecretCipher

# Anahtar üret (bir kez oluştur, .env dosyasında sakla)
key_hex = SecretCipher.generate_key()
print(f"Anahtar: {key_hex}")

# Şifrele
cipher = SecretCipher(key_hex)
token = cipher.encrypt("Kullanıcının kredi kartı: 1234-5678")
print(f"Token: {token}")

# Çöz
original = cipher.decrypt(token)
print(f"Orijinal: {original}")
```

**Özellikler:**
- 🔑 AES-256 bit şifreleme (CTR modu)
- 🛡️ HMAC-SHA256 ile bütünlük doğrulaması (tamper-proof)
- 🎲 Her şifrelemede rastgele Nonce üretimi
- ✅ URL-safe Base64 çıktı formatı

---

### 2. Parola Hashleme (`PasswordHasher`)

```python
from axe_security import PasswordHasher

# Parolayı hashle (veritabanına kayıt öncesi)
hashed = PasswordHasher.hash_password("kullanici_sifresi")
print(f"Hash: {hashed}")
# Çıktı: $axe$v1$100000$<salt_hex>$<hash_hex>

# Parolayı doğrula (giriş kontrolü)
is_valid = PasswordHasher.verify_password("kullanici_sifresi", hashed)
print(f"Geçerli mi: {is_valid}")  # True

is_valid = PasswordHasher.verify_password("yanlis_sifre", hashed)
print(f"Geçerli mi: {is_valid}")  # False
```

**Özellikler:**
- 🔄 PBKDF2-HMAC-SHA256 (100.000 iterasyon — brute-force dayanıklı)
- 🧂 Her hashte rastgele 128-bit salt
- ⏱️ Timing attack'a karşı `hmac.compare_digest` kullanımı
- 📋 Okunabilir depolama formatı: `$axe$v1$...`

---

## 🏗️ Mimari

```
axe_security/
├── __init__.py      # Paket girişi
├── aes_core.py      # Pure Python AES-256 implementasyonu (S-Box, Key Expansion, CTR)
├── cipher.py        # SecretCipher — şifreleme/çözme API'si
└── hashing.py       # PasswordHasher — parola hashleme API'si

aes_manager.py       # OPSIYONEL: cryptography kütüphanesi ile AES-GCM demo
main.py              # aes_manager.py demo
demo_library_usage.py # axe_security paketi kullanım demo'su
tests/
├── test_cipher.py   # SecretCipher unit testleri (13 test)
└── test_hashing.py  # PasswordHasher unit testleri (12 test)
```

---

## 🧪 Testleri Çalıştır

```bash
# Sanal ortamı aktive et
source venv/bin/activate

# Testleri çalıştır
pytest tests/ -v
```

Beklenen çıktı:
```
25 passed in 0.30s
```

---

## 🔒 Güvenlik Notları

| Konu | Durum |
|---|---|
| Anahtar uzunluğu | ✅ 256-bit (32 byte) zorunlu |
| Nonce/IV üretimi | ✅ `os.urandom()` ile kriptografik rastlantısallık |
| Bütünlük doğrulama | ✅ HMAC-SHA256 imzası — her şifreli pakette |
| Timing attack koruması | ✅ `hmac.compare_digest` kullanımı |
| Harici bağımlılık | ✅ Çekirdekte YOK (`os`, `hashlib`, `hmac`, `base64`) |

> ⚠️ **Anahtar güvenliği:** `SecretCipher.generate_key()` ile üretilen anahtarı `.env` dosyasında saklayın ve **kesinlikle kaynak koduna yazmayın**. `.gitignore`'a `.env` eklenmiştir.

---

## 📄 Lisans

MIT License — © 2024 Artun Şeker
