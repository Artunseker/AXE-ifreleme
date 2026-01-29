# Simüle ediyoruz: Sanki 'pip install axe_security' yapmışız gibi
# Normalde 'from axe_security import ...' yeterli olur.
# Local'de olduğumuz için ve pip install . yapmadığımız için direkt çalıştırıyoruz.

from axe_security import SecretCipher, PasswordHasher

def main():
    print("AXE SECURITY LIBRARY DEMO\n")

    # --- 1. Şifreleme (Cipher) Modülü Testi ---
    print("1. VERİ ŞİFRELEME MODÜLÜ (AES-GCM)")
    
    # Anahtarımızı .env dosyasından okumuşuz gibi düşünelim
    my_api_key_hex = SecretCipher.generate_key()
    print(f"Sabit Anahtarımız (Hex): {my_api_key_hex}")

    # Cipher sınıfını başlat
    cipher = SecretCipher(my_api_key_hex)

    # Veri şifrele
    secret_data = "Kullanıcının Kredi Kartı Bilgisi: 1234-5678"
    token = cipher.encrypt(secret_data)
    print(f"Şifrelenmiş Token: {token}")

    # Veri çöz
    cozulen = cipher.decrypt(token)
    print(f"Çözülen Veri: {cozulen}")
    
    if cozulen == secret_data:
        print("Şifreleme Başarılı!\n")
    else:
        print("HATA VAR!\n")


    # --- 2. Parola (Hashing) Modülü Testi ---
    print("2. PAROLA HASHLEME MODÜLÜ (BCRYPT)")
    
    user_password = "super_secret_password_123"
    print(f"Kullanıcı Parolası: {user_password}")

    # Veritabanına kaydetmeden önce hashle
    db_hash = PasswordHasher.hash_password(user_password)
    print(f"Veritabanına Kaydedilecek Hash: {db_hash}")

    # Giriş kontrolü (Doğru şifre)
    is_valid = PasswordHasher.verify_password("super_secret_password_123", db_hash)
    print(f"Doğru Şifre Kontrolü: {is_valid}")

    # Giriş kontrolü (Yanlış şifre)
    is_valid_wrong = PasswordHasher.verify_password("yanlis_sifre", db_hash)
    print(f"Yanlış Şifre Kontrolü: {is_valid_wrong}")

if __name__ == "__main__":
    main()
