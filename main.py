from aes_manager import AESCipher
import binascii

def main():
    print("ROFESYONEL AES-256-GCM ŞİFRELEME DEMOSU \n")

    # 1. Adım: Güvenli Anahtar Üretimi
    print("[1] Yeni bir anahtar üretiliyor...")
    try:
        secret_key = AESCipher.generate_key()
        print(f" -> Üretilen Anahtar (Hex): {binascii.hexlify(secret_key).decode('utf-8')}")
    except Exception as e:
        print(f"HATA: Anahtar üretilemedi: {e}")
        return

    # Cipher sınıfını başlat
    cipher_suite = AESCipher(secret_key)

    # 2. Adım: Şifreleme
    original_message = "Merhaba, bu çok gizli bir mesajdır! 🚀"
    print(f"\n[2] Şifrelenecek Mesaj: '{original_message}'")
    
    try:
        encrypted_text = cipher_suite.encrypt(original_message)
        print(f" -> Şifreli Veri (Base64): {encrypted_text}")
    except Exception as e:
        print(f"HATA: Şifreleme başarısız: {e}")
        return

    # 3. Adım: Şifre Çözme
    print("\n[3] Şifre çözülüyor...")
    try:
        decrypted_message = cipher_suite.decrypt(encrypted_text)
        print(f" -> Çözülen Mesaj: '{decrypted_message}'")
    except Exception as e:
        print(f"HATA: Şifre çözme başarısız: {e}")
        return

    # 4. Adım: Bütünlük Kontrolü Testi (Tamper Test)
    print("\n[4] Bütünlük (Integrity) Testi: Şifreli veriyi bozuyoruz...")
    try:
        # Base64 string'in son karakterini değiştirerek veriyi bozuyoruz
        tampered_text = encrypted_text[:-1] + ('A' if encrypted_text[-1] != 'A' else 'B')
        print(f" -> Bozulan Veri: {tampered_text}")
        
        cipher_suite.decrypt(tampered_text)
        print(" -> HATA! Bozuk veri şifresi çözüldü (Bu olmamalıydı).")
    except ValueError as e:
        print(f" -> BAŞARILI: Beklenen hata yakalandı: {e}")

if __name__ == "__main__":
    main()
