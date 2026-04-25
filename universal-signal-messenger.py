#!/usr/bin/env python3
import os
import base64
from dataclasses import dataclass
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------------- Signal Layer ----------------
class SignalCodec:
    """Handles the conversion between bytes/text and the visual signal format."""
    def __init__(self):
        self.bit_to_signal = {"0": "_", "1": "•"}
        self.signal_to_bit = {v: k for k, v in self.bit_to_signal.items()}
        self.START = "••••••"
        self.END = "______"
        self.SEP = "_•_"

    def _bytes_to_signal(self, data: bytes) -> str:
        binary = " ".join(format(b, "08b") for b in data)
        sig = " ".join("".join(self.bit_to_signal[bit] for bit in byte) for byte in binary.split())
        return f"{self.START} {self.SEP} {sig} {self.SEP} {self.END}"

    def _signal_to_bytes(self, signal_msg: str) -> bytes:
        words = signal_msg.strip().split()
        binary_list = []
        for w in words:
            if w in (self.START, self.END, self.SEP): continue
            binary_list.append("".join(self.signal_to_bit[c] for c in w))
        return bytes(int(b, 2) for b in binary_list)

# ---------------- Secure Messenger ----------------
class UniversalMessenger(SignalCodec):
    def __init__(self, iterations: int = 200_000):
        super().__init__()
        self.iterations = iterations

    def _derive_key(self, passphrase: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=self.iterations,
        )
        return kdf.derive(passphrase.encode("utf-8"))

    # --- Mode 1: Simple (No Encryption) ---
    def simple_encode(self, text: str) -> str:
        return self._bytes_to_signal(text.encode("utf-8"))

    def simple_decode(self, signal: str) -> str:
        return self._signal_to_bytes(signal).decode("utf-8")

    # --- Mode 2: Secure (AES-GCM Encryption) ---
    def secure_encrypt(self, plaintext: str, passphrase: str) -> str:
        salt, nonce = os.urandom(16), os.urandom(12)
        key = self._derive_key(passphrase, salt)
        aesgcm = AESGCM(key)
        
        # Encrypt and package: Version(1) + Salt(16) + Nonce(12) + Ciphertext
        ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
        packet = b"\x01" + salt + nonce + ct
        
        # Base64 for stability then signal encode
        return self._bytes_to_signal(base64.b64encode(packet))

    def secure_decrypt(self, signal_msg: str, passphrase: str) -> str:
        try:
            b64_packet = self._signal_to_bytes(signal_msg)
            raw = base64.b64decode(b64_packet)
            
            if raw[0] != 1: raise ValueError("Unsupported version")
            
            salt, nonce, ct = raw[1:17], raw[17:29], raw[29:]
            key = self._derive_key(passphrase, salt)
            
            aesgcm = AESGCM(key)
            return aesgcm.decrypt(nonce, ct, None).decode("utf-8")
        except Exception as e:
            raise ValueError(f"Decryption failed: {e}")

# ---------------- CLI Menu ----------------
def main():
    tool = UniversalMessenger()
    
    while True:
        print("\n" + "="*30)
        print("  UNIVERSAL SIGNAL MESSENGER")
        print("="*30)
        print("1. Simple Encode (Text -> Signal)")
        print("2. Simple Decode (Signal -> Text)")
        print("3. Secure Encrypt (Password Protected)")
        print("4. Secure Decrypt (Password Protected)")
        print("5. Exit")
        
        choice = input("\nSelect option: ").strip()

        try:
            if choice == "1":
                msg = input("Enter message: ")
                print(f"\nSignal:\n{tool.simple_encode(msg)}")
            
            elif choice == "2":
                sig = input("Paste signal: ")
                print(f"\nDecoded Text: {tool.simple_decode(sig)}")
                
            elif choice == "3":
                msg = input("Enter secret message: ")
                pw = input("Set passphrase: ")
                print(f"\nSecure Signal:\n{tool.secure_encrypt(msg, pw)}")
                
            elif choice == "4":
                sig = input("Paste secure signal: ")
                pw = input("Enter passphrase: ")
                print(f"\nDecrypted Message: {tool.secure_decrypt(sig, pw)}")
                
            elif choice == "5":
                break
        except Exception as e:
            print(f"\n[!] Error: {e}")

if __name__ == "__main__":
    main()