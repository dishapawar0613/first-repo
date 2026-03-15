import hashlib
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import os

def generate_sha256(file_path):
    """Generates a SHA-256 hash for a given file."""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        # Read and update hash string value in blocks of 4K
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def generate_sha256_from_bytes(data):
    """Generates a SHA-256 hash for given bytes data."""
    sha256_hash = hashlib.sha256()
    sha256_hash.update(data)
    return sha256_hash.hexdigest()

def pad_key(key):
    """Ensures the key is 32 bytes (256 bits) for AES-256."""
    return key.encode('utf-8').ljust(32, b'\0')[:32]

def encrypt_file(file_path, key):
    """
    Encrypts a file using AES.
    Returns the path to the encrypted file.
    """
    with open(file_path, 'rb') as f:
        data = f.read()

    cipher = AES.new(pad_key(key), AES.MODE_CBC)
    encrypted_data = cipher.encrypt(pad(data, AES.block_size))
    
    # Prepend the IV (Initialization Vector) to the encrypted data
    final_data = cipher.iv + encrypted_data
    
    encrypted_file_path = file_path + ".enc"
    with open(encrypted_file_path, 'wb') as f:
        f.write(final_data)
        
    return encrypted_file_path

def decrypt_file(encrypted_file_path, key):
    """
    Decrypts an AES encrypted file.
    Returns the decrypted data as bytes, or raises a ValueError if incorrect key.
    """
    with open(encrypted_file_path, 'rb') as f:
        iv = f.read(16) # First 16 bytes are the IV
        encrypted_data = f.read()
        
    try:
        cipher = AES.new(pad_key(key), AES.MODE_CBC, iv)
        decrypted_data = unpad(cipher.decrypt(encrypted_data), AES.block_size)
        return decrypted_data
    except (ValueError, KeyError) as e:
        raise ValueError("Incorrect Secret Key or Corrupted File")
