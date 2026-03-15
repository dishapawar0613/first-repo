import os
import unittest
from security import generate_sha256, encrypt_file, decrypt_file, generate_sha256_from_bytes
from werkzeug.security import generate_password_hash, check_password_hash
import tempfile

class TestSecureImageSharing(unittest.TestCase):
    
    def setUp(self):
        # Create a temporary image file
        self.test_img_fd, self.test_img_path = tempfile.mkstemp(suffix='.png')
        with os.fdopen(self.test_img_fd, 'wb') as f:
            f.write(os.urandom(1024)) # create random 1KB file simulating an image
            
        self.secret_key = "my_strong_key_123"
            
    def tearDown(self):
        # Cleanup
        if os.path.exists(self.test_img_path):
            os.remove(self.test_img_path)
            
        enc_path = self.test_img_path + ".enc"
        if os.path.exists(enc_path):
            os.remove(enc_path)
            
    def test_hashing_and_encryption_flow(self):
        print("Testing Hashing...")
        # 1. Generate original Hash
        original_hash = generate_sha256(self.test_img_path)
        self.assertIsNotNone(original_hash)
        self.assertEqual(len(original_hash), 64) # SHA-256 is 64 hex chars
        
        print("Testing Encryption...")
        # 2. Encrypt the file
        encrypted_path = encrypt_file(self.test_img_path, self.secret_key)
        self.assertTrue(os.path.exists(encrypted_path))
        
        print("Testing Decryption & Integrity Verification...")
        # 3. Decrypt the file
        decrypted_bytes = decrypt_file(encrypted_path, self.secret_key)
        self.assertIsNotNone(decrypted_bytes)
        
        # 4. Generate hash of decrypted bytes
        decrypted_hash = generate_sha256_from_bytes(decrypted_bytes)
        
        # 5. Verify integrity matches original file
        self.assertEqual(original_hash, decrypted_hash)
        print("Success! Hashes match perfectly.")
        
    def test_invalid_key(self):
        # Encrypt the file
        encrypted_path = encrypt_file(self.test_img_path, self.secret_key)
        
        # Try to decrypt with wrong key
        wrong_key = "wrong_key_456"
        with self.assertRaises(ValueError):
            decrypt_file(encrypted_path, wrong_key)
            print("Successfully caught invalid decryption try.")

    def test_user_passwords(self):
        pw = "rishi123"
        hashed = generate_password_hash(pw)
        self.assertTrue(check_password_hash(hashed, pw))
        self.assertFalse(check_password_hash(hashed, "wrong_password"))

if __name__ == '__main__':
    unittest.main()
