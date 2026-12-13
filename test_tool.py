import os
import tempfile
import unittest

from cryptography.exceptions import InvalidTag

from crypto_file import decrypt_file, encrypt_file


PASSWORD = "correct horse battery"


class FileEncryptionTests(unittest.TestCase):
    def round_trip(self, data: bytes):
        with tempfile.TemporaryDirectory() as folder:
            src = os.path.join(folder, "in.bin")
            enc = os.path.join(folder, "in.bin.enc")
            out = os.path.join(folder, "out.bin")
            with open(src, "wb") as f:
                f.write(data)
            encrypt_file(src, enc, PASSWORD)
            decrypt_file(enc, out, PASSWORD)
            with open(out, "rb") as f:
                self.assertEqual(f.read(), data)
            return enc

    def test_bytes_survive(self):
        self.round_trip(bytes(range(256)) * 20)

    def test_empty_file(self):
        self.round_trip(b"")

    def test_two_encryptions_differ(self):
        data = b"same plaintext"
        with tempfile.TemporaryDirectory() as folder:
            src = os.path.join(folder, "in.bin")
            enc1 = os.path.join(folder, "a.enc")
            enc2 = os.path.join(folder, "b.enc")
            with open(src, "wb") as f:
                f.write(data)
            encrypt_file(src, enc1, PASSWORD)
            encrypt_file(src, enc2, PASSWORD)
            with open(enc1, "rb") as a, open(enc2, "rb") as b:
                self.assertNotEqual(a.read(), b.read())

    def test_wrong_password(self):
        with tempfile.TemporaryDirectory() as folder:
            src = os.path.join(folder, "in.bin")
            enc = os.path.join(folder, "in.enc")
            out = os.path.join(folder, "out.bin")
            with open(src, "wb") as f:
                f.write(b"secret")
            encrypt_file(src, enc, PASSWORD)
            with self.assertRaises(InvalidTag):
                decrypt_file(enc, out, "wrong password")
            self.assertFalse(os.path.exists(out))

    def test_flipped_byte_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            src = os.path.join(folder, "in.bin")
            enc = os.path.join(folder, "in.enc")
            out = os.path.join(folder, "out.bin")
            with open(src, "wb") as f:
                f.write(b"secret-secret-secret")
            encrypt_file(src, enc, PASSWORD)
            with open(enc, "rb") as f:
                blob = bytearray(f.read())
            blob[-1] ^= 0x01
            with open(enc, "wb") as f:
                f.write(blob)
            with self.assertRaises(InvalidTag):
                decrypt_file(enc, out, PASSWORD)
            self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()