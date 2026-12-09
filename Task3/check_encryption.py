"""Локальная проверка защиты тестового поля профиля и TLS-канала."""

import os
import socket
import ssl
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap


class EncryptionChecks(unittest.TestCase):
    def test_profile_field_on_disk(self):
        value = b"contact@example.invalid"
        field_id = b"profile/test-001/email/v1"
        # На стенде ключ обёртывания живёт в памяти. В клинике эту операцию выполняет KMS.
        wrapping_key = AESGCM.generate_key(bit_length=256)
        data_key = AESGCM.generate_key(bit_length=256)
        wrapped_key = aes_key_wrap(wrapping_key, data_key)
        nonce = os.urandom(12)
        ciphertext = AESGCM(data_key).encrypt(nonce, value, field_id)

        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder / "wrapped-key").write_bytes(wrapped_key)
            (folder / "email").write_bytes(nonce + ciphertext)
            stored = (folder / "email").read_bytes()
            self.assertNotIn(value, stored)
            restored_key = aes_key_unwrap(wrapping_key, (folder / "wrapped-key").read_bytes())
            cipher = AESGCM(restored_key)
            self.assertEqual(value, cipher.decrypt(stored[:12], stored[12:], field_id))
            with self.assertRaises(InvalidTag):
                cipher.decrypt(stored[:12], stored[12:], b"profile/test-002/email/v1")
            with self.assertRaises(InvalidTag):
                cipher.decrypt(stored[:12], stored[12:-1] + bytes([stored[-1] ^ 1]), field_id)

    def test_tls_channel(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)

            def certificate(name, usage):
                cert = folder / f"{name}.crt"
                key = folder / f"{name}.key"
                # На стенде доверяем конкретным временным сертификатам обеих сторон.
                subprocess.run(
                    ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                     "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}",
                     "-addext", "basicConstraints=critical,CA:FALSE",
                     "-addext", f"extendedKeyUsage={usage}", "-keyout", str(key), "-out", str(cert)],
                    check=True, capture_output=True,
                )
                return cert, key

            server_cert, server_key = certificate("localhost", "serverAuth")
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.minimum_version = ssl.TLSVersion.TLSv1_2
            server.load_cert_chain(server_cert, server_key)
            client = ssl.create_default_context(cafile=str(server_cert))

            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                listener.settimeout(5)

                def serve_once(context):
                    connection, _ = listener.accept()
                    with connection:
                        connection.settimeout(5)
                        with context.wrap_socket(connection, server_side=True) as channel:
                            channel.sendall(b"ok")

                def receive(context, name="localhost"):
                    with socket.create_connection(listener.getsockname(), timeout=5) as conn:
                        with context.wrap_socket(conn, server_hostname=name) as channel:
                            self.assertIn(channel.version(), {"TLSv1.2", "TLSv1.3"})
                            with channel.makefile("rb") as stream:
                                return stream.read(2)

                with ThreadPoolExecutor(max_workers=1) as pool:
                    response = pool.submit(serve_once, server)
                    self.assertEqual(receive(client), b"ok")
                    response.result()

                    rejected = pool.submit(serve_once, server)
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        receive(client, "other.invalid")
                    with self.assertRaises(ssl.SSLError):
                        rejected.result()

                    lab_cert, lab_key = certificate("lab.test", "clientAuth")
                    partner_server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    partner_server.minimum_version = ssl.TLSVersion.TLSv1_2
                    partner_server.load_cert_chain(server_cert, server_key)
                    partner_server.load_verify_locations(cafile=str(lab_cert))
                    partner_server.verify_mode = ssl.CERT_REQUIRED
                    lab = ssl.create_default_context(cafile=str(server_cert))
                    lab.load_cert_chain(lab_cert, lab_key)
                    response = pool.submit(serve_once, partner_server)
                    self.assertEqual(receive(lab), b"ok")
                    response.result()

                    other = ssl.create_default_context(cafile=str(server_cert))
                    other.load_cert_chain(*certificate("other.test", "clientAuth"))
                    for name, context in [("без сертификата", client), ("другой сертификат", other)]:
                        with self.subTest(client=name):
                            rejected = pool.submit(serve_once, partner_server)
                            with self.assertRaises(ssl.SSLError):
                                receive(context)
                            with self.assertRaises(ssl.SSLError):
                                rejected.result()


if __name__ == "__main__":
    unittest.main(verbosity=2)
