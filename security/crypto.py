"""Cryptographic primitives and a local training PKI. Do not deploy as a public service."""
from __future__ import annotations
import hashlib
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from ipaddress import ip_address
from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID


def _write_private(path: Path, content: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('wb') as f:
        f.write(content)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def get_or_create_secret(path: Path, count=32):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        _write_private(path, os.urandom(count))
    return path.read_bytes()


def wrap_file_key(master_key: bytes, file_key: bytes, file_id: str):
    nonce = os.urandom(12)
    return nonce + AESGCM(master_key).encrypt(nonce, file_key, file_id.encode('ascii'))


def unwrap_file_key(master_key: bytes, wrapped: bytes, file_id: str):
    if len(wrapped) < 29:
        raise ValueError('Clé chiffrée incorrecte')
    return AESGCM(master_key).decrypt(wrapped[:12], wrapped[12:], file_id.encode('ascii'))


def encrypt_file(plaintext: bytes, file_id: str, owner_id: int):
    key, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
    aad = f'ServicePartage|{file_id}|{owner_id}'.encode('ascii')
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return key, nonce, ciphertext


def decrypt_file(key: bytes, nonce: bytes, ciphertext: bytes, file_id: str, owner_id: int):
    aad = f'ServicePartage|{file_id}|{owner_id}'.encode('ascii')
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def sha256_hex(data: bytes):
    return hashlib.sha256(data).hexdigest()


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'ServicePartage - Laboratoire local'),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


class LocalPKI:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.root_key_path = self.root / 'ca' / 'root.key.pem'
        self.root_cert_path = self.root / 'ca' / 'root.crt.pem'
        self.server_key_path = self.root / 'server' / 'server.key.pem'
        self.server_cert_path = self.root / 'server' / 'server.crt.pem'
        self.passphrase_path = self.root / 'ca' / 'ca.pass'
        self.bootstrap()

    def bootstrap(self):
        self.root_key_path.parent.mkdir(parents=True, exist_ok=True)
        if not (self.root_key_path.exists() and self.root_cert_path.exists()):
            password = get_or_create_secret(self.passphrase_path, 40).hex().encode('ascii')
            key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
            now = datetime.now(timezone.utc)
            name = _name('ServicePartage - AC locale')
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
                    .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                    .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                         key_encipherment=False, data_encipherment=False, key_agreement=False,
                         key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
                    .sign(key, hashes.SHA256()))
            _write_private(self.root_key_path, key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(password)))
            self.root_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        if not (self.server_key_path.exists() and self.server_cert_path.exists()):
            key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
            cert = self._issue_cert(key.public_key(), 'localhost', server=True)
            # Le serveur de développement SSL utilise un PEM non chiffré, lisible seulement par l'utilisateur OS.
            _write_private(self.server_key_path, key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            self.server_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    def _ca_key(self):
        secret = self.passphrase_path.read_bytes().hex().encode('ascii')
        return serialization.load_pem_private_key(self.root_key_path.read_bytes(), password=secret)

    def _ca_cert(self):
        return x509.load_pem_x509_certificate(self.root_cert_path.read_bytes())

    def _issue_cert(self, public_key, cn, *, server=False):
        issuer_cert, ca_key = self._ca_cert(), self._ca_key()
        now = datetime.now(timezone.utc)
        builder = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(issuer_cert.subject)
                   .public_key(public_key).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=5))
                   .not_valid_after(now + timedelta(days=90))
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                       key_encipherment=server, data_encipherment=False, key_agreement=False,
                       key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server
                                                           else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False))
        if server:
            builder = builder.add_extension(x509.SubjectAlternativeName([
                x509.DNSName('localhost'), x509.IPAddress(ip_address('127.0.0.1'))]), critical=False)
        return builder.sign(ca_key, hashes.SHA256())

    def create_identity(self, user_id: int, username: str, password: str):
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cert = self._issue_cert(key.public_key(), username)
        key_path = self.root / 'users' / f'{user_id}.key.pem'
        cert_path = self.root / 'users' / f'{user_id}.crt.pem'
        _write_private(key_path, key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password.encode('utf-8'))))
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return str(key_path), str(cert_path), str(cert.serial_number)

    def sign(self, key_path: str, password: str, data: bytes):
        key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=password.encode('utf-8'))
        return key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                           salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())

    def verify_certificate(self, cert_path: str, expected_username: str):
        cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
        ca = self._ca_cert()
        now = datetime.now(timezone.utc)
        if cert.issuer != ca.subject:
            raise ValueError('Certificat émis par une autorité inconnue')
        if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
            raise ValueError('Certificat expiré ou non encore valide')
        names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not names or names[0].value != expected_username:
            raise ValueError('Certificat ne correspondant pas au signataire')
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not usage.digital_signature:
            raise ValueError('Certificat non autorisé pour la signature')
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            raise ValueError('Usage du certificat incorrect')
        ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                               padding.PKCS1v15(), cert.signature_hash_algorithm)
        return cert

    def verify_signature(self, cert_path: str, username: str, data: bytes, signature: bytes):
        cert = self.verify_certificate(cert_path, username)
        cert.public_key().verify(signature, data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        return True
