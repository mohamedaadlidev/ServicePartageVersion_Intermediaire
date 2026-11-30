from pathlib import Path
import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from security.crypto import LocalPKI, encrypt_file, decrypt_file, sha256_hex, wrap_file_key, unwrap_file_key, get_or_create_secret


def test_crypto_round_trip(tmp_path):
    master=get_or_create_secret(tmp_path/'master.bin')
    plaintext=b'Important fictitious document'
    key,nonce,cipher=encrypt_file(plaintext,'doc1',1)
    assert len(key)==32 and len(nonce)==12 and plaintext not in cipher
    wrapped=wrap_file_key(master,key,'doc1')
    assert decrypt_file(unwrap_file_key(master,wrapped,'doc1'),nonce,cipher,'doc1',1)==plaintext
    with pytest.raises(InvalidTag):
        decrypt_file(key,nonce,cipher[:-1]+bytes([cipher[-1]^1]),'doc1',1)
    assert len(sha256_hex(plaintext))==64


def test_signatures_and_ca(tmp_path):
    pki=LocalPKI(tmp_path/'pki')
    key,cert,serial=pki.create_identity(1,'alice','passw0rddeD3mo')
    sample=b'Un fichier fictif'
    sig=pki.sign(key,'passw0rddeD3mo',sample)
    assert pki.verify_signature(cert,'alice',sample,sig)
    with pytest.raises(InvalidSignature):
        pki.verify_signature(cert,'alice',sample+b'.',sig)
    with pytest.raises(ValueError):
        pki.verify_certificate(cert,'bob')
    second=LocalPKI(tmp_path/'other-ca')
    _,unknown_cert,_=second.create_identity(2,'alice','passw0rddeD3mo')
    with pytest.raises(ValueError):
        pki.verify_certificate(unknown_cert,'alice')
