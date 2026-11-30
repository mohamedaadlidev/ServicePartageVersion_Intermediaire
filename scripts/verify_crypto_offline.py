"""Independent, reproducible crypto smoke tests without Flask."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tempfile import TemporaryDirectory
from cryptography.exceptions import InvalidSignature, InvalidTag
from security.crypto import (LocalPKI,encrypt_file,decrypt_file,sha256_hex,
                             wrap_file_key,unwrap_file_key,get_or_create_secret)

results=[]
def pass_check(label):
    print('PASS | '+label)
    results.append(label)

with TemporaryDirectory() as dirname:
    root=Path(dirname)
    pki=LocalPKI(root/'pki')
    key_path,cert_path,_=pki.create_identity(1,'alice','MotDePasseTest-2026')
    assert pki.verify_certificate(cert_path,'alice')
    pass_check('Autorité locale et certificat utilisateur valides')
    body=b'Contrat de demonstration de Alice vers Bob'
    sig=pki.sign(key_path,'MotDePasseTest-2026',body)
    assert pki.verify_signature(cert_path,'alice',body,sig)
    pass_check('Signature RSA-PSS valide')
    try:pki.verify_signature(cert_path,'alice',body+b'!',sig)
    except InvalidSignature:pass_check('Signature du document modifié rejetée')
    else:raise AssertionError('Signature falsifiée non rejetée')
    try:pki.verify_certificate(cert_path,'bob')
    except ValueError:pass_check('Certificat avec identité erronée rejeté')
    else:raise AssertionError('Certificat erroné non rejeté')
    master=get_or_create_secret(root/'master.bin')
    key,nonce,cipher=encrypt_file(body,'doc1',1)
    assert len(key)==32 and len(nonce)==12 and cipher!=body
    wrapped=wrap_file_key(master,key,'doc1')
    plain=decrypt_file(unwrap_file_key(master,wrapped,'doc1'),nonce,cipher,'doc1',1)
    assert plain==body
    pass_check('AES-256-GCM et enveloppement de clé')
    try:decrypt_file(key,nonce,cipher[:-1]+bytes([cipher[-1]^1]),'doc1',1)
    except InvalidTag:pass_check('Fichier chiffré modifié rejeté par GCM')
    else:raise AssertionError('Fichier chiffré modifié non rejeté')
    assert len(sha256_hex(body))==64
    pass_check('Empreinte SHA-256 de 64 chiffres hexadécimaux')
print(f'RÉSULTAT : {len(results)} vérifications réussies / {len(results)}')
