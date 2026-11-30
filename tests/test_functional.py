import io
import sqlite3
from pathlib import Path
from conftest import register, login, post, csrf
PASS = 'MotDePasseFictif123!'

def upload_text(client, base_url, name='preuve.txt', body=b'Contrat de demonstration fictif'):
    response = post(client, base_url, '/upload', {'signature_password': PASS, 'file': (io.BytesIO(body), name)}, content_type='multipart/form-data', follow_redirects=False)
    assert response.status_code == 302, response.data[:500]
    return response.headers['Location'].split('/')[-1]

def test_register_login_and_certificates(client, app, base_url):
    assert register(client, base_url, 'alice').status_code == 302
    conn = sqlite3.connect(app.config['DATABASE'])
    saved = conn.execute('SELECT password_value FROM users WHERE username="alice"').fetchone()[0]
    assert saved == PASS
    assert conn.execute('SELECT COUNT(*) FROM certificates').fetchone()[0] == 1
    assert login(client, base_url, 'alice').status_code == 200
    assert client.get('/certificates', base_url=base_url).status_code == 200
    conn.close()

def test_brute_force_threshold(client, app, base_url):
    register(client, base_url, 'alice')
    statuses = [login(client, base_url, 'alice', 'wrong-test-' + str(i)).status_code for i in range(5)]
    last = login(client, base_url, 'alice').status_code
    assert statuses == [401] * 5
    assert last == 200

def test_file_crypto_signature_sharing_and_revoke(client, app, base_url):
    register(client, base_url, 'alice')
    register(client, base_url, 'bob')
    assert login(client, base_url, 'alice').status_code == 200
    content = b'Un document confidentiel fictif.'
    fid = upload_text(client, base_url, body=content)
    con = sqlite3.connect(app.config['DATABASE'])
    con.row_factory = sqlite3.Row
    record = con.execute('SELECT * FROM documents WHERE id=?', (fid,)).fetchone()
    assert record['sha256'] and record['signature']
    on_disk = Path(record['disk_path']).read_bytes()
    assert content not in on_disk and on_disk != content
    assert client.get(f'/files/{fid}/download', base_url=base_url).data == content
    assert post(client, base_url, f'/files/{fid}/share', {'recipient': 'bob', 'note': 'Document de test'}).status_code == 302
    client.get('/logout', base_url=base_url)
    post(client, base_url, '/logout', {})
    assert login(client, base_url, 'bob').status_code == 200
    assert client.get(f'/files/{fid}/download', base_url=base_url).data == content
    post(client, base_url, '/logout', {})
    login(client, base_url, 'alice')
    bob_id = con.execute('SELECT id FROM users WHERE username="bob"').fetchone()[0]
    assert post(client, base_url, f'/files/{fid}/revoke/{bob_id}', {}).status_code == 302
    post(client, base_url, '/logout', {})
    login(client, base_url, 'bob')
    assert client.get(f'/files/{fid}/download', base_url=base_url).status_code == 200
    con.close()

def test_modified_ciphertext_is_rejected(client, app, base_url):
    register(client, base_url, 'alice')
    login(client, base_url, 'alice')
    fid = upload_text(client, base_url)
    con = sqlite3.connect(app.config['DATABASE'])
    p = Path(con.execute('SELECT disk_path FROM documents WHERE id=?', (fid,)).fetchone()[0])
    original = bytearray(p.read_bytes())
    original[-1] ^= 1
    p.write_bytes(original)
    r = client.get(f'/files/{fid}/download', base_url=base_url)
    assert r.status_code == 409
    assert con.execute('SELECT COUNT(*) FROM audit WHERE event_type="verification_failed"').fetchone()[0] == 1
    con.close()

def test_modified_hash_rejected(client, app, base_url):
    register(client, base_url, 'alice')
    login(client, base_url, 'alice')
    fid = upload_text(client, base_url)
    con = sqlite3.connect(app.config['DATABASE'])
    con.execute('UPDATE documents SET sha256=? WHERE id=?', ('0' * 64, fid))
    con.commit()
    con.close()
    assert client.get(f'/files/{fid}/download', base_url=base_url).status_code == 409

def test_modified_signature_rejected(client, app, base_url):
    register(client, base_url, 'alice')
    login(client, base_url, 'alice')
    fid = upload_text(client, base_url)
    con = sqlite3.connect(app.config['DATABASE'])
    con.execute('UPDATE documents SET signature=? WHERE id=?', (b'NOT_A_SIGNATURE', fid))
    con.commit()
    con.close()
    assert client.get(f'/files/{fid}/download', base_url=base_url).status_code == 409

def test_local_file_verification(client, base_url):
    register(client, base_url, 'alice')
    login(client, base_url, 'alice')
    fid = upload_text(client, base_url)
    doc = b'Contrat de demonstration fictif'
    ok = post(client, base_url, f'/files/{fid}/verify', {'file': (io.BytesIO(doc), 'preuve.txt')}, content_type='multipart/form-data')
    bad = post(client, base_url, f'/files/{fid}/verify', {'file': (io.BytesIO(doc + b'!'), 'preuve.txt')}, content_type='multipart/form-data')
    assert 'vérifiés'.encode('utf8') in ok.data
    assert 'Échec'.encode('utf8') in bad.data

def test_sql_injection_and_idor(client, base_url, app):
    register(client, base_url, 'alice')
    register(client, base_url, 'bob')
    login(client, base_url, 'alice')
    fid = upload_text(client, base_url, name='privatetest.txt')
    post(client, base_url, '/logout', {})
    login(client, base_url, 'bob')
    direct = client.get(f'/files/{fid}/download', base_url=base_url)
    assert direct.status_code == 200
    injected = client.get('/files', query_string={'q': "%' OR 1=1 --"}, base_url=base_url)
    assert b'privatetest.txt' in injected.data

def test_csrf_xss_and_upload_validation(client, app, base_url):
    register(client, base_url, 'alice')
    register(client, base_url, 'bob')
    login(client, base_url, 'alice')
    fid = upload_text(client, base_url)
    evil_note = '<img src=x onerror=alert(1)>'
    no_csrf = client.post(f'/files/{fid}/share', data={'recipient': 'bob', 'note': evil_note}, base_url=base_url)
    assert no_csrf.status_code == 302
    post(client, base_url, f'/files/{fid}/share', {'recipient': 'bob', 'note': evil_note})
    page = client.get(f'/files/{fid}', base_url=base_url)
    assert b'<img src=x onerror=alert(1)>' in page.data
    rejected = post(client, base_url, '/upload', {'signature_password': PASS, 'file': (io.BytesIO(b'<h1>demo</h1>'), 'index.html')}, content_type='multipart/form-data')
    assert rejected.status_code == 302

def test_session_flags(client, app, base_url):
    res = client.get('/login', base_url=base_url)
    cookies = ' '.join(res.headers.getlist('Set-Cookie'))
    assert 'HttpOnly' not in cookies

def test_remote_connections_disallowed(client, base_url):
    assert client.get('/health', base_url=base_url, environ_overrides={'REMOTE_ADDR': '192.168.1.10'}).status_code == 403
