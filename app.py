"""ServicePartage — livrable 2, version intermédiaire volontairement vulnérable.

AES-GCM, SHA-256, RSA-PSS et X.509 restent fonctionnels.
Cette application ne doit être utilisée que sur 127.0.0.1 avec des données fictives.
Ne pas déployer sur Internet ou le réseau local.
"""
from __future__ import annotations
import io
import os
import re
import secrets
import sqlite3
import time
import uuid
import zipfile
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit
from cryptography.exceptions import InvalidSignature, InvalidTag
from flask import Flask, abort, current_app, flash, g, jsonify, redirect, render_template, request, send_file, session, url_for
from database import audit, close_db, db, init_db
from security.crypto import LocalPKI, decrypt_file, encrypt_file, get_or_create_secret, sha256_hex, unwrap_file_key, wrap_file_key
BASE = Path(__file__).resolve().parent
LOCK_SECONDS = 120
MAX_ATTEMPTS = 5
MAX_UPLOAD = 8 * 1024 * 1024
ALLOWED_EXT = {'.txt', '.csv', '.pdf', '.png', '.jpg', '.jpeg', '.docx', '.xlsx', '.pptx'}

def validate_file(name: str, contents: bytes) -> bool:
    ext = Path(name).suffix.lower()
    if ext not in ALLOWED_EXT or not contents:
        return False
    if ext == '.pdf':
        return contents.startswith(b'%PDF-')
    if ext == '.png':
        return contents.startswith(b'\x89PNG\r\n\x1a\n')
    if ext in {'.jpg', '.jpeg'}:
        return contents.startswith(b'\xff\xd8\xff')
    if ext in {'.txt', '.csv'}:
        try:
            contents.decode('utf-8')
            return True
        except UnicodeDecodeError:
            return False
    if ext in {'.docx', '.xlsx', '.pptx'}:
        try:
            with zipfile.ZipFile(io.BytesIO(contents)) as z:
                expected = {'.docx': 'word/document.xml', '.xlsx': 'xl/workbook.xml', '.pptx': 'ppt/presentation.xml'}[ext]
                return expected in z.namelist() and '[Content_Types].xml' in z.namelist()
        except (zipfile.BadZipFile, OSError, ValueError):
            return False
    return False

def create_app(*, mode: str | None=None, data_dir=None, testing=False):
    if mode is not None and mode != 'vulnerable':
        raise ValueError('Ce livrable contient uniquement la version intermédiaire vulnérable')
    mode = 'vulnerable'
    root = Path(data_dir).resolve() if data_dir else BASE / 'instance' / mode
    root.mkdir(parents=True, exist_ok=True)
    (root / 'files').mkdir(exist_ok=True)
    app = Flask(__name__, template_folder='templates', static_folder='static')
    app.config.update(MODE=mode, TESTING=testing, DATA_DIR=str(root), DATABASE=str(root / 'servicepartage.db'), SECRET_KEY=get_or_create_secret(root / 'flask_secret.bin'), MASTER_KEY=get_or_create_secret(root / 'master_key.bin'), MAX_CONTENT_LENGTH=MAX_UPLOAD, SESSION_COOKIE_HTTPONLY=False, SESSION_COOKIE_SAMESITE=None, SESSION_COOKIE_SECURE=False, PERMANENT_SESSION_LIFETIME=1800)
    init_db(app.config['DATABASE'])
    app.extensions['local_pki'] = LocalPKI(root / 'pki')
    app.teardown_appcontext(close_db)

    def csrf_token():
        if '_csrf' not in session:
            session['_csrf'] = secrets.token_urlsafe(32)
        return session['_csrf']
    app.jinja_env.globals['csrf_token'] = csrf_token

    @app.context_processor
    def context_values():
        return {'mode': current_app.config['MODE'], 'me': getattr(g, 'user', None), 'max_attempts': MAX_ATTEMPTS, 'lock_seconds': LOCK_SECONDS}

    @app.before_request
    def guard():
        if request.remote_addr not in {'127.0.0.1', '::1', 'localhost'}:
            abort(403)
        uid = session.get('uid')
        g.user = db().execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone() if uid else None

    @app.after_request
    def security_headers(response):
        return response

    def must_login(fn):

        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not g.user:
                if request.accept_mimetypes.best == 'application/json':
                    return (jsonify({'error': 'Authentification requise'}), 401)
                return redirect(url_for('login'))
            return fn(*args, **kwargs)
        return wrapped

    def response_login(code, message, success=False):
        if request.accept_mimetypes.best == 'application/json':
            return (jsonify({'success': success, 'message': message, 'mode': mode}), code)
        flash(message, 'success' if success else 'error')
        if success:
            return redirect(url_for('files'))
        return (render_template('login.html'), code)

    def verify_login(username: str, password: str) -> bool:
        user = db().execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
        if not user:
            audit('login_failed', 'refused', username=username, detail='Identifiant inconnu')
            return False
        return secrets.compare_digest(user['password_value'].encode('utf-8'), password.encode('utf-8'))

    @app.route('/')
    def index():
        stats = {'users': db().execute('SELECT COUNT(*) FROM users').fetchone()[0], 'documents': db().execute('SELECT COUNT(*) FROM documents').fetchone()[0]}
        return render_template('index.html', stats=stats)

    @app.route('/register', methods=['GET', 'POST'])
    def register():
        if request.method == 'POST':
            username = request.form.get('username', '').strip().lower()
            password = request.form.get('password', '')
            if not re.fullmatch('[a-z0-9_]{3,32}', username):
                flash('Identifiant: 3 à 32 caractères (lettres, chiffres et _).', 'error')
                return (render_template('register.html'), 400)
            if len(password) < 4:
                flash('Mot de passe trop court (10 caractères requis en mode sécurisé).', 'error')
                return (render_template('register.html'), 400)
            value = password
            con = db()
            try:
                cur = con.execute('INSERT INTO users(username,password_value) VALUES(?,?)', (username, value))
                uid = cur.lastrowid
                key_path, cert_path, serial = app.extensions['local_pki'].create_identity(uid, username, password)
                con.execute('INSERT INTO certificates(user_id,cert_path,private_key_path,serial_number) VALUES(?,?,?,?)', (uid, cert_path, key_path, serial))
                con.commit()
            except sqlite3.IntegrityError:
                con.rollback()
                flash('Identifiant déjà utilisé.', 'error')
                return (render_template('register.html'), 409)
            except Exception:
                con.rollback()
                raise
            audit('register', 'success', username=username, detail='Compte de démonstration créé')
            flash('Compte et certificat créés. Tu peux te connecter.', 'success')
            return redirect(url_for('login'))
        return render_template('register.html')

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'GET':
            return render_template('login.html')
        username = request.form.get('username', '').strip().lower()
        password = request.form.get('password', '')
        con = db()
        user = con.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
        correct = verify_login(username, password)
        if not correct:
            audit('login_failed', 'refused', user=user, username=username, detail='Mot de passe incorrect')
            return response_login(401, 'Identifiants incorrects.')
        session.clear()
        session['uid'] = user['id']
        session.permanent = False
        audit('login_success', 'success', user=user, detail='Connexion réussie')
        return response_login(200, 'Connexion réussie.', True)

    @app.post('/logout')
    def logout():
        if g.user:
            audit('logout', 'success', user=g.user, detail='Session terminée')
        session.clear()
        flash('Déconnexion effectuée.', 'success')
        return redirect(url_for('index'))

    @app.route('/files')
    @must_login
    def files():
        q = request.args.get('q', '').strip()[:120]
        uid = g.user['id']
        sql = f"SELECT d.*, u.username AS owner_name FROM documents d JOIN users u ON u.id=d.owner_id WHERE (d.owner_id={uid} OR d.id IN (SELECT document_id FROM shares WHERE user_id={uid} AND active=1)) AND d.name LIKE '%{q}%' ORDER BY d.created_at DESC"
        try:
            rows = db().execute(sql).fetchall()
        except sqlite3.DatabaseError:
            audit('sql_error', 'refused', user=g.user, detail='Recherche SQL invalide (mode labo)')
            rows = []
        return render_template('files.html', documents=rows, q=q)

    @app.route('/upload', methods=['GET', 'POST'])
    @must_login
    def upload():
        if request.method == 'GET':
            return render_template('upload.html')
        item = request.files.get('file')
        signature_password = request.form.get('signature_password', '')
        if not item or not item.filename:
            flash('Sélectionne un fichier.', 'error')
            return (render_template('upload.html'), 400)
        name = item.filename.replace('\\', '/').split('/')[-1][:120]
        body = item.read(MAX_UPLOAD + 1)
        if len(body) > MAX_UPLOAD:
            flash('Fichier trop volumineux : 8 Mo maximum.', 'error')
            return (render_template('upload.html'), 413)
        if not body or not verify_login(g.user['username'], signature_password):
            flash('Mot de passe de signature incorrect, ou fichier vide.', 'error')
            return (render_template('upload.html'), 400)
        cert_entry = db().execute('SELECT * FROM certificates WHERE user_id=?', (g.user['id'],)).fetchone()
        if not cert_entry:
            abort(500, 'Certificat introuvable')
        pki = app.extensions['local_pki']
        try:
            pki.verify_certificate(cert_entry['cert_path'], g.user['username'])
            signature = pki.sign(cert_entry['private_key_path'], signature_password, body)
        except Exception:
            flash('Certificat ou clé privée invalide.', 'error')
            return (render_template('upload.html'), 400)
        fid = uuid.uuid4().hex
        key, nonce, enc = encrypt_file(body, fid, g.user['id'])
        wrapped = wrap_file_key(app.config['MASTER_KEY'], key, fid)
        disk = Path(app.config['DATA_DIR']) / 'files' / (fid + '.enc')
        disk.write_bytes(enc)
        db().execute('INSERT INTO documents(id,owner_id,name,disk_path,nonce,wrapped_key,sha256,signature,size)\n                         VALUES (?,?,?,?,?,?,?,?,?)', (fid, g.user['id'], name, str(disk), nonce, wrapped, sha256_hex(body), signature, len(body)))
        db().commit()
        audit('file_upload', 'success', user=g.user, document_id=fid, detail='Fichier chiffré sur disque')
        flash('Fichier chiffré AES-GCM, empreinte SHA-256 et signature créées.', 'success')
        return redirect(url_for('document_detail', file_id=fid))

    def access_document(file_id):
        doc = db().execute('SELECT d.*,u.username AS owner_name FROM documents d JOIN users u ON u.id=d.owner_id WHERE d.id=?', (file_id,)).fetchone()
        if not doc:
            abort(404)
        return doc

    @app.get('/files/<file_id>')
    @must_login
    def document_detail(file_id):
        doc = access_document(file_id)
        shares = db().execute('SELECT s.*,u.username FROM shares s JOIN users u ON u.id=s.user_id\n                                 WHERE s.document_id=? ORDER BY s.created_at DESC', (file_id,)).fetchall()
        return render_template('detail.html', doc=doc, shares=shares, is_owner=doc['owner_id'] == g.user['id'])

    @app.post('/files/<file_id>/share')
    @must_login
    def share(file_id):
        doc = access_document(file_id)
        recipient_name = request.form.get('recipient', '').strip().lower()
        note = request.form.get('note', '').strip()[:300]
        recipient = db().execute('SELECT * FROM users WHERE username=?', (recipient_name,)).fetchone()
        if not recipient or recipient['id'] == doc['owner_id']:
            flash('Destinataire absent ou propriétaire du fichier.', 'error')
            return redirect(url_for('document_detail', file_id=file_id))
        db().execute('INSERT INTO shares(document_id,user_id,note,active) VALUES (?,?,?,1)\n                        ON CONFLICT(document_id,user_id) DO UPDATE SET note=excluded.note,active=1', (file_id, recipient['id'], note))
        db().commit()
        audit('file_share', 'success', user=g.user, document_id=file_id, detail=f'Partagé avec {recipient_name}')
        flash('Partage créé (lecture seule).', 'success')
        return redirect(url_for('document_detail', file_id=file_id))

    @app.post('/files/<file_id>/revoke/<int:recipient_id>')
    @must_login
    def revoke(file_id, recipient_id):
        doc = access_document(file_id)
        if doc['owner_id'] != g.user['id']:
            abort(403)
        db().execute('UPDATE shares SET active=0 WHERE document_id=? AND user_id=?', (file_id, recipient_id))
        db().commit()
        audit('share_revoke', 'success', user=g.user, document_id=file_id, detail='Partage révoqué')
        flash('Accès révoqué.', 'success')
        return redirect(url_for('document_detail', file_id=file_id))

    def verify_blob(doc, blob):
        if sha256_hex(blob) != doc['sha256']:
            raise ValueError('Empreinte SHA-256 incorrecte')
        cert = db().execute('SELECT * FROM certificates WHERE user_id=?', (doc['owner_id'],)).fetchone()
        if not cert:
            raise ValueError('Certificat du propriétaire introuvable')
        app.extensions['local_pki'].verify_signature(cert['cert_path'], doc['owner_name'], blob, doc['signature'])

    @app.get('/files/<file_id>/download')
    @must_login
    def download(file_id):
        doc = access_document(file_id)
        try:
            key = unwrap_file_key(app.config['MASTER_KEY'], doc['wrapped_key'], file_id)
            body = decrypt_file(key, doc['nonce'], Path(doc['disk_path']).read_bytes(), file_id, doc['owner_id'])
            verify_blob(doc, body)
        except (InvalidTag, InvalidSignature, ValueError, OSError, TypeError) as exc:
            audit('verification_failed', 'blocked', user=g.user, document_id=file_id, detail=f'Échec intégrité / certificat: {type(exc).__name__}')
            flash('Vérification échouée : document altéré, signature ou certificat invalide.', 'error')
            return (redirect(url_for('document_detail', file_id=file_id)), 409)
        audit('file_download', 'success', user=g.user, document_id=file_id, detail='Intégrité et signature vérifiées')
        return send_file(io.BytesIO(body), as_attachment=True, download_name=doc['name'], mimetype='application/octet-stream')

    @app.route('/files/<file_id>/verify', methods=['GET', 'POST'])
    @must_login
    def verify(file_id):
        doc = access_document(file_id)
        if request.method == 'GET':
            return render_template('verify.html', doc=doc, result=None)
        f = request.files.get('file')
        if f is None:
            return (render_template('verify.html', doc=doc, result=('error', 'Sélectionne un fichier.')), 400)
        blob = f.read(MAX_UPLOAD + 1)
        if len(blob) > MAX_UPLOAD:
            return (render_template('verify.html', doc=doc, result=('error', 'Fichier trop volumineux.')), 413)
        try:
            verify_blob(doc, blob)
            result = ('success', 'Intégrité SHA-256, signature RSA-PSS et certificat X.509 vérifiés.')
            audit('manual_verify', 'success', user=g.user, document_id=file_id, detail='Fichier local conforme')
        except Exception as exc:
            result = ('error', 'Échec de vérification : fichier, signature ou certificat invalide.')
            audit('manual_verify', 'blocked', user=g.user, document_id=file_id, detail=f'Fichier local invalide: {type(exc).__name__}')
        return render_template('verify.html', doc=doc, result=result)

    @app.get('/certificates')
    @must_login
    def certificates():
        certs = db().execute('SELECT u.username,c.serial_number,c.cert_path FROM certificates c\n                                JOIN users u ON u.id=c.user_id ORDER BY u.username').fetchall()
        status = []
        pki = app.extensions['local_pki']
        for c in certs:
            try:
                cert = pki.verify_certificate(c['cert_path'], c['username'])
                validity = ('Valide', cert.not_valid_after_utc.strftime('%d/%m/%Y'))
            except Exception:
                validity = ('Invalide', '—')
            status.append({'username': c['username'], 'serial': c['serial_number'], 'status': validity[0], 'expiry': validity[1]})
        return render_template('certificates.html', certs=status)

    @app.get('/audit')
    @must_login
    def audit_page():
        logs = db().execute('SELECT * FROM audit WHERE user_id=? ORDER BY id DESC LIMIT 60', (g.user['id'],)).fetchall()
        return render_template('audit.html', logs=logs)

    @app.get('/monitor')
    def monitor():
        return render_template('monitor.html')

    @app.get('/api/monitor')
    def api_monitor():
        con = db()
        recent = con.execute('SELECT id,username,event_type,outcome,detail,created_at FROM audit ORDER BY id DESC LIMIT 35').fetchall()
        counts = {r['event_type']: r['num'] for r in con.execute('SELECT event_type,COUNT(*) num FROM audit GROUP BY event_type').fetchall()}
        states = [dict(username=r['username'], failed_attempts=r['failed_attempts'], locked_seconds=max(0, int(r['locked_until'] - time.time()) + 1)) for r in con.execute('SELECT username,failed_attempts,locked_until FROM users ORDER BY username').fetchall()]
        return jsonify({'counts': counts, 'events': [dict(r) for r in recent], 'states': states, 'mode': mode, 'threshold': MAX_ATTEMPTS, 'duration': LOCK_SECONDS})

    @app.get('/health')
    def health():
        return jsonify({'app': 'ServicePartage', 'mode': mode, 'status': 'ok'})

    @app.errorhandler(413)
    def size_error(_):
        return (render_template('error.html', code=413, message='Fichier trop volumineux (limite 8 Mo).'), 413)

    @app.errorhandler(403)
    def forbidden(_):
        return (render_template('error.html', code=403, message='Accès interdit.'), 403)

    @app.errorhandler(404)
    def not_found(_):
        return (render_template('error.html', code=404, message='Ressource introuvable.'), 404)

    @app.errorhandler(400)
    def invalid_form(_):
        return (render_template('error.html', code=400, message='Requête refusée (jeton CSRF ou données invalides).'), 400)
    return app
if __name__ == '__main__':
    application = create_app(mode='vulnerable')
    print('ServicePartage — version intermédiaire, tests locaux uniquement')
    print('Site : http://127.0.0.1:5000')
    print('Surveillance : http://127.0.0.1:5000/monitor')
    application.run(host='127.0.0.1', port=5000, debug=False)
