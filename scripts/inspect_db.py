"""For local fictional test accounts only: show insecure password vs Argon2id hash."""
import argparse
import sqlite3
from pathlib import Path

p=argparse.ArgumentParser()
a=p.parse_args()
db=Path(__file__).resolve().parents[1]/'instance'/'vulnerable'/'servicepartage.db'
if not db.exists():
    raise SystemExit('Base introuvable : lance et utilise le mode '+'vulnerable'+' avant.')
con=sqlite3.connect(db)
print('Mode','vulnerable')
for username,value in con.execute('SELECT username,password_value FROM users ORDER BY id'):
    print(f'{username:20} | {value}')
print('\nNe jamais utiliser de mots de passe personnels dans ce laboratoire.')
