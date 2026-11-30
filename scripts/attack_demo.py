"""Six bounded login attempts on localhost; the account and password must be fictitious."""
import argparse
import getpass
import http.cookiejar
import json
import re
import ssl
import urllib.parse
import urllib.request
import urllib.error

p=argparse.ArgumentParser(description='ServicePartage - demo de force brute, 6 essais max')
p.add_argument('--username',required=True)
a=p.parse_args()
base='http://127.0.0.1:5000'
print('Cible strictement locale :',base)
password=getpass.getpass('Mot de passe CORRECT du compte fictif : ')
context=None
cookies=http.cookiejar.CookieJar()
handler=urllib.request.HTTPSHandler(context=context) if context else urllib.request.HTTPHandler()
opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookies),handler)
with opener.open(base+'/login',timeout=10) as r:
    page=r.read().decode('utf-8')
m=re.search(r'name="csrf_token" value="([^"]+)"',page)
token=m.group(1) if m else ''
for attempt in range(1,7):
    candidate='__faux_mot_de_passe_DS_2026__' if attempt<=5 else password
    data=urllib.parse.urlencode({'username':a.username,'password':candidate,'csrf_token':token}).encode()
    req=urllib.request.Request(base+'/login',data=data,method='POST',headers={'Accept':'application/json'})
    try:
        with opener.open(req,timeout=10) as response:
            status=response.status;body=response.read()
    except urllib.error.HTTPError as err:
        status=err.code;body=err.read()
    try:
        message=json.loads(body).get('message','')
    except Exception:
        message='(réponse non JSON)'
    print(f'Essai {attempt}: HTTP {status} - {message}')
print('Ouvrir '+base+'/monitor pour voir les événements réels')
