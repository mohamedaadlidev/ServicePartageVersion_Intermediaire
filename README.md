# ServicePartage — Livrable 2 : version intermédiaire

**Application Flask locale volontairement vulnérable — DS Sécurité Informatique.**

Cette archive ne contient **que la version intermédiaire**. Ne jamais exposer
l'application à Internet ou sur le réseau local. Utiliser exclusivement des
comptes de test et des fichiers fictifs.

## Fonctionnalités présentes

1. Inscription, connexion et journal des authentifications.
2. Gestion des fichiers : dépôt, liste, partage, téléchargement, révocation.
3. Chiffrement AES-256-GCM des fichiers avant leur stockage sur disque.
4. Empreinte SHA-256 et vérification d'intégrité des documents.
5. Signature numérique RSA-PSS/SHA-256, vérifiée au téléchargement.
6. Certificats X.509 des utilisateurs signés par une autorité locale.

La version intermédiaire montre des vulnérabilités Web contrôlées : mots de passe
en clair, absence de limite de connexion, recherche SQL concaténée, absence
de contrôle des droits d'un document (IDOR), absence de protection CSRF,
XSS dans le nom/les notes, validation insuffisante des fichiers.
Ces choix sont volontairement confinés aux tests sur `127.0.0.1`.

## Installer et lancer avec VS Code / Git Bash sur Windows

Ouvrir **le dossier qui contient `app.py` et `requirements.txt`**.

```bash
python -m venv .venv
source .venv/Scripts/activate
python -m pip install -r requirements.txt
python app.py
```

Site : <http://127.0.0.1:5000>  
Tableau de surveillance : <http://127.0.0.1:5000/monitor>

Autre possibilité sous Windows : lancer `lancer_servicepartage.bat` après installation.

## Démonstration fonctionnelle

1. Créer les comptes fictifs `alice` et `bob`.
2. Se connecter en tant qu'Alice, déposer `docs/fichier_test.txt` et fournir
   son mot de passe de test pour signer le document.
3. Observer le fichier chiffré dans `instance/vulnerable/files/`.
4. Partager le document avec Bob, puis le télécharger en tant que Bob.
5. Vérifier le fichier original et comparer avec `docs/fichier_test_modifie.txt`.
6. Visiter la page Certificats pour observer la PKI locale.
7. Sur `/monitor`, lancer six tentatives (cinq incorrectes puis une correcte)
   sur un compte fictif pour constater l'absence de verrouillage.

## Tests de fonctionnement

```bash
python scripts/run_tests.py
```

Le résultat de ces tests est enregistré dans `docs/resultats_tests_reels.txt`
à l'exécution. Il s'agit de tests de la version intermédiaire uniquement.

Alternative pour la démonstration des connexions :

```bash
python scripts/attack_demo.py --username alice
```

Pour inspecter les mots de passe fictifs en SQLite :

```bash
python scripts/inspect_db.py
```

## Organisation

- `app.py`, `database.py` : application Flask et base SQLite.
- `security/crypto.py` : cryptographie et PKI locale.
- `templates/`, `static/` : interface et tableau de surveillance.
- `scripts/` : démonstrations et lancement des tests.
- `tests/` : tests automatiques.
- `docs/` : fichiers fictifs utilisés pour les vérifications.
- `instance/` : base de données, clés locales et fichiers chiffrés, créés à l'exécution.
