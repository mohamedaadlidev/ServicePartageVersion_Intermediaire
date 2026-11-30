from pathlib import Path
import pytest
from app import create_app


@pytest.fixture
def app(tmp_path):
    return create_app(mode='vulnerable', data_dir=tmp_path / 'vulnerable', testing=True)


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def base_url(app):
    return 'https://localhost' if app.config['MODE'] == 'secure' else 'http://localhost'


def csrf(client, base_url):
    # Préparer la session comme le fait un formulaire HTML GET.
    client.get('/login', base_url=base_url)
    with client.session_transaction() as s:
        return s['_csrf']


def register(client, base_url, username, password='MotDePasseFictif123!'):
    return client.post('/register', data={'username':username, 'password':password,
                       'csrf_token':csrf(client,base_url)}, base_url=base_url)


def login(client, base_url, username, password='MotDePasseFictif123!'):
    return client.post('/login', data={'username':username, 'password':password,
                 'csrf_token':csrf(client,base_url)}, headers={'Accept':'application/json'}, base_url=base_url)


def post(client, base_url, path, data, **kwargs):
    data = dict(data, csrf_token=csrf(client,base_url))
    return client.post(path, data=data, base_url=base_url, **kwargs)
