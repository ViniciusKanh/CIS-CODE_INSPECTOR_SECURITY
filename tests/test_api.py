import io
import zipfile

from conftest import LOCAL, wait


def test_local_workflow(client):
    assert client.get('/').status_code == 200
    assert client.get('/api/health').json()['mode'] == 'local'
    assert client.post('/api/audits/github', json={'url': 'https://github.com/a/b', 'authorized': True}).status_code == 403
    headers = {'X-CIS-Local': '1', 'X-CIS-Authorized': '1', 'Content-Type': 'application/zip'}
    assert client.post('/api/audits/zip', headers={**headers, 'Origin': 'https://bad.example'}, content=b'x').status_code == 403
    f = io.BytesIO()
    with zipfile.ZipFile(f, 'w') as z:
        z.writestr('app.py', 'eval(user_input)')
    r = client.post('/api/audits/zip', headers=headers, content=f.getvalue())
    assert r.status_code == 202
    aid = r.json()['id']
    a = wait(client, aid)
    assert a['status'] == 'completed', a
    assert a['result']['counts']['HIGH'] == 1
    assert client.get('/api/audits/' + aid + '/export').status_code == 200
    assert client.delete('/api/audits/' + aid, headers=headers).status_code == 200
    assert client.get('/api/audits/' + aid).status_code == 404
