import io, os, re
os.environ["DATABASE_URL"] = "sqlite://"   # keep tests out of the real history
from app import app

def post(client, url, data=b"hi", **form):
    token = re.search(r'name="csrf" value="(\w+)"', client.get("/encrypt").text).group(1)
    return client.post(url, data={"csrf": token, "file": (io.BytesIO(data), "a.txt"), **form})

def test_encrypt_then_decrypt():
    c = app.test_client()
    sealed = post(c, "/encrypt", password="12345678", confirm="12345678").data
    assert post(c, "/decrypt", sealed, password="12345678").data == b"hi"

def test_short_password_rejected():
    r = post(app.test_client(), "/encrypt", password="1", confirm="1")
    assert "8 or more" in r.text

def test_invalid_file_rejected():
    r = post(app.test_client(), "/decrypt", password="12345678")
    assert "not a sealed envelope" in r.text

def test_missing_csrf_rejected():
    assert app.test_client().post("/encrypt").status_code == 400

def test_wax_seal_code_changes_with_the_file():
    c = app.test_client()
    seal = lambda: post(c, "/encrypt", password="12345678", confirm="12345678").data
    code = lambda blob: re.search(r"([0-9A-F]{4}-){3}[0-9A-F]{4}", post(c, "/inspect", blob).text).group()
    first = seal()
    assert code(first) == code(first) != code(seal())
