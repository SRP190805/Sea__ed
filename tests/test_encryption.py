import pytest
from encryption import parse
from encryption.encrypt import seal
from encryption.decrypt import unseal
PW = "correct horse"

@pytest.mark.parametrize("data", [b"", b"hello", bytes(range(256))*100])
def test_roundtrip(data):
    assert unseal(seal(data, "a.pdf", PW), PW)[:2] == ("a.pdf", data)

def test_wrong_password():
    with pytest.raises(ValueError):
        unseal(seal(b"x", "a", PW), "nope")

def test_label_is_readable_but_tamperproof():
    blob = seal(b"x", "a", PW, to="Priya")
    assert parse(blob)[2]["to"] == "Priya"
    with pytest.raises(ValueError):
        unseal(blob.replace(b"Priya", b"Rahul"), PW)

def test_output_differs_each_time():
    assert seal(b"x", "a", PW) != seal(b"x", "a", PW)
