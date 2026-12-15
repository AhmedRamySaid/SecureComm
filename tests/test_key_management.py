import pytest

from securecomm.security import key_management as kd
from securecomm.crypto import public_key as rsa


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(kd, "DB_FILE", tmp_path / "keys.json")


@pytest.fixture(scope="module")
def server():
    return rsa.generate_keypair()


@pytest.fixture(scope="module")
def sara():
    return rsa.generate_keypair()


def test_valid_key(server, sara):
    assert kd.register_key("sara", sara[1])
    key, sig = kd.get_key("sara", server[0])
    assert kd.verify_key("sara", key, sig, server[1])


def test_tampering_is_detected(server, sara):
    kd.register_key("sara", sara[1])
    key, sig = kd.get_key("sara", server[0])
    attacker_key = rsa.generate_keypair()[1]
    assert not kd.verify_key("sara", attacker_key, sig, server[1])
    assert not kd.verify_key("mallory", key, sig, server[1])


def test_cannot_overwrite(sara):
    assert kd.register_key("sara", sara[1])
    assert not kd.register_key("sara", sara[1])


def test_unknown_user(server):
    assert kd.get_key("nobody", server[0]) is None


def test_wrap_unwrap(sara):
    session_key = b"k" * 32
    assert rsa.unwrap_key(sara[0], rsa.wrap_key(sara[1], session_key)) == session_key


def test_create_session_key(sara):
    session_key, wrapped = rsa.create_session_key(sara[1])
    assert len(session_key) == 32
    assert rsa.unwrap_key(sara[0], wrapped) == session_key
    assert rsa.create_session_key(sara[1])[0] != session_key


def test_private_key_storage(tmp_path, sara):
    path = tmp_path / "sara.pem"
    rsa.save_private_key(sara[0], path, "correct-password")
    assert b"ENCRYPTED" in path.read_bytes()
    assert rsa.load_private_key(path, "correct-password") == sara[0]
    with pytest.raises(ValueError):
        rsa.load_private_key(path, "wrong-password")


def test_server_keys(tmp_path, monkeypatch):
    monkeypatch.setattr(kd, "KEYS_DIR", tmp_path / "keys")
    public = kd.generate_server_keys("server-password")
    assert (tmp_path / "keys" / "server_public.pem").read_bytes() == public
    with pytest.raises(FileExistsError):
        kd.generate_server_keys("server-password")