import io
import zipfile

import pytest
import requests

import database

KEY = "0123456789abcdef0123456789abcdef"
LINK = f"https://mb-api.abuse.ch/v2/files/exports/{KEY}/"


def make_hashes(start, count):
    return {f"{i:064x}" for i in range(start, start + count)}


class FakeResponse:
    def __init__(self, content=b"", status_code=200):
        self.content = content
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code))


@pytest.fixture(autouse=True)
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(database.CREDENTIAL_ENV, KEY)


def serve(monkeypatch, response):
    monkeypatch.setattr(database.requests, "get", lambda url, timeout: response)


def test_parse_credential():
    assert database.parse_credential(f" {KEY}\n") == (KEY, "recent.csv")
    assert database.parse_credential(LINK + "some_full.zip") == (KEY, "some_full.zip")
    for bad in ["", "short", f"https://evil.example/v2/files/exports/{KEY}/a.txt",
                LINK.replace("https", "http") + "a.txt", LINK + "../a.txt", LINK]:
        with pytest.raises(database.AuthKeyError):
            database.parse_credential(bad)


def test_free_list_merges_without_key(monkeypatch):
    serve(monkeypatch, FakeResponse("\n".join(make_hashes(0, 5)).encode()))
    database.download_database()
    monkeypatch.delenv(database.CREDENTIAL_ENV)
    monkeypatch.setattr(database, "FREE_LIST_FILE_SIZE", 1000)
    parts = {"aa": make_hashes(3, 1000), "ab": make_hashes(1003, 10), "ac": make_hashes(9000, 10)}
    monkeypatch.setattr(database.requests, "get", lambda url, timeout: FakeResponse(
        "\n".join(parts[url[-6:-4]]).encode()))
    assert database.download_database() == 1013
    assert database.load_database() == make_hashes(0, 1013)


def test_short_free_list_rejected(monkeypatch):
    monkeypatch.delenv(database.CREDENTIAL_ENV)
    serve(monkeypatch, FakeResponse("\n".join(make_hashes(0, 5)).encode()))
    with pytest.raises(ValueError, match="Integrity"):
        database.download_database()


@pytest.mark.skipif(database.sys.platform != "win32", reason="DPAPI is Windows-only")
def test_saved_key_is_encrypted(monkeypatch):
    monkeypatch.delenv(database.CREDENTIAL_ENV)
    database.save_credential(KEY)
    with open(database.CREDENTIAL_FILE, "rb") as f:
        assert KEY.encode() not in f.read()
    assert database.load_credential() == (KEY, "recent.csv")


def test_full_export_replaces_then_recent_merges(monkeypatch):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("full.txt", "# header\n" + "\n".join(make_hashes(0, 1500)))
    monkeypatch.setenv(database.CREDENTIAL_ENV, LINK + "full.zip")
    serve(monkeypatch, FakeResponse(buf.getvalue()))
    database.download_database()
    assert database.load_database() == make_hashes(0, 1500)

    monkeypatch.setenv(database.CREDENTIAL_ENV, KEY)
    other = "f" * 64
    rows = "\n".join(f'"2026-12-12", "{h}", "md5", "{other}.exe"' for h in make_hashes(1499, 3))
    serve(monkeypatch, FakeResponse(("# header\n" + rows).encode()))
    database.download_database()
    assert database.load_database() == make_hashes(0, 1502)


def test_failed_update_keeps_database(monkeypatch):
    serve(monkeypatch, FakeResponse("\n".join(make_hashes(0, 5)).encode()))
    database.download_database()
    for response, error in [(FakeResponse(status_code=401), database.AuthKeyError),
                            (FakeResponse(status_code=410), RuntimeError),
                            (FakeResponse(b"<html>"), ValueError)]:
        serve(monkeypatch, response)
        with pytest.raises(error):
            database.download_database()
        assert database.load_database() == make_hashes(0, 5)


def test_recent_not_merged_into_corrupt_database(monkeypatch):
    serve(monkeypatch, FakeResponse("\n".join(make_hashes(0, 5)).encode()))
    database.download_database()
    with open(database.DATABASE_FILE, "a") as f:
        f.write("a" * 64 + "\n")
    with pytest.raises(ValueError, match="checksum"):
        database.download_database()


def test_network_error_does_not_leak_key(monkeypatch):
    def fail(url, timeout):
        raise requests.ConnectionError(f"failed for {url}")
    monkeypatch.setattr(database.requests, "get", fail)
    with pytest.raises(RuntimeError) as error:
        database.download_database()
    assert KEY not in str(error.value)
