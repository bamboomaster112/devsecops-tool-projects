import subprocess

from app import cache_key


def test_cache_key_is_stable():
    assert cache_key("c-1") == cache_key("c-1")


def test_cli_starts():
    out = subprocess.run("python -c 'import app'", shell=True, capture_output=True)
    assert out.returncode == 0
