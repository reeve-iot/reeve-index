import base64
import pathlib
import subprocess

import pytest


class Signer:
    def __init__(self, directory: pathlib.Path):
        self.key = directory / "key.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-out", str(self.key)], check=True, capture_output=True)
        der = subprocess.run(
            ["openssl", "pkey", "-in", str(self.key), "-pubout", "-outform", "DER"], check=True, capture_output=True
        ).stdout
        self.public_b64 = base64.b64encode(der[-1952:]).decode()
        self.directory = directory

    def sign(self, payload: bytes) -> str:
        source = self.directory / "payload"
        source.write_bytes(payload)
        signature = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(self.key), "-rawin", "-in", str(source)],
            check=True, capture_output=True,
        ).stdout
        return base64.b64encode(signature).decode()


@pytest.fixture(scope="session")
def signer(tmp_path_factory):
    return Signer(tmp_path_factory.mktemp("signer"))


@pytest.fixture(scope="session")
def other_signer(tmp_path_factory):
    return Signer(tmp_path_factory.mktemp("other-signer"))
