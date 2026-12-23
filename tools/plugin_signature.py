from __future__ import annotations

import base64
import binascii
import hashlib
import json
import pathlib
import re
import subprocess
import tempfile

PUBLIC_KEY_BYTES = 1952
SIGNATURE_BYTES = 3309
BUILD_PAYLOAD_PREFIX = "reeve-build-v2:"
FILE_PAYLOAD_PREFIX = "reeve-file-v2:"
SIGNATURE_MEMBER = "signature"
DECLARED_DIGEST_MEMBER = "manifestSha256"
BUILDS_MEMBER = "builds"
BUILD_NAME_MEMBERS = ("targetFramework", "runtimeIdentifier")
MAX_SAFE_INTEGER = 2**53 - 1
MAX_DEPTH = 64
OPENSSL_TIMEOUT_SECONDS = 30
INTEGER_RE = re.compile(r"0|-?[1-9][0-9]*")
ML_DSA_65_SPKI_PREFIX = bytes.fromhex("308207b2300b0609608648016503040312038207a100")
UNPAIRED_SURROGATE = (
    "the manifest holds a string with an unpaired UTF-16 surrogate; the signer must replace it with the "
    "character it stands for"
)
ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r"}


class SignatureError(Exception):
    pass


def _integer(lexeme: str) -> int:
    if INTEGER_RE.fullmatch(lexeme) is None or abs(int(lexeme)) > MAX_SAFE_INTEGER:
        raise SignatureError(
            f"the number {lexeme} is not an integer within ±{MAX_SAFE_INTEGER} written without a fraction or an "
            "exponent; the signer must write it as such an integer, or as a string"
        )
    return int(lexeme)


def _number(lexeme: str):
    raise SignatureError(
        f"the number {lexeme} is not an integer within ±{MAX_SAFE_INTEGER} written without a fraction or an "
        "exponent; the signer must write it as such an integer, or as a string"
    )


def _constant(name: str):
    raise SignatureError(f"the manifest is not valid JSON: {name} is not a JSON value")


def _members(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise SignatureError(f"the manifest declares the member {name!r} twice")
        result[name] = value
    return result


def _check_text(text: str) -> None:
    if any("\ud800" <= c <= "\udfff" for c in text):
        raise SignatureError(UNPAIRED_SURROGATE)


def _check_document(value, depth: int) -> None:
    if isinstance(value, dict):
        if depth > MAX_DEPTH:
            raise SignatureError(f"the manifest is nested deeper than {MAX_DEPTH} levels")
        for name, item in value.items():
            _check_text(name)
            _check_document(item, depth + 1)
    elif isinstance(value, list):
        if depth > MAX_DEPTH:
            raise SignatureError(f"the manifest is nested deeper than {MAX_DEPTH} levels")
        for item in value:
            _check_document(item, depth + 1)
    elif isinstance(value, str):
        _check_text(value)


def _parse(manifest_text: str):
    try:
        document = json.loads(
            manifest_text,
            object_pairs_hook=_members,
            parse_int=_integer,
            parse_float=_number,
            parse_constant=_constant,
        )
    except RecursionError:
        raise SignatureError("the manifest is nested too deeply") from None
    except ValueError as e:
        if isinstance(e, SignatureError):
            raise
        raise SignatureError(f"the manifest is not valid JSON: {e}") from None
    _check_document(document, 1)
    if not isinstance(document, dict):
        raise SignatureError("the manifest must be a JSON object")
    return document


def _string(value: str) -> str:
    return '"' + "".join(ESCAPES.get(c) or (f"\\u{ord(c):04x}" if c < " " else c) for c in value) + '"'


def _write(value) -> str:
    if isinstance(value, dict):
        return _object(value, ())
    if isinstance(value, list):
        return "[" + ",".join(_write(item) for item in value) + "]"
    if isinstance(value, str):
        return _string(value)
    if value is True:
        return "true"
    if value is False:
        return "false"
    if value is None:
        return "null"
    return str(value)


def _object(members: dict, omitted: tuple[str, ...], replace: dict | None = None) -> str:
    replace = replace or {}
    parts = []
    for name in sorted(members, key=lambda n: n.encode("utf-16-be", "surrogatepass")):
        if name in omitted:
            continue
        text = replace[name] if name in replace else _write(members[name])
        parts.append(_string(name) + ":" + text)
    return "{" + ",".join(parts) + "}"


def canonicalize(manifest_text: str, build_name: str | None = None) -> bytes:
    document = _parse(manifest_text)
    omitted = (SIGNATURE_MEMBER, DECLARED_DIGEST_MEMBER)
    replace = None
    if build_name is not None:
        builds = document.get(BUILDS_MEMBER)
        matches = [
            build for build in builds
            if isinstance(build, dict) and any(build.get(member) == build_name for member in BUILD_NAME_MEMBERS)
        ] if isinstance(builds, list) else []
        if BUILDS_MEMBER not in document:
            raise SignatureError(f"the manifest holds no 'builds' to take the digest of the build {build_name!r} from")
        if len(matches) != 1:
            raise SignatureError(
                f"the manifest must hold exactly one build named {build_name!r}, "
                f"and holds {len(matches)}"
            )
        replace = {BUILDS_MEMBER: "[" + _object(matches[0], omitted) + "]"}
    return _object(document, omitted, replace).encode("utf-8")


def manifest_digest(manifest_text: str, build_name: str | None = None) -> str:
    return hashlib.sha256(canonicalize(manifest_text, build_name)).hexdigest()


def build_payload(build_digest: str, manifest_digest_hex: str) -> bytes:
    return f"{BUILD_PAYLOAD_PREFIX}{build_digest}:{manifest_digest_hex}".encode("ascii")


def file_payload(sha256_hex: str, manifest_digest_hex: str) -> bytes:
    return f"{FILE_PAYLOAD_PREFIX}{sha256_hex}:{manifest_digest_hex}".encode("ascii")


def _decode(text, expected: int, what: str) -> bytes:
    if not isinstance(text, str) or not text or any(c.isspace() for c in text):
        raise SignatureError(f"{what} is empty or contains whitespace")
    try:
        decoded = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise SignatureError(f"{what} is not valid base64") from None
    if len(decoded) != expected:
        raise SignatureError(f"{what} decodes to {len(decoded)} bytes, expected {expected}")
    return decoded


def check_public_key(public_key_base64: str) -> None:
    _decode(public_key_base64, PUBLIC_KEY_BYTES, "the public key")


def verify(public_key_base64: str, payload: bytes, signature_base64: str) -> bool:
    public_key = _decode(public_key_base64, PUBLIC_KEY_BYTES, "the public key")
    signature = _decode(signature_base64, SIGNATURE_BYTES, "the signature")
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        (root / "key.der").write_bytes(ML_DSA_65_SPKI_PREFIX + public_key)
        (root / "payload").write_bytes(payload)
        (root / "signature").write_bytes(signature)
        try:
            result = subprocess.run(
                [
                    "openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", str(root / "key.der"),
                    "-rawin", "-in", str(root / "payload"), "-sigfile", str(root / "signature"),
                ],
                capture_output=True, text=True, errors="replace", timeout=OPENSSL_TIMEOUT_SECONDS, check=False,
            )
        except (OSError, subprocess.SubprocessError) as e:
            raise SignatureError(f"openssl 3.5 or newer is required to verify ML-DSA-65 signatures: {e}") from e
    if result.returncode == 0 and "Signature Verified Successfully" in result.stdout:
        return True
    if result.returncode == 1 and "Signature Verification Failure" in result.stdout:
        return False
    raise SignatureError(
        "openssl 3.5 or newer is required to verify ML-DSA-65 signatures, or the public key is not an ML-DSA-65 key: "
        + (result.stderr.strip() or result.stdout.strip())
    )
