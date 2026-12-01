#!/usr/bin/env python3
from __future__ import annotations

import base64
import binascii
import hashlib
import http.client
import io
import json
import re
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import build_index as bi

REGULAR_FILE_TYPES = (tarfile.REGTYPE, tarfile.AREGTYPE)
INT32_MAX = 2**31 - 1
BLOB_CAP_BYTES = 64 * 1024 * 1024
MAX_REDIRECTS = 4
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
HEX_RE = re.compile(r"[0-9a-f]{64}")
DLL_NAME_RE = re.compile(r"[A-Za-z0-9._-]+\.dll")
SIGNATURE_BYTES = 64
BUILD_PAYLOAD_PREFIX = "reeve-build-v1:"
HOST_WRITTEN_TOP_LEVEL_FILES = frozenset({"reeve-plugin.json", ".artifact-sha256"})
REEVE_LAYER_PREFIX = "application/vnd.reeve."
OFFICIAL_PUBLIC_KEY = "cBRVRW8USjsP1GEff8x7fynepDJlyamt4Y05VY2//I8="
OFFICIAL_SIGNED_BY = "reeve"
FRAMEWORK_RE = re.compile(r"net([1-9][0-9]{0,2})\.0")
SEMVER_RE = re.compile(r"[vV]?[0-9]+(\.[0-9]+){0,2}(-[^+]*)?(\+.*)?")
TOP_LEVEL_BUILD_FIELDS = frozenset({"sha256", "signature", "minbackendversion", "compatibility"})
BUILD_FIELDS = frozenset({"targetFramework", "sha256", "signature", "minBackendVersion"})


class VerifyError(Exception):
    pass


class _KeepRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_KeepRedirects)


def blob_transport(url: str, headers: dict) -> bi.Response:
    request = urllib.request.Request(url, headers={"User-Agent": bi.USER_AGENT, **headers}, method="GET")
    try:
        with _OPENER.open(request, timeout=bi.TIMEOUT_SECONDS) as resp:
            body = resp.read(BLOB_CAP_BYTES + 1)
            return bi.Response(resp.status, {k.lower(): v for k, v in resp.headers.items()}, body)
    except urllib.error.HTTPError as e:
        return bi.Response(e.code, {k.lower(): v for k, v in e.headers.items()}, b"")
    except urllib.error.URLError as e:
        raise VerifyError(f"{url}: {e.reason}") from e
    except (OSError, ValueError, http.client.HTTPException) as e:
        raise VerifyError(f"{url}: {e}") from e


def _origin(url: str) -> tuple[str | None, int | None]:
    parts = urllib.parse.urlsplit(url)
    try:
        return parts.hostname, parts.port or 443
    except ValueError:
        return None, None


def fetch_blob(url: str) -> bytes:
    response = blob_transport(url, {})
    if response.status == 401:
        try:
            token = bi._bearer_token(url, response.headers.get("www-authenticate", ""))
        except bi.BuildError as e:
            raise VerifyError(str(e)) from e
        headers = {"Authorization": f"Bearer {token}"}
        response = blob_transport(url, headers)
    else:
        headers = {}
    hops = 0
    while response.status in REDIRECT_STATUSES:
        hops += 1
        location = response.headers.get("location")
        if hops > MAX_REDIRECTS or not location:
            raise VerifyError(f"{url}: too many redirects or no Location")
        url = urllib.parse.urljoin(url, location)
        if urllib.parse.urlsplit(url).scheme != "https":
            raise VerifyError(f"redirect to non-https URL {url} refused")
        if _origin(url) != (bi.REGISTRY_HOST, 443):
            headers = {}
        response = blob_transport(url, headers)
    if response.status != 200:
        raise VerifyError(f"{url}: HTTP {response.status}")
    if len(response.body) > BLOB_CAP_BYTES:
        raise VerifyError(f"{url}: blob larger than {BLOB_CAP_BYTES} bytes")
    return response.body


def _object(value, label: str) -> dict:
    if not isinstance(value, dict):
        raise VerifyError(f"{label} is not an object")
    return value


def _string(value, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise VerifyError(f"{label} is not a non-empty string")
    return value


def _refuse_duplicate_keys(pairs):
    result = {}
    seen = set()
    for key, value in pairs:
        folded = key.lower()
        if folded in seen:
            raise ValueError(f"duplicate key {key!r}")
        seen.add(folded)
        result[key] = value
    return result


def _load_json(body: bytes, label: str):
    try:
        return json.loads(body, object_pairs_hook=_refuse_duplicate_keys)
    except RecursionError:
        raise VerifyError(f"{label} is nested too deeply") from None
    except ValueError as e:
        raise VerifyError(f"{label} is not JSON: {e}") from None


def fetch_descriptor_blob(path: str, descriptor, label: str) -> bytes:
    digest = _string(_object(descriptor, label).get("digest"), f"{label} digest")
    if not DIGEST_RE.fullmatch(digest):
        raise VerifyError(f"{label} digest {digest!r} is not sha256:<64 hex>")
    body = fetch_blob(f"https://{bi.REGISTRY_HOST}/v2/{path}/blobs/{digest}")
    if "sha256:" + hashlib.sha256(body).hexdigest() != digest:
        raise VerifyError(f"{label} blob does not match its digest {digest}")
    return body


def _check_member_name(name: str, is_directory: bool) -> None:
    path = name[:-1] if is_directory and name.endswith("/") else name
    if "\\" in path or any(segment in ("", ".", "..") for segment in path.split("/")):
        raise VerifyError(f"layer member name {name!r} is not a clean relative path")


def tar_files(layer: bytes) -> dict[str, bytes | None]:
    files: dict[str, bytes | None] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(layer), mode="r:") as archive:
            for member in archive:
                _check_member_name(member.name, member.isdir())
                if member.name in files:
                    raise VerifyError(f"layer has two members named {member.name!r}")
                files[member.name] = archive.extractfile(member).read() if member.type in REGULAR_FILE_TYPES else None
    except (tarfile.TarError, OSError, EOFError) as e:
        raise VerifyError(f"layer is not a readable tar archive: {e}") from e
    return files


def _regular_member(files: dict, name: str) -> bytes:
    if name not in files:
        raise VerifyError(f"layer has no member {name!r}")
    if files[name] is None:
        raise VerifyError(f"layer member {name!r} is not a regular file")
    return files[name]


def select_layer(manifest: dict) -> dict:
    layers = manifest.get("layers")
    if not isinstance(layers, list) or len(layers) != 1:
        raise VerifyError("manifest must have exactly one layer")
    layer = _object(layers[0], "layer")
    media_type = layer.get("mediaType")
    if not isinstance(media_type, str) or not media_type.lower().startswith(REEVE_LAYER_PREFIX):
        raise VerifyError(f"layer mediaType {media_type!r} does not start with {REEVE_LAYER_PREFIX}")
    return layer


def official_key() -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(OFFICIAL_PUBLIC_KEY, validate=True))


def _normalise_hash(value, label: str) -> str:
    text = _string(value, label).strip().lower()
    return text[len("sha256:"):] if text.startswith("sha256:") else text


def build_files(files: dict, prefix: str) -> dict[str, bytes]:
    selected = {}
    for name, content in files.items():
        if content is None or not name.startswith(prefix):
            continue
        relative = name[len(prefix):]
        if "\n" in relative or "\r" in relative:
            raise VerifyError(f"layer member name {name!r} cannot be listed unambiguously")
        if "/" not in relative and relative in HOST_WRITTEN_TOP_LEVEL_FILES:
            continue
        selected[relative] = content
    return selected


def build_digest(build: dict[str, bytes]) -> str:
    lines = sorted((relative.encode("utf-8"), hashlib.sha256(content).hexdigest()) for relative, content in build.items())
    listing = b"".join(f"{digest}  ".encode() + relative + b"\n" for relative, digest in lines)
    return hashlib.sha256(listing).hexdigest()


def verify_build(build, files: dict, dll_name: str, key: Ed25519PublicKey, label: str, listed: bool) -> None:
    build = _object(build, label)
    if listed:
        framework = _string(build.get("targetFramework"), f"{label} targetFramework")
        member = f"{framework}/{dll_name}"
        prefix = f"{framework}/"
    else:
        member = dll_name
        prefix = ""
    dll = _regular_member(files, member)
    expected = _normalise_hash(build.get("sha256"), f"{label} sha256")
    if not HEX_RE.fullmatch(expected):
        raise VerifyError(f"{label}: sha256 is not 64 hex digits")
    actual = hashlib.sha256(dll).hexdigest()
    if actual != expected:
        raise VerifyError(f"{label}: sha256 of {member} is {actual}, config says {expected}")
    signature_text = build.get("signature")
    if not isinstance(signature_text, str) or not signature_text:
        raise VerifyError(f"{label}: unsigned build")
    try:
        signature = base64.b64decode(signature_text, validate=True)
    except (binascii.Error, ValueError):
        raise VerifyError(f"{label}: signature is not base64") from None
    if len(signature) != SIGNATURE_BYTES:
        raise VerifyError(f"{label}: signature is {len(signature)} bytes, expected {SIGNATURE_BYTES}")
    contents = build_files(files, prefix)
    payloads = [(BUILD_PAYLOAD_PREFIX + build_digest(contents)).encode("utf-8")]
    if list(contents) == [dll_name]:
        payloads.append(actual.encode("utf-8"))
    for payload in payloads:
        try:
            key.verify(signature, payload)
            return
        except InvalidSignature:
            continue
    raise VerifyError(f"{label}: signature does not verify with the publisher key")


def _semver_ok(value: str) -> bool:
    text = value.strip()
    if not text or SEMVER_RE.fullmatch(text) is None:
        return False
    core = text.lstrip("vV").split("+", 1)[0].split("-", 1)[0]
    return all(int(part) <= INT32_MAX for part in core.split("."))


def _get_ignoring_case(mapping: dict, name: str):
    return next((value for key, value in mapping.items() if key.lower() == name.lower()), None)


def check_flat_floors(config: dict) -> None:
    floor = _get_ignoring_case(config, "minBackendVersion")
    if isinstance(floor, str) and floor.strip() and not _semver_ok(floor):
        raise VerifyError(f"config minBackendVersion {floor!r} is not a version")
    compatibility = _get_ignoring_case(config, "compatibility")
    if isinstance(compatibility, dict):
        app = _get_ignoring_case(compatibility, "minAppVersion")
        if isinstance(app, str) and app.strip() and not _semver_ok(app):
            raise VerifyError(f"config compatibility.minAppVersion {app!r} is not a version")


def check_build_list(config: dict, builds) -> None:
    loader = config.get("loader")
    if isinstance(loader, str) and loader.strip().lower() == "wasm":
        raise VerifyError("builds is not allowed on a WebAssembly manifest")
    for field in config:
        if field.lower() in TOP_LEVEL_BUILD_FIELDS:
            raise VerifyError(f"builds cannot be declared beside the top-level {field!r}")
    if not isinstance(builds, list) or not builds:
        raise VerifyError("config builds is not a non-empty array")
    frameworks: set[str] = set()
    for position, build in enumerate(builds):
        label = f"builds[{position}]"
        build = _object(build, label)
        for field in build:
            if field not in BUILD_FIELDS:
                raise VerifyError(f"{label} declares the unknown field {field!r}")
        framework = _string(build.get("targetFramework"), f"{label} targetFramework")
        if not FRAMEWORK_RE.fullmatch(framework):
            raise VerifyError(f"{label} targetFramework {framework!r} is not of the form netN.0 with N below 1000")
        if framework in frameworks:
            raise VerifyError(f"two builds declare targetFramework {framework!r}")
        frameworks.add(framework)
        floor = build.get("minBackendVersion")
        if floor is not None and (not isinstance(floor, str) or not _semver_ok(floor)):
            raise VerifyError(f"{label} minBackendVersion {floor!r} is not a version")


def verify_plugin_config(config: dict, entry: dict, files: dict, key: Ed25519PublicKey) -> None:
    if config.get("version") != entry["version"]:
        raise VerifyError(f"config version {config.get('version')!r} differs from entry version {entry['version']!r}")
    dll_name = config.get("dllAssetName")
    if not isinstance(dll_name, str) or not DLL_NAME_RE.fullmatch(dll_name):
        raise VerifyError(f"config dllAssetName {dll_name!r} is not a plain .dll file name")
    if "signedBy" in config:
        signed_by = config["signedBy"]
        if not isinstance(signed_by, str) or signed_by.strip() != OFFICIAL_SIGNED_BY:
            raise VerifyError(f"config signedBy {signed_by!r} differs from the publisher signedBy {OFFICIAL_SIGNED_BY!r}")
    if "builds" in config:
        builds = config["builds"]
        check_build_list(config, builds)
        for position, build in enumerate(builds):
            verify_build(build, files, dll_name, key, f"builds[{position}]", True)
    else:
        check_flat_floors(config)
        verify_build(config, files, dll_name, key, "config", False)


def verify_widget_config(config: dict, entry: dict, files: dict) -> None:
    if config.get("id") != entry["id"]:
        raise VerifyError(f"config id {config.get('id')!r} differs from entry id {entry['id']!r}")
    if config.get("version") != entry["version"]:
        raise VerifyError(f"config version {config.get('version')!r} differs from entry version {entry['version']!r}")
    bundle = config.get("bundleFiles")
    if not isinstance(bundle, list) or not bundle:
        raise VerifyError("config bundleFiles is not a non-empty array")
    for name in [config.get("manifestFile"), *bundle]:
        _regular_member(files, _string(name, "config file name"))


def verify_oci(entry: dict, key: Ed25519PublicKey) -> None:
    ref = _string(entry.get("ref"), "ref")
    repository, _, tag = ref.rpartition(":")
    if not bi.SOURCE_REPOSITORY_RE.fullmatch(repository):
        raise VerifyError(f"ref {ref!r} is not ghcr.io/<path>:<version>")
    version = _string(entry.get("version"), "version")
    if tag != version:
        raise VerifyError(f"ref tag {tag!r} differs from version {version!r}")
    digest = _string(entry.get("digest"), "digest")
    path = repository[len(bi.REGISTRY_HOST) + 1:]
    url = f"https://{bi.REGISTRY_HOST}/v2/{path}/manifests/{tag}"
    try:
        body = bi.registry_get(url, bi.MANIFEST_ACCEPT).body
    except bi.BuildError as e:
        raise VerifyError(str(e)) from e
    actual = "sha256:" + hashlib.sha256(body).hexdigest()
    if actual != digest:
        raise VerifyError(f"manifest digest is {actual}, index says {digest}")
    manifest = _object(_load_json(body, "manifest"), "manifest")
    config = _object(_load_json(fetch_descriptor_blob(path, manifest.get("config"), "config"), "config"), "config")
    layer = fetch_descriptor_blob(path, select_layer(manifest), "layer")
    files = tar_files(layer)
    if entry["type"] == "plugin":
        verify_plugin_config(config, entry, files, key)
    else:
        verify_widget_config(config, entry, files)


def _raw_get(url: str) -> bytes:
    try:
        return bi._ok(url, bi.http_get(url)).body
    except bi.BuildError as e:
        raise VerifyError(str(e)) from e


def verify_blueprint(entry: dict, catalogues: dict) -> None:
    repo = _string(entry.get("repo"), "repo")
    match = bi.BLUEPRINT_REPO_RE.match(repo)
    ref = _string(entry.get("ref"), "ref")
    if not match or not bi._valid_ref(ref):
        raise VerifyError(f"repo {repo!r} or ref {ref!r} is not a GitHub repository and branch")
    owner, name = match.groups()
    base = f"https://raw.githubusercontent.com/{owner}/{name}/{ref}/"
    if (repo, ref) not in catalogues:
        url = base + "reeve-blueprints.json"
        catalogues[(repo, ref)] = _object(_load_json(_raw_get(url), url), url)
    blueprints = catalogues[(repo, ref)].get("blueprints")
    item = next((b for b in blueprints if isinstance(b, dict) and b.get("id") == entry["id"]), None) \
        if isinstance(blueprints, list) else None
    if item is None:
        raise VerifyError("not listed in reeve-blueprints.json")
    if item.get("version") != entry.get("version"):
        raise VerifyError(f"catalogue version {item.get('version')!r} differs from entry version {entry.get('version')!r}")
    if item.get("checksum") != entry.get("digest"):
        raise VerifyError(f"catalogue checksum {item.get('checksum')!r} differs from entry digest {entry.get('digest')!r}")
    file = _string(item.get("file"), "catalogue file")
    if file.startswith("/") or ".." in file.split("/"):
        raise VerifyError(f"catalogue file {file!r} is not a relative path")
    actual = "sha256:" + hashlib.sha256(_raw_get(base + urllib.parse.quote(file))).hexdigest()
    if actual != item["checksum"]:
        raise VerifyError(f"file {file!r} hashes to {actual}, catalogue says {item['checksum']}")


def verify_entry(entry, key: Ed25519PublicKey, catalogues: dict) -> None:
    entry = _object(entry, "entry")
    _string(entry.get("id"), "id")
    kind, source = _string(entry.get("type"), "type"), entry.get("source")
    if kind in ("plugin", "widget") and source == "oci":
        verify_oci(entry, key)
    elif kind == "blueprint" and source == "raw":
        verify_blueprint(entry, catalogues)
    else:
        raise VerifyError(f"unsupported type {kind!r} with source {source!r}")


def publisher_mismatch(index: dict, sources: dict) -> str | None:
    def pair(document):
        block = document.get("publisher")
        block = block if isinstance(block, dict) else {}
        return tuple(v.strip() if isinstance(v, str) else v for v in (block.get("publicKeyEd25519"), block.get("signedBy")))

    if pair(index) != pair(sources):
        return "publisher in index.json differs from publisher in sources.json"
    return None


def official_publisher_mismatch(sources: dict) -> str | None:
    block = sources.get("publisher")
    block = block if isinstance(block, dict) else {}
    found = tuple(v.strip() if isinstance(v, str) else v for v in (block.get("publicKeyEd25519"), block.get("signedBy")))
    if found != (OFFICIAL_PUBLIC_KEY, OFFICIAL_SIGNED_BY):
        return "publisher in sources.json is not the official Reeve key signed by 'reeve'"
    return None


def verify(index, sources) -> list[str]:
    if not isinstance(index, dict) or not isinstance(sources, dict):
        return ["index.json and sources.json must be objects"]
    mismatch = official_publisher_mismatch(sources) or publisher_mismatch(index, sources)
    if mismatch:
        return [mismatch]
    entries = index.get("entries")
    if not isinstance(entries, list):
        return ["index.json 'entries' must be an array"]
    key = official_key()
    catalogues: dict = {}
    errors = []
    for entry in entries:
        label = f"{entry.get('type')} {entry.get('id')}" if isinstance(entry, dict) else "entry"
        try:
            verify_entry(entry, key, catalogues)
        except VerifyError as e:
            errors.append(f"{label}: {e}")
        except Exception as e:
            errors.append(f"{label}: unexpected {type(e).__name__}: {e}")
    return errors


def main() -> None:
    try:
        index = json.loads(bi.INDEX_PATH.read_text(encoding="utf-8"))
        sources = json.loads(bi.SOURCES_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
    errors = verify(index, sources)
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    if errors:
        sys.exit(1)
    print(f"Verified {len(index['entries'])} entries", file=sys.stderr)


if __name__ == "__main__":
    main()
