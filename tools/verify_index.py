#!/usr/bin/env python3
from __future__ import annotations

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
from typing import NamedTuple

import build_index as bi
import plugin_signature as ps

REGULAR_FILE_TYPES = (tarfile.REGTYPE, tarfile.AREGTYPE)
INT32_MAX = 2**31 - 1
BLOB_CAP_BYTES = 64 * 1024 * 1024
MAX_REDIRECTS = 4
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
HEX_RE = re.compile(r"[0-9a-f]{64}")
HOST_WRITTEN_TOP_LEVEL_FILES = frozenset({"reeve-plugin.json", ".artifact-sha256"})
REEVE_LAYER_PREFIX = "application/vnd.reeve."
OFFICIAL_PUBLIC_KEY = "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"
OFFICIAL_SIGNED_BY = "reeve"
SEMVER_RE = re.compile(r"[vV]?[0-9]+(\.[0-9]+){0,2}(-[^+]*)?(\+.*)?")
TOP_LEVEL_BUILD_FIELDS = frozenset({"sha256", "signature", "minsdkversion", "minbackendversion", "compatibility"})
BUILD_FIELDS = frozenset({"sha256", "signature", "manifestSha256", "minSdkVersion"})
BACKEND_FLOOR_REFUSAL = (
    "{label} declares 'minBackendVersion', the floor of a release built before Reeve SDK 1.4.0, which the current "
    "Reeve refuses; publish a release built with Reeve SDK 1.4.0 or later, which declares 'minSdkVersion'"
)


class PluginKind(NamedTuple):
    entry_member: str
    entry_re: re.Pattern
    entry_rule: str
    name_member: str
    name_re: re.Pattern
    name_rule: str


DOTNET = PluginKind(
    "dllAssetName", re.compile(r"[A-Za-z0-9._-]+\.dll"), "a plain .dll file name",
    "targetFramework", re.compile(r"net([1-9][0-9]{0,2})\.0"), "of the form netN.0 with N below 1000",
)
NATIVE = PluginKind(
    "executable", re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*"), "a plain file name without a leading dot",
    "runtimeIdentifier", re.compile(r"linux-(x64|arm64)"), "linux-x64 or linux-arm64",
)
NATIVE_DESCRIPTION_FILE = "reeve-native.json"
PYTHON_VERSION_RE = re.compile(r"3\.(0|[1-9][0-9]{0,2})")
MAX_PYTHON_VERSIONS = 8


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


def tar_files(layer: bytes, refuse_links: bool = False) -> dict[str, bytes | None]:
    files: dict[str, bytes | None] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(layer), mode="r:") as archive:
            for member in archive:
                _check_member_name(member.name, member.isdir())
                if refuse_links and (member.issym() or member.islnk()):
                    raise VerifyError(f"layer member {member.name!r} is a link; a build is regular files only")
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


def official_key() -> str:
    try:
        ps.check_public_key(OFFICIAL_PUBLIC_KEY)
    except ps.SignatureError as e:
        raise VerifyError(f"official public key: {e}") from e
    return OFFICIAL_PUBLIC_KEY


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


def _signature_text(build: dict, label: str) -> str:
    signature = build.get("signature")
    if not isinstance(signature, str) or not signature:
        raise VerifyError(f"{label}: unsigned build")
    return signature


def _check_signature(key: str, payload: bytes, signature: str, declared, actual_manifest_digest: str, label: str) -> None:
    try:
        verified = ps.verify(key, payload, signature)
    except ps.SignatureError as e:
        raise VerifyError(f"{label}: {e}") from e
    if verified:
        return
    if isinstance(declared, str) and declared != actual_manifest_digest:
        raise VerifyError(f"{label}: the manifest was changed after it was signed: its digest differs from the one the signer declared")
    raise VerifyError(f"{label}: signature does not verify with the publisher key")


def check_native_description(files: dict, prefix: str, config: dict) -> None:
    name = prefix + NATIVE_DESCRIPTION_FILE
    description = _object(_load_json(_regular_member(files, name), name), name)
    for member in ("executable", "version"):
        if description.get(member) != config[member]:
            raise VerifyError(f"{name} {member} {description.get(member)!r} differs from config {member} {config[member]!r}")
    if python_requirement(description, name) != python_requirement(config, "config"):
        raise VerifyError(f"{name} python {description.get('python')!r} differs from config python {config.get('python')!r}")


def python_requirement(owner: dict, label: str) -> dict | None:
    if "python" not in owner:
        return None
    python = _object(owner["python"], f"{label} python")
    requirement = {member: python[member] for member in ("versions", "minimum") if member in python}
    if len(requirement) != 1:
        raise VerifyError(f"{label} python must have exactly one of 'versions' and 'minimum'")
    versions = requirement.get("versions", [requirement.get("minimum")])
    if not isinstance(versions, list) or not 1 <= len(versions) <= MAX_PYTHON_VERSIONS:
        raise VerifyError(f"{label} python versions must list one to {MAX_PYTHON_VERSIONS} versions")
    for version in versions:
        if not isinstance(version, str) or not PYTHON_VERSION_RE.fullmatch(version):
            raise VerifyError(f"{label} python has {version!r}, which is not a version of the form 3.N")
    minors = [int(version.removeprefix("3.")) for version in versions]
    if minors != sorted(set(minors)):
        raise VerifyError(f"{label} python versions must be in ascending order with each version once")
    return requirement


def verify_build(build: dict, files: dict, kind: PluginKind, config: dict, key: str, label: str, manifest_text: str) -> None:
    listed = "builds" in config
    entry_name = config[kind.entry_member]
    build_name = build[kind.name_member] if listed else None
    prefix = f"{build_name}/" if listed else ""
    member = prefix + entry_name
    entry_file = _regular_member(files, member)
    expected = _normalise_hash(build.get("sha256"), f"{label} sha256")
    if not HEX_RE.fullmatch(expected):
        raise VerifyError(f"{label}: sha256 is not 64 hex digits")
    actual = hashlib.sha256(entry_file).hexdigest()
    if actual != expected:
        raise VerifyError(f"{label}: sha256 of {member} is {actual}, config says {expected}")
    signature = _signature_text(build, label)
    contents = build_files(files, prefix)
    if not listed and list(contents) != [entry_name]:
        raise VerifyError(
            f"{label}: a config without builds signs its single file only, but the layer holds other files; "
            "publish the plugin with builds"
        )
    if kind is NATIVE:
        check_native_description(files, prefix, config)
    elif NATIVE_DESCRIPTION_FILE in contents:
        raise VerifyError(f"{label}: a .NET build holds {NATIVE_DESCRIPTION_FILE}, which marks a native build")
    try:
        manifest_digest = ps.manifest_digest(manifest_text, build_name)
    except ps.SignatureError as e:
        raise VerifyError(f"{label}: {e}") from e
    payload = ps.build_payload(build_digest(contents), manifest_digest) if listed else ps.file_payload(actual, manifest_digest)
    _check_signature(key, payload, signature, build.get("manifestSha256"), manifest_digest, label)


def _semver_ok(value: str) -> bool:
    text = value.strip()
    if not text or SEMVER_RE.fullmatch(text) is None:
        return False
    core = text.lstrip("vV").split("+", 1)[0].split("-", 1)[0]
    return all(int(part) <= INT32_MAX for part in core.split("."))


def _get_ignoring_case(mapping: dict, name: str):
    return next((value for key, value in mapping.items() if key.lower() == name.lower()), None)


def _has_ignoring_case(mapping: dict, name: str) -> bool:
    return any(key.lower() == name.lower() for key in mapping)


def _check_sdk_floor(floor, label: str) -> None:
    if floor is None:
        raise VerifyError(
            f"{label} declares no 'minSdkVersion', so the release was built before Reeve SDK 1.4.0, which the "
            "current Reeve refuses"
        )
    if not isinstance(floor, str) or not _semver_ok(floor):
        raise VerifyError(f"{label} minSdkVersion {floor!r} is not a version")


def check_flat_floors(config: dict) -> None:
    if _has_ignoring_case(config, "minBackendVersion"):
        raise VerifyError(BACKEND_FLOOR_REFUSAL.format(label="config"))
    if _has_ignoring_case(config, "compatibility"):
        raise VerifyError("config declares a 'compatibility' block; a plugin carries no application version range")
    _check_sdk_floor(config.get("minSdkVersion"), "config")


def check_build_list(config: dict, builds, kind: PluginKind) -> None:
    other = DOTNET if kind is NATIVE else NATIVE
    loader = config.get("loader")
    if isinstance(loader, str) and loader.strip().lower() == "wasm":
        raise VerifyError("builds is not allowed on a WebAssembly manifest")
    for field in config:
        if field.lower() == "minbackendversion":
            raise VerifyError(BACKEND_FLOOR_REFUSAL.format(label="config"))
        if field.lower() in TOP_LEVEL_BUILD_FIELDS:
            raise VerifyError(f"builds cannot be declared beside the top-level {field!r}")
    if not isinstance(builds, list) or not builds:
        raise VerifyError("config builds is not a non-empty array")
    names: set[str] = set()
    for position, build in enumerate(builds):
        label = f"builds[{position}]"
        build = _object(build, label)
        if "minBackendVersion" in build:
            raise VerifyError(BACKEND_FLOOR_REFUSAL.format(label=label))
        if other.name_member in build:
            raise VerifyError(
                f"{label} declares {other.name_member!r}, which belongs to a manifest with {other.entry_member!r}; "
                f"beside {kind.entry_member!r} a build declares {kind.name_member!r}"
            )
        for field in build:
            if field != kind.name_member and field not in BUILD_FIELDS:
                raise VerifyError(f"{label} declares the unknown field {field!r}")
        name = _string(build.get(kind.name_member), f"{label} {kind.name_member}")
        if not kind.name_re.fullmatch(name):
            raise VerifyError(f"{label} {kind.name_member} {name!r} is not {kind.name_rule}")
        if name in names:
            raise VerifyError(f"two builds declare {kind.name_member} {name!r}")
        names.add(name)
        declared = build.get("manifestSha256")
        if declared is not None and (not isinstance(declared, str) or not HEX_RE.fullmatch(declared)):
            raise VerifyError(f"{label} manifestSha256 is not 64 lower-case hex digits")
        _check_sdk_floor(build.get("minSdkVersion"), label)


def plugin_kind(config: dict) -> PluginKind:
    declared = [kind for kind in (DOTNET, NATIVE) if kind.entry_member in config]
    if len(declared) != 1:
        raise VerifyError(
            f"config must declare exactly one of {DOTNET.entry_member!r} and {NATIVE.entry_member!r}, "
            f"and declares {'both' if declared else 'neither'}"
        )
    kind = declared[0]
    entry_name = config[kind.entry_member]
    if not isinstance(entry_name, str) or not kind.entry_re.fullmatch(entry_name):
        raise VerifyError(f"config {kind.entry_member} {entry_name!r} is not {kind.entry_rule}")
    if kind is NATIVE and "deployment" in config:
        raise VerifyError("config declares a 'deployment' beside 'executable'; a native plugin cannot deploy workloads")
    if kind is DOTNET and "python" in config:
        raise VerifyError("config declares 'python' beside 'dllAssetName'; only a native plugin can be written in Python")
    python_requirement(config, "config")
    return kind


def verify_plugin_config(config: dict, entry: dict, files: dict, key: str, manifest_text: str) -> None:
    if config.get("version") != entry["version"]:
        raise VerifyError(f"config version {config.get('version')!r} differs from entry version {entry['version']!r}")
    kind = plugin_kind(config)
    if "signedBy" in config:
        signed_by = config["signedBy"]
        if not isinstance(signed_by, str) or signed_by.strip() != OFFICIAL_SIGNED_BY:
            raise VerifyError(f"config signedBy {signed_by!r} differs from the publisher signedBy {OFFICIAL_SIGNED_BY!r}")
    if "builds" in config:
        builds = config["builds"]
        check_build_list(config, builds, kind)
        for position, build in enumerate(builds):
            verify_build(build, files, kind, config, key, f"builds[{position}]", manifest_text)
    elif kind is NATIVE:
        raise VerifyError("config declares 'executable' without 'builds'; a native plugin lists a build per runtimeIdentifier")
    else:
        check_flat_floors(config)
        verify_build(config, files, kind, config, key, "config", manifest_text)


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


def verify_oci(entry: dict, key: str) -> None:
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
    config_body = fetch_descriptor_blob(path, manifest.get("config"), "config")
    config = _object(_load_json(config_body, "config"), "config")
    layer = fetch_descriptor_blob(path, select_layer(manifest), "layer")
    files = tar_files(layer, refuse_links=entry["type"] == "plugin")
    if entry["type"] == "plugin":
        verify_plugin_config(config, entry, files, key, _manifest_text(config_body))
    else:
        verify_widget_config(config, entry, files)


def _manifest_text(body: bytes) -> str:
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError as e:
        raise VerifyError(f"config is not UTF-8: {e}") from None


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


def verify_entry(entry, key: str, catalogues: dict) -> None:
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
        return tuple(v.strip() if isinstance(v, str) else v for v in (block.get("publicKeyMlDsa65"), block.get("signedBy")))

    if pair(index) != pair(sources):
        return "publisher in index.json differs from publisher in sources.json"
    return None


def official_publisher_mismatch(sources: dict) -> str | None:
    block = sources.get("publisher")
    block = block if isinstance(block, dict) else {}
    found = tuple(v.strip() if isinstance(v, str) else v for v in (block.get("publicKeyMlDsa65"), block.get("signedBy")))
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
