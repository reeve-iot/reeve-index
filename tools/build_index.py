#!/usr/bin/env python3
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import pathlib
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import NamedTuple

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCES_PATH = ROOT / "sources.json"
INDEX_PATH = ROOT / "index.json"
SCHEMA_VERSION = 1
REGISTRY_HOST = "ghcr.io"
TIMEOUT_SECONDS = 30
TAG_PAGE_SIZE = 1000
USER_AGENT = "reeve-index-builder"
ML_DSA_65_PUBLIC_KEY_BYTES = 1952

RELEASE_TAG_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
SOURCE_ID_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,199}")
SOURCE_REPOSITORY_RE = re.compile(r"ghcr\.io(/[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*){2,}")
SOURCE_REPOSITORY_MAX = 200
BLUEPRINT_REF_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._/-]*")
PUBLISHER_MEMBERS = frozenset({"name", "publicKeyMlDsa65", "signedBy"})
PUBLISHER_NAME_MAX = 200
BLUEPRINT_REPO_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$")
MANIFEST_ACCEPT = ", ".join([
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
CONFIG_MEDIA_TYPES = {
    "plugin": "application/vnd.reeve.plugin.config.v1+json",
    "widget": "application/vnd.reeve.widget.config.v1+json",
}
INDEX_MEDIA_TYPES = frozenset({
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
})
SOURCE_SECTIONS = (("plugins", "plugin"), ("widgets", "widget"))
ALLOWED_ROOT_KEYS = frozenset({"publisher", "plugins", "widgets", "blueprints"})


class BuildError(Exception):
    pass


class Response(NamedTuple):
    status: int
    headers: dict
    body: bytes


class _RefuseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise BuildError(f"{req.full_url}: redirect to {newurl} refused")


_OPENER = urllib.request.build_opener(_RefuseRedirect)


def http_get(url: str, headers: dict | None = None) -> Response:
    request_headers = {"User-Agent": USER_AGENT, **(headers or {})}
    request = urllib.request.Request(url, headers=request_headers, method="GET")
    try:
        with _OPENER.open(request, timeout=TIMEOUT_SECONDS) as resp:
            return Response(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as e:
        return Response(e.code, {k.lower(): v for k, v in e.headers.items()}, e.read())
    except urllib.error.URLError as e:
        raise BuildError(f"{url}: {e.reason}") from e
    except (OSError, http.client.HTTPException, ValueError) as e:
        raise BuildError(f"{url}: {e}") from e


def _ok(url: str, response: Response) -> Response:
    if response.status != 200:
        raise BuildError(f"{url}: HTTP {response.status}")
    return response


def _parse_json(url: str, body: bytes):
    try:
        return json.loads(body)
    except ValueError as e:
        raise BuildError(f"{url}: response is not JSON") from e


def _bearer_token(url: str, challenge: str) -> str:
    params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    realm = params.get("realm")
    if not challenge.lower().startswith("bearer") or not realm or not realm.startswith("https://"):
        raise BuildError(f"{url}: unsupported authentication challenge")
    query = {key: params[key] for key in ("service", "scope") if params.get(key)}
    token_url = realm + ("?" + urllib.parse.urlencode(query, quote_via=urllib.parse.quote) if query else "")
    payload = _parse_json(token_url, _ok(token_url, http_get(token_url)).body)
    token = payload.get("token") or payload.get("access_token") if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token:
        raise BuildError(f"{token_url}: no token in response")
    return token


def registry_get(url: str, accept: str | None = None) -> Response:
    headers = {"Accept": accept} if accept else {}
    response = http_get(url, headers)
    if response.status == 401:
        token = _bearer_token(url, response.headers.get("www-authenticate", ""))
        response = http_get(url, {**headers, "Authorization": f"Bearer {token}"})
    return _ok(url, response)


def release_key(tag: str):
    match = RELEASE_TAG_RE.fullmatch(tag)
    return tuple(int(g) for g in match.groups()) if match else None


def latest_release_tag(repository: str) -> str:
    path = repository[len(REGISTRY_HOST) + 1:]
    url = f"https://{REGISTRY_HOST}/v2/{path}/tags/list?n={TAG_PAGE_SIZE}"
    response = registry_get(url)
    if "link" in response.headers:
        raise BuildError(f"{repository}: more than {TAG_PAGE_SIZE} tags")
    payload = _parse_json(url, response.body)
    tags = payload.get("tags") if isinstance(payload, dict) else None
    releases = [t for t in tags if isinstance(t, str) and release_key(t)] if isinstance(tags, list) else []
    if not releases:
        raise BuildError(f"{repository}: no release tag")
    return max(releases, key=release_key)


def manifest_digest(repository: str, tag: str, resource_type: str) -> str:
    path = repository[len(REGISTRY_HOST) + 1:]
    url = f"https://{REGISTRY_HOST}/v2/{path}/manifests/{tag}"
    body = registry_get(url, MANIFEST_ACCEPT).body
    manifest = _parse_json(url, body)
    if not isinstance(manifest, dict):
        raise BuildError(f"{repository}:{tag}: manifest is not an object")
    if "manifests" in manifest or manifest.get("mediaType") in INDEX_MEDIA_TYPES:
        raise BuildError(f"{repository}:{tag}: image index refused")
    config = manifest.get("config")
    media_type = config.get("mediaType") if isinstance(config, dict) else None
    if media_type != CONFIG_MEDIA_TYPES[resource_type]:
        raise BuildError(
            f"{repository}:{tag}: config mediaType {media_type!r}, expected {CONFIG_MEDIA_TYPES[resource_type]}"
        )
    return "sha256:" + hashlib.sha256(body).hexdigest()


def resolve_oci(item: dict, resource_type: str) -> dict:
    repository = item["repository"]
    version = latest_release_tag(repository)
    return {
        "type": resource_type,
        "id": item["id"],
        "source": "oci",
        "ref": f"{repository}:{version}",
        "version": version,
        "digest": manifest_digest(repository, version, resource_type),
    }


def blueprint_manifest_url(repo: str, ref: str) -> str:
    owner, name = BLUEPRINT_REPO_RE.match(repo).groups()
    return f"https://raw.githubusercontent.com/{owner}/{name}/{ref}/reeve-blueprints.json"


def _non_blank(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def resolve_blueprints(item: dict) -> list[dict]:
    repo = item["repo"]
    ref = item.get("ref", "main")
    url = blueprint_manifest_url(repo, ref)
    manifest = _parse_json(url, _ok(url, http_get(url)).body)
    if not isinstance(manifest, dict) or manifest.get("schemaVersion") != SCHEMA_VERSION:
        raise BuildError(f"{url}: schemaVersion must be {SCHEMA_VERSION}")
    blueprints = manifest.get("blueprints")
    if not isinstance(blueprints, list):
        raise BuildError(f"{url}: 'blueprints' must be an array")
    entries = []
    for position, blueprint in enumerate(blueprints):
        if not isinstance(blueprint, dict) or not all(_non_blank(blueprint.get(k)) for k in ("id", "version", "checksum")):
            raise BuildError(f"{url}: blueprints[{position}] needs non-blank id, version and checksum")
        entries.append({
            "type": "blueprint",
            "id": blueprint["id"],
            "source": "raw",
            "repo": repo,
            "ref": ref,
            "version": blueprint["version"],
            "digest": blueprint["checksum"],
        })
    return entries


def build_publisher_block(sources: dict) -> dict | None:
    if "publisher" not in sources:
        return None
    publisher = sources["publisher"]
    if not isinstance(publisher, dict):
        raise BuildError("sources.json 'publisher' must be an object")
    unknown = sorted(set(publisher) - PUBLISHER_MEMBERS)
    if unknown:
        raise BuildError(f"sources.json 'publisher' has unknown members: {', '.join(map(repr, unknown))}")
    key = publisher.get("publicKeyMlDsa65")
    if not _non_blank(key):
        raise BuildError("sources.json 'publisher' must declare a non-empty 'publicKeyMlDsa65'")
    key = key.strip()
    try:
        decoded = base64.b64decode(key, validate=True)
    except ValueError:
        raise BuildError(f"sources.json 'publisher.publicKeyMlDsa65' is not valid base64: {key!r}") from None
    if len(decoded) != ML_DSA_65_PUBLIC_KEY_BYTES:
        raise BuildError(
            f"sources.json 'publisher.publicKeyMlDsa65' must decode to {ML_DSA_65_PUBLIC_KEY_BYTES} bytes "
            f"(got {len(decoded)})"
        )
    block = {}
    if "name" in publisher:
        block["name"] = _optional_name(publisher, "name")
    block["publicKeyMlDsa65"] = key
    if "signedBy" in publisher:
        block["signedBy"] = _optional_name(publisher, "signedBy")
    return block


def _optional_name(publisher: dict, member: str) -> str:
    value = publisher[member]
    if not _non_blank(value):
        raise BuildError(f"sources.json 'publisher.{member}' must be a non-blank string")
    value = value.strip()
    if len(value) > PUBLISHER_NAME_MAX:
        raise BuildError(f"sources.json 'publisher.{member}' is longer than {PUBLISHER_NAME_MAX} characters")
    return value


def validate_sources(sources) -> list[str]:
    if not isinstance(sources, dict):
        return ["sources.json must be an object"]
    errors = [f"sources.json: unknown key {key!r}" for key in sorted(set(sources) - ALLOWED_ROOT_KEYS)]
    for section, _ in SOURCE_SECTIONS:
        items = sources.get(section, [])
        if not isinstance(items, list):
            errors.append(f"sources.json '{section}' must be an array")
            continue
        for position, item in enumerate(items):
            label = f"sources.json {section}[{position}]"
            if not isinstance(item, dict) or set(item) != {"id", "repository"}:
                errors.append(f"{label}: must be an object with exactly 'id' and 'repository'")
            elif not isinstance(item["id"], str) or not SOURCE_ID_RE.fullmatch(item["id"]):
                errors.append(f"{label}: 'id' must match {SOURCE_ID_RE.pattern}")
            elif not isinstance(item["repository"], str) or len(item["repository"]) > SOURCE_REPOSITORY_MAX \
                    or not SOURCE_REPOSITORY_RE.fullmatch(item["repository"]):
                errors.append(f"{label} ({item['id']}): repository must be a {REGISTRY_HOST}/<path> repository without tag or digest")
    blueprints = sources.get("blueprints", [])
    if not isinstance(blueprints, list):
        errors.append("sources.json 'blueprints' must be an array")
        blueprints = []
    for position, item in enumerate(blueprints):
        label = f"sources.json blueprints[{position}]"
        if not isinstance(item, dict) or not {"repo"} <= set(item) <= {"repo", "ref"}:
            errors.append(f"{label}: must be an object with 'repo' and optional 'ref'")
        elif not isinstance(item["repo"], str) or not BLUEPRINT_REPO_RE.match(item["repo"]):
            errors.append(f"{label}: repo must be https://github.com/<owner>/<name>")
        elif "ref" in item and not _valid_ref(item["ref"]):
            errors.append(f"{label}: ref must be a plain branch name")
    return errors


def _valid_ref(ref) -> bool:
    return (isinstance(ref, str) and BLUEPRINT_REF_RE.fullmatch(ref) is not None
            and ".." not in ref and not ref.endswith(("/", ".")))


def build(sources) -> tuple[dict | None, list[str]]:
    errors = validate_sources(sources)
    if errors:
        return None, errors
    publisher = None
    try:
        publisher = build_publisher_block(sources)
    except BuildError as e:
        errors.append(str(e))
    entries: list[dict] = []
    for section, resource_type in SOURCE_SECTIONS:
        for item in sources.get(section, []):
            try:
                entries.append(resolve_oci(item, resource_type))
            except BuildError as e:
                errors.append(f"{resource_type} {item['id']}: {e}")
    for item in sources.get("blueprints", []):
        try:
            entries.extend(resolve_blueprints(item))
        except BuildError as e:
            errors.append(f"blueprints {item['repo']}: {e}")
    seen = set()
    for entry in entries:
        key = (entry["type"], entry["id"])
        if key in seen:
            errors.append(f"duplicate entry {key[0]} {key[1]}")
        seen.add(key)
    if errors:
        return None, errors
    entries.sort(key=lambda e: (e["type"], e["id"]))
    index: dict = {"schemaVersion": SCHEMA_VERSION}
    if publisher is not None:
        index["publisher"] = publisher
    index["entries"] = entries
    return index, []


def render(index: dict) -> str:
    return json.dumps(index, indent=2, ensure_ascii=False) + "\n"


def main() -> None:
    try:
        sources = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"ERROR: sources.json: {e}", file=sys.stderr)
        sys.exit(1)
    index, errors = build(sources)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        sys.exit(1)
    INDEX_PATH.write_text(render(index), encoding="utf-8")
    print(f"Wrote {INDEX_PATH.name} with {len(index['entries'])} entries", file=sys.stderr)


if __name__ == "__main__":
    main()
