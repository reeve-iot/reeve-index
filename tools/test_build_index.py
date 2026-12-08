import base64
import hashlib
from http.client import IncompleteRead, RemoteDisconnected
import json
import pathlib
import sys
import urllib.request

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import build_index as bi

KEY = base64.b64encode(bytes(range(256)) * 7 + bytes(160)).decode()
PLUGIN_CONFIG = "application/vnd.reeve.plugin.config.v1+json"
WIDGET_CONFIG = "application/vnd.reeve.widget.config.v1+json"
BLUEPRINT_URL = "https://raw.githubusercontent.com/reeve-iot/reeve-blueprints/main/reeve-blueprints.json"


def manifest_body(config_type=PLUGIN_CONFIG, **extra):
    return json.dumps({"config": {"mediaType": config_type}, **extra}).encode()


class FakeRegistry:
    def __init__(self):
        self.routes = {}
        self.calls = []

    def add(self, url, body=b"", status=200, headers=None):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.routes[url] = bi.Response(status, headers or {}, body)

    def __call__(self, url, headers=None):
        self.calls.append((url, dict(headers or {})))
        if url not in self.routes:
            return bi.Response(404, {}, b"")
        route = self.routes[url]
        if callable(route):
            return route(headers or {})
        return route


@pytest.fixture
def http(monkeypatch):
    fake = FakeRegistry()
    monkeypatch.setattr(bi, "http_get", fake)
    return fake


def tags_url(path):
    return f"https://ghcr.io/v2/{path}/tags/list?n=1000"


def manifest_url(path, tag):
    return f"https://ghcr.io/v2/{path}/manifests/{tag}"


def serve_plugin(http, path="reeve-iot/p", tags=("1.0.0",), body=None):
    http.add(tags_url(path), {"tags": list(tags)})
    body = body if body is not None else manifest_body()
    for tag in tags:
        http.add(manifest_url(path, tag), body)
    return body


def sources(**overrides):
    base = {
        "publisher": {"name": "reeve", "publicKeyMlDsa65": KEY, "signedBy": "reeve"},
        "plugins": [{"id": "p", "repository": "ghcr.io/reeve-iot/p"}],
    }
    base.update(overrides)
    return base


@pytest.mark.parametrize("tags,expected", [
    (["latest", "v1.2.3", "1.2.3-rc.1", "sha256-abc", "1.0.0"], "1.0.0"),
    (["1.9.0", "1.10.0", "1.2.0"], "1.10.0"),
    (["2.0.0", "10.0.0", "9.9.9"], "10.0.0"),
    (["1.0.0+build", "0.1.0"], "0.1.0"),
    (["1.0.0\n", "0.1.0"], "0.1.0"),
    (["\uff11.0.0", "01.2.0", "1.02.0", "1.0.00", "0.1.0"], "0.1.0"),
    (["1." + "9" * 5000 + ".0", "1.0.1234567890", "0.1.0"], "0.1.0"),
    (["0.0.0", "999999999.0.0"], "999999999.0.0"),
])
def test_tag_selection(http, tags, expected):
    http.add(tags_url("reeve-iot/p"), {"tags": tags})
    assert bi.latest_release_tag("ghcr.io/reeve-iot/p") == expected


def test_no_release_tag_fails(http):
    http.add(tags_url("reeve-iot/p"), {"tags": ["latest", "v1.0.0"]})
    with pytest.raises(bi.BuildError, match="no release tag"):
        bi.latest_release_tag("ghcr.io/reeve-iot/p")


def test_null_tags_fails(http):
    http.add(tags_url("reeve-iot/p"), {"tags": None})
    with pytest.raises(bi.BuildError, match="no release tag"):
        bi.latest_release_tag("ghcr.io/reeve-iot/p")


def test_link_header_refused(http):
    http.add(tags_url("reeve-iot/p"), {"tags": ["1.0.0"]}, headers={"link": '<x>; rel="next"'})
    with pytest.raises(bi.BuildError, match="more than 1000 tags"):
        bi.latest_release_tag("ghcr.io/reeve-iot/p")


def test_digest_is_sha256_of_served_body_not_header(http):
    body = serve_plugin(http)
    http.add(manifest_url("reeve-iot/p", "1.0.0"), body, headers={"docker-content-digest": "sha256:" + "0" * 64})
    assert bi.manifest_digest("ghcr.io/reeve-iot/p", "1.0.0", "plugin") == "sha256:" + hashlib.sha256(body).hexdigest()


def test_accept_header_sent_for_manifest(http):
    serve_plugin(http)
    bi.resolve_oci({"id": "p", "repository": "ghcr.io/reeve-iot/p"}, "plugin")
    sent = [h for url, h in http.calls if "/manifests/" in url]
    assert sent[0]["Accept"] == (
        "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
    )


def test_bearer_handshake_uses_service_and_scope(http):
    challenge = 'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:reeve-iot/p:pull"'
    token_url = "https://ghcr.io/token?service=ghcr.io&scope=repository%3Areeve-iot%2Fp%3Apull"
    http.add(token_url, {"token": "abc"})

    def tags(headers):
        if headers.get("Authorization") == "Bearer abc":
            return bi.Response(200, {}, json.dumps({"tags": ["1.2.3"]}).encode())
        return bi.Response(401, {"www-authenticate": challenge}, b"")

    http.routes[tags_url("reeve-iot/p")] = tags
    assert bi.latest_release_tag("ghcr.io/reeve-iot/p") == "1.2.3"
    assert token_url in [url for url, _ in http.calls]


def test_bearer_access_token_member(http):
    challenge = 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'
    http.add("https://ghcr.io/token?service=ghcr.io", {"access_token": "xyz"})

    def tags(headers):
        if headers.get("Authorization") == "Bearer xyz":
            return bi.Response(200, {}, b'{"tags": ["1.0.0"]}')
        return bi.Response(401, {"www-authenticate": challenge}, b"")

    http.routes[tags_url("reeve-iot/p")] = tags
    assert bi.latest_release_tag("ghcr.io/reeve-iot/p") == "1.0.0"


def test_unsupported_challenge_fails(http):
    http.add(tags_url("reeve-iot/p"), b"", status=401, headers={"www-authenticate": "Basic realm=x"})
    with pytest.raises(bi.BuildError):
        bi.latest_release_tag("ghcr.io/reeve-iot/p")


@pytest.mark.parametrize("error", [RemoteDisconnected("closed"), IncompleteRead(b""),
                                   ValueError("bad url"), UnicodeEncodeError("ascii", "\u0142", 0, 1, "no")])
def test_http_get_wraps_client_errors(monkeypatch, error):
    class Opener:
        def open(self, request, timeout):
            raise error

    monkeypatch.setattr(bi, "_OPENER", Opener())
    with pytest.raises(bi.BuildError, match="https://ghcr.io/x"):
        bi.http_get("https://ghcr.io/x")


@pytest.mark.parametrize("realm", ["http://ghcr.io/token", "ftp://x/token", "//ghcr.io/token", "ghcr.io/token"])
def test_non_https_realm_refused(http, realm):
    http.add(tags_url("reeve-iot/p"), b"", status=401, headers={"www-authenticate": f'Bearer realm="{realm}"'})
    with pytest.raises(bi.BuildError, match="unsupported authentication challenge"):
        bi.latest_release_tag("ghcr.io/reeve-iot/p")


def test_token_response_without_token_fails(http):
    http.add(tags_url("reeve-iot/p"), b"", status=401, headers={"www-authenticate": 'Bearer realm="https://ghcr.io/token"'})
    http.add("https://ghcr.io/token", {"other": "x"})
    with pytest.raises(bi.BuildError, match="no token"):
        bi.latest_release_tag("ghcr.io/reeve-iot/p")


def test_second_401_after_bearer_retry_fails(http):
    http.add(tags_url("reeve-iot/p"), b"", status=401, headers={"www-authenticate": 'Bearer realm="https://ghcr.io/token"'})
    http.add("https://ghcr.io/token", {"token": "abc"})
    with pytest.raises(bi.BuildError, match="HTTP 401"):
        bi.latest_release_tag("ghcr.io/reeve-iot/p")
    assert sum(url == tags_url("reeve-iot/p") for url, _ in http.calls) == 2


def test_http_error_status_fails(http):
    http.add(tags_url("reeve-iot/p"), b"", status=500)
    with pytest.raises(bi.BuildError, match="HTTP 500"):
        bi.latest_release_tag("ghcr.io/reeve-iot/p")


def test_image_index_refused(http):
    serve_plugin(http, body=json.dumps({"manifests": [], "config": {"mediaType": PLUGIN_CONFIG}}).encode())
    with pytest.raises(bi.BuildError, match="image index"):
        bi.manifest_digest("ghcr.io/reeve-iot/p", "1.0.0", "plugin")


def test_index_media_type_refused(http):
    serve_plugin(http, body=json.dumps({"mediaType": "application/vnd.oci.image.index.v1+json"}).encode())
    with pytest.raises(bi.BuildError, match="image index"):
        bi.manifest_digest("ghcr.io/reeve-iot/p", "1.0.0", "plugin")


def test_non_object_manifest_refused(http):
    serve_plugin(http, body=b"[]")
    with pytest.raises(bi.BuildError, match="not an object"):
        bi.manifest_digest("ghcr.io/reeve-iot/p", "1.0.0", "plugin")


def test_non_json_manifest_refused(http):
    serve_plugin(http, body=b"<html>")
    with pytest.raises(bi.BuildError, match="not JSON"):
        bi.manifest_digest("ghcr.io/reeve-iot/p", "1.0.0", "plugin")


@pytest.mark.parametrize("resource_type,served", [("plugin", WIDGET_CONFIG), ("widget", PLUGIN_CONFIG), ("plugin", "x")])
def test_wrong_config_media_type_refused(http, resource_type, served):
    serve_plugin(http, body=manifest_body(served))
    with pytest.raises(bi.BuildError, match="config mediaType"):
        bi.manifest_digest("ghcr.io/reeve-iot/p", "1.0.0", resource_type)


def test_plugin_entry_shape(http):
    body = serve_plugin(http, tags=("1.0.0", "1.1.0"))
    entry = bi.resolve_oci({"id": "p", "repository": "ghcr.io/reeve-iot/p"}, "plugin")
    assert entry == {
        "type": "plugin",
        "id": "p",
        "source": "oci",
        "ref": "ghcr.io/reeve-iot/p:1.1.0",
        "version": "1.1.0",
        "digest": "sha256:" + hashlib.sha256(body).hexdigest(),
    }
    assert list(entry) == ["type", "id", "source", "ref", "version", "digest"]


def test_widget_entry_shape(http):
    serve_plugin(http, path="reeve-iot/reeve-widgets/w", body=manifest_body(WIDGET_CONFIG))
    entry = bi.resolve_oci({"id": "w", "repository": "ghcr.io/reeve-iot/reeve-widgets/w"}, "widget")
    assert entry["type"] == "widget"
    assert entry["ref"] == "ghcr.io/reeve-iot/reeve-widgets/w:1.0.0"


def blueprint_manifest(*items, schema=1):
    return {"schemaVersion": schema, "blueprints": list(items)}


def test_blueprint_entry_shape_and_derived_url(http):
    http.add(BLUEPRINT_URL, blueprint_manifest({"id": "b", "version": "2.0.0", "checksum": "sha256:aa"}))
    entries = bi.resolve_blueprints({"repo": "https://github.com/reeve-iot/reeve-blueprints"})
    assert entries == [{
        "type": "blueprint",
        "id": "b",
        "source": "raw",
        "repo": "https://github.com/reeve-iot/reeve-blueprints",
        "ref": "main",
        "version": "2.0.0",
        "digest": "sha256:aa",
    }]
    assert http.calls[0][0] == BLUEPRINT_URL


def test_blueprint_explicit_ref(http):
    url = "https://raw.githubusercontent.com/o/n/dev/reeve-blueprints.json"
    http.add(url, blueprint_manifest({"id": "b", "version": "1.0.0", "checksum": "c"}))
    entries = bi.resolve_blueprints({"repo": "https://github.com/o/n", "ref": "dev"})
    assert entries[0]["ref"] == "dev"


@pytest.mark.parametrize("body", [
    b"<html>",
    b"[]",
    json.dumps(blueprint_manifest(schema=2)).encode(),
    json.dumps({"schemaVersion": 1}).encode(),
    json.dumps({"schemaVersion": 1, "blueprints": {}}).encode(),
    json.dumps(blueprint_manifest({"id": "b", "version": "1.0.0"})).encode(),
    json.dumps(blueprint_manifest({"id": " ", "version": "1.0.0", "checksum": "c"})).encode(),
    json.dumps(blueprint_manifest("x")).encode(),
])
def test_malformed_blueprint_manifest_fails(http, body):
    http.add(BLUEPRINT_URL, body)
    with pytest.raises(bi.BuildError):
        bi.resolve_blueprints({"repo": "https://github.com/reeve-iot/reeve-blueprints"})


def test_blueprint_http_error_fails(http):
    with pytest.raises(bi.BuildError, match="HTTP 404"):
        bi.resolve_blueprints({"repo": "https://github.com/reeve-iot/reeve-blueprints"})


@pytest.mark.parametrize("repository", [
    "registry.example.com/reeve/p",
    "docker.io/reeve/p",
    "reeve-iot/p",
    "ghcr.io/",
    "ghcr.io/a",
    "ghcr.iox/a/b",
    "ghcr.io/a/b:1.0.0",
    "ghcr.io/a/b@sha256:" + "0" * 64,
    "ghcr.io/a/b ",
    "ghcr.io/a b/c",
    "ghcr.io/a/b?x",
    "ghcr.io/a/b#x",
    "ghcr.io/a/b/",
    "ghcr.io/A/b",
    "ghcr.io/a/b\n",
    "ghcr.io/../x",
    "ghcr.io/./x",
    "ghcr.io/a/-b",
    "ghcr.io/a/b-",
    "ghcr.io/a//b",
    "ghcr.io/a/" + "b" * 200,
    5,
])
def test_invalid_repository_refused(repository):
    errors = bi.validate_sources({"plugins": [{"id": "p", "repository": repository}]})
    assert len(errors) == 1


@pytest.mark.parametrize("repo", [
    "reeve-iot/reeve-blueprints",
    "https://gitlab.com/o/n",
    "http://github.com/o/n",
    "https://github.com/o/n/extra",
    "https://github.com/o/n/",
    "https://github.com:443/o/n",
    "https://github.com/o",
])
def test_non_github_blueprint_repo_refused(repo):
    assert len(bi.validate_sources({"blueprints": [{"repo": repo}]})) == 1


@pytest.mark.parametrize("bad", [
    {"id": "p", "repository": "ghcr.io/a/b", "tag": "1.0.0"},
    {"id": "p"},
    {"repository": "ghcr.io/a/b"},
    {"id": "", "repository": "ghcr.io/a/b"},
    "x",
])
def test_invalid_plugin_item_refused(bad):
    assert len(bi.validate_sources({"widgets": [bad]})) == 1


@pytest.mark.parametrize("plugin_id", ["", " p", "p ", "P", "a b", "-p", ".p", "p\n", "\u00e9", "p" * 201])
@pytest.mark.parametrize("section", ["plugins", "widgets"])
def test_invalid_id_refused(section, plugin_id):
    assert len(bi.validate_sources({section: [{"id": plugin_id, "repository": "ghcr.io/a/b"}]})) == 1


@pytest.mark.parametrize("plugin_id", ["p", "energy-monitor", "a.b_c-1", "0x", "p" * 200])
def test_valid_id_accepted(plugin_id):
    assert bi.validate_sources({"plugins": [{"id": plugin_id, "repository": "ghcr.io/a/b.c_d-e/f"}]}) == []


@pytest.mark.parametrize("repository", ["ghcr.io/a/b__c", "ghcr.io/a/b--c", "ghcr.io/a/" + "b" * 190])
def test_valid_repository_accepted(repository):
    assert bi.validate_sources({"plugins": [{"id": "p", "repository": repository}]}) == []


@pytest.mark.parametrize("ref", ["main", "release/1.x", "v1_2", "feature-x.y", "_a", "0"])
def test_valid_blueprint_ref_accepted(ref):
    assert bi.validate_sources({"blueprints": [{"repo": "https://github.com/o/n", "ref": ref}]}) == []


@pytest.mark.parametrize("ref", ["", " main", "main ", "a b", "a..b", "a/", "a.", "/a", ".a", "-a", "a?b", "a#b", "a\n", 5, None])
def test_invalid_blueprint_ref_refused(ref):
    assert len(bi.validate_sources({"blueprints": [{"repo": "https://github.com/o/n", "ref": ref}]})) == 1


@pytest.mark.parametrize("item", [
    {"repo": "https://github.com/o/n", "tag": "x"},
    {"ref": "main"},
    {},
    "x",
])
def test_invalid_blueprint_item_refused(item):
    assert len(bi.validate_sources({"blueprints": [item]})) == 1


@pytest.mark.parametrize("section", ["plugins", "widgets", "blueprints"])
@pytest.mark.parametrize("value", [{}, "x", 5, None])
def test_non_array_section_refused(section, value):
    assert bi.validate_sources({section: value}) == [f"sources.json '{section}' must be an array"]


def test_unknown_root_key_refused():
    assert bi.validate_sources({"ociPlugins": []}) == ["sources.json: unknown key 'ociPlugins'"]


def test_sources_not_object_refused():
    assert bi.validate_sources([]) == ["sources.json must be an object"]


@pytest.mark.parametrize("publisher,message", [
    ({}, "publicKeyMlDsa65"),
    ({"publicKeyMlDsa65": ""}, "publicKeyMlDsa65"),
    ({"publicKeyMlDsa65": 5}, "publicKeyMlDsa65"),
    ({"publicKeyMlDsa65": "not base64!!"}, "not valid base64"),
    ({"publicKeyMlDsa65": "AAAA"}, "1952 bytes"),
    ({"publicKeyMlDsa65": KEY, "name": ""}, "publisher.name"),
    ({"publicKeyMlDsa65": KEY, "signedBy": 3}, "publisher.signedBy"),
    ([], "must be an object"),
    ("x", "must be an object"),
    ({"publicKeyMlDsa65": KEY, "extra": 1}, "unknown members"),
    ({"publicKeyMlDsa65": KEY, "name": "n" * 201}, "publisher.name.*200"),
    ({"publicKeyMlDsa65": KEY, "signedBy": "s" * 201}, "publisher.signedBy.*200"),
])
def test_publisher_validation(publisher, message):
    with pytest.raises(bi.BuildError, match=message):
        bi.build_publisher_block({"publisher": publisher})


def test_publisher_names_of_200_characters_accepted():
    block = bi.build_publisher_block({"publisher": {"publicKeyMlDsa65": KEY, "name": "n" * 200, "signedBy": "s" * 200}})
    assert len(block["name"]) == len(block["signedBy"]) == 200


def test_publisher_absent_is_none():
    assert bi.build_publisher_block({}) is None


def test_publisher_member_order():
    block = bi.build_publisher_block({"publisher": {"signedBy": "s", "publicKeyMlDsa65": KEY, "name": "n"}})
    assert list(block) == ["name", "publicKeyMlDsa65", "signedBy"]


def test_publisher_declares_only_given_members():
    assert bi.build_publisher_block({"publisher": {"publicKeyMlDsa65": KEY}}) == {"publicKeyMlDsa65": KEY}


def test_build_output_order_and_sorting(http):
    serve_plugin(http, path="reeve-iot/b")
    serve_plugin(http, path="reeve-iot/a")
    serve_plugin(http, path="reeve-iot/reeve-widgets/w", body=manifest_body(WIDGET_CONFIG))
    http.add(BLUEPRINT_URL, blueprint_manifest(
        {"id": "z", "version": "1.0.0", "checksum": "c"}, {"id": "y", "version": "1.0.0", "checksum": "c"}))
    index, errors = bi.build(sources(
        plugins=[{"id": "b", "repository": "ghcr.io/reeve-iot/b"}, {"id": "a", "repository": "ghcr.io/reeve-iot/a"}],
        widgets=[{"id": "w", "repository": "ghcr.io/reeve-iot/reeve-widgets/w"}],
        blueprints=[{"repo": "https://github.com/reeve-iot/reeve-blueprints"}],
    ))
    assert errors == []
    assert list(index) == ["schemaVersion", "publisher", "entries"]
    assert [(e["type"], e["id"]) for e in index["entries"]] == [
        ("blueprint", "y"), ("blueprint", "z"), ("plugin", "a"), ("plugin", "b"), ("widget", "w")]
    assert "generatedAtUtc" not in index


def test_render_is_deterministic(http):
    serve_plugin(http)
    first = bi.render(bi.build(sources())[0])
    second = bi.render(bi.build(sources())[0])
    assert first == second
    assert first.endswith("}\n")


def test_duplicate_id_refused(http):
    serve_plugin(http)
    index, errors = bi.build(sources(plugins=[
        {"id": "p", "repository": "ghcr.io/reeve-iot/p"}, {"id": "p", "repository": "ghcr.io/reeve-iot/p"}]))
    assert index is None
    assert any("duplicate entry plugin p" in e for e in errors)


def test_same_id_across_types_allowed(http):
    serve_plugin(http)
    serve_plugin(http, path="reeve-iot/w", body=manifest_body(WIDGET_CONFIG))
    index, errors = bi.build(sources(widgets=[{"id": "p", "repository": "ghcr.io/reeve-iot/w"}]))
    assert errors == []
    assert len(index["entries"]) == 2


def test_all_errors_reported(http):
    serve_plugin(http, path="reeve-iot/ok")
    http.add(tags_url("reeve-iot/bad1"), {"tags": ["latest"]})
    http.add(tags_url("reeve-iot/bad2"), b"", status=500)
    index, errors = bi.build(sources(
        publisher={"publicKeyMlDsa65": "AAAA"},
        plugins=[
            {"id": "ok", "repository": "ghcr.io/reeve-iot/ok"},
            {"id": "bad1", "repository": "ghcr.io/reeve-iot/bad1"},
            {"id": "bad2", "repository": "ghcr.io/reeve-iot/bad2"},
        ],
        blueprints=[{"repo": "https://github.com/reeve-iot/reeve-blueprints"}],
    ))
    assert index is None
    assert len(errors) == 4
    assert any("bad1" in e for e in errors)
    assert any("bad2" in e for e in errors)
    assert any("1952 bytes" in e for e in errors)
    assert any("blueprints" in e for e in errors)


def run_main(monkeypatch, tmp_path, sources_data):
    sources_path = tmp_path / "sources.json"
    index_path = tmp_path / "index.json"
    sources_path.write_text(json.dumps(sources_data))
    monkeypatch.setattr(bi, "SOURCES_PATH", sources_path)
    monkeypatch.setattr(bi, "INDEX_PATH", index_path)
    return index_path


def test_main_writes_index(http, monkeypatch, tmp_path):
    serve_plugin(http)
    index_path = run_main(monkeypatch, tmp_path, sources())
    bi.main()
    written = json.loads(index_path.read_text())
    assert written["entries"][0]["id"] == "p"


def test_main_error_exits_1_and_does_not_write(http, monkeypatch, tmp_path, capsys):
    http.add(tags_url("reeve-iot/p"), {"tags": []})
    index_path = run_main(monkeypatch, tmp_path, sources())
    index_path.write_text("old")
    with pytest.raises(SystemExit) as exit_info:
        bi.main()
    assert exit_info.value.code == 1
    assert index_path.read_text() == "old"
    assert "no release tag" in capsys.readouterr().err


def test_main_invalid_sources_json_exits_1(monkeypatch, tmp_path):
    sources_path = tmp_path / "sources.json"
    sources_path.write_text("{")
    monkeypatch.setattr(bi, "SOURCES_PATH", sources_path)
    with pytest.raises(SystemExit) as exit_info:
        bi.main()
    assert exit_info.value.code == 1


def test_redirect_refused():
    handler = bi._RefuseRedirect()
    request = urllib.request.Request("https://ghcr.io/v2/x", headers={"Authorization": "Bearer t"})
    with pytest.raises(bi.BuildError, match="redirect"):
        handler.redirect_request(request, None, 302, "Found", {}, "https://evil.example/x")
