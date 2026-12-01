import base64
import hashlib
import io
import json
import pathlib
import sys
import tarfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import build_index as bi
import verify_index as vi

PLUGIN_PATH = "reeve-iot/p"
WIDGET_PATH = "reeve-iot/w"
DLL = b"dll-bytes"
BLUEPRINT_FILE = b'{"blueprint": true}'
CATALOGUE_URL = "https://raw.githubusercontent.com/reeve-iot/reeve-blueprints/main/reeve-blueprints.json"
FILE_URL = "https://raw.githubusercontent.com/reeve-iot/reeve-blueprints/main/blueprints/b.json"
OTHER_HOST = "https://pkg-containers.githubusercontent.com/blob"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build_payload_hex(files, prefix="net11.0/"):
    entries = sorted((name[len(prefix):], sha(content)) for name, content in files.items()
                     if name.startswith(prefix) and isinstance(content, bytes))
    listing = "".join(f"{digest}  {name}\n" for name, digest in entries)
    return "reeve-build-v1:" + sha(listing.encode())


def sign_build(private, files, prefix="net11.0/"):
    return base64.b64encode(private.sign(build_payload_hex(files, prefix).encode())).decode()


def public_b64(private):
    raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def sign(private, hex_digest):
    return base64.b64encode(private.sign(hex_digest.encode())).decode()


def tar_bytes(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            if content is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif isinstance(content, tuple):
                info.type, body = content
                info.size = len(body)
                archive.addfile(info, io.BytesIO(body))
            else:
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def blob_url(path, data):
    return f"https://ghcr.io/v2/{path}/blobs/sha256:{sha(data)}"


class Net:
    def __init__(self, monkeypatch):
        self.http = {}
        self.blobs = {}
        self.blob_calls = []
        monkeypatch.setattr(bi, "http_get", self.get)
        monkeypatch.setattr(vi, "blob_transport", self.blob)

    def get(self, url, headers=None):
        body = self.http.get(url)
        return bi.Response(200, {}, body) if body is not None else bi.Response(404, {}, b"")

    def blob(self, url, headers):
        self.blob_calls.append((url, dict(headers)))
        return self.blobs.get(url, bi.Response(404, {}, b""))

    def add_blob(self, path, data):
        self.blobs[blob_url(path, data)] = bi.Response(200, {}, data)


class World:
    def __init__(self, net, monkeypatch):
        self.net = net
        self.private = Ed25519PrivateKey.generate()
        monkeypatch.setattr(vi, "OFFICIAL_PUBLIC_KEY", public_b64(self.private))
        self.sources = {"publisher": {"publicKeyEd25519": public_b64(self.private), "signedBy": "reeve"}}
        self.index = {"schemaVersion": 1, "publisher": dict(self.sources["publisher"]), "entries": []}

    def add_oci(self, kind, path, entry_id, config, files, mutate_manifest=None):
        layer = tar_bytes(files)
        config_bytes = json.dumps(config).encode()
        manifest = {
            "config": {"mediaType": bi.CONFIG_MEDIA_TYPES[kind], "digest": "sha256:" + sha(config_bytes)},
            "layers": [{"mediaType": f"application/vnd.reeve.{kind}.layer.v1.tar", "digest": "sha256:" + sha(layer)}],
        }
        if mutate_manifest:
            mutate_manifest(manifest)
        body = json.dumps(manifest).encode()
        self.net.http[f"https://ghcr.io/v2/{path}/manifests/1.0.0"] = body
        self.net.add_blob(path, config_bytes)
        self.net.add_blob(path, layer)
        entry = {"type": kind, "id": entry_id, "source": "oci", "ref": f"ghcr.io/{path}:1.0.0",
                 "version": "1.0.0", "digest": "sha256:" + sha(body)}
        self.index["entries"].append(entry)
        return entry

    def plugin_config(self, **overrides):
        digest = sha(DLL)
        config = {"version": "1.0.0", "dllAssetName": "p.dll", "signedBy": "reeve",
                  "builds": [{"targetFramework": "net11.0", "sha256": digest, "signature": sign(self.private, digest)}]}
        config.update(overrides)
        return config

    def add_plugin(self, config=None, files=None, **kw):
        config = config if config is not None else self.plugin_config()
        files = files if files is not None else {"net11.0/p.dll": DLL}
        return self.add_oci("plugin", PLUGIN_PATH, "p", config, files, **kw)

    def add_widget(self, config=None, files=None):
        config = config if config is not None else {"id": "w", "version": "1.0.0", "manifestFile": "manifest.json",
                                                    "bundleFiles": ["bundle.js"]}
        files = files if files is not None else {"manifest.json": b"{}", "bundle.js": b"x"}
        return self.add_oci("widget", WIDGET_PATH, "w", config, files)

    def add_blueprint(self, **item_overrides):
        item = {"id": "b", "version": "1.0.0", "checksum": "sha256:" + sha(BLUEPRINT_FILE), "file": "blueprints/b.json"}
        item.update(item_overrides)
        self.net.http[CATALOGUE_URL] = json.dumps({"schemaVersion": 1, "blueprints": [item]}).encode()
        self.net.http[FILE_URL] = BLUEPRINT_FILE
        entry = {"type": "blueprint", "id": "b", "source": "raw", "repo": "https://github.com/reeve-iot/reeve-blueprints",
                 "ref": "main", "version": "1.0.0", "digest": "sha256:" + sha(BLUEPRINT_FILE)}
        self.index["entries"].append(entry)
        return entry

    def errors(self):
        return vi.verify(self.index, self.sources)


@pytest.fixture
def world(monkeypatch):
    return World(Net(monkeypatch), monkeypatch)


def only_error(world):
    errors = world.errors()
    assert len(errors) == 1, errors
    return errors[0]


def test_valid_plugin_widget_and_blueprint_pass(world):
    world.add_plugin()
    world.add_widget()
    world.add_blueprint()
    assert world.errors() == []


def test_valid_flat_plugin_passes(world):
    digest = sha(DLL)
    config = {"version": "1.0.0", "dllAssetName": "p.dll", "sha256": "sha256:" + digest.upper(),
              "signature": sign(world.private, digest)}
    world.add_plugin(config, {"p.dll": DLL})
    assert world.errors() == []


def build_plugin(world, files, signed_files=None, legacy=False):
    config = world.plugin_config()
    if not legacy:
        config["builds"][0]["signature"] = sign_build(world.private, signed_files or files)
    world.add_plugin(config, files)


def test_build_digest_signature_over_every_file_verifies(world):
    files = {"net11.0/p.dll": DLL, "net11.0/p.deps.json": b"{}", "net11.0/sub/x.dll": b"x",
             "net11.0/reeve-plugin.json": b"host", "net10.0/p.dll": b"other build"}
    signed = {k: v for k, v in files.items() if k != "net11.0/reeve-plugin.json"}
    build_plugin(world, files, signed)
    assert world.errors() == []


def test_build_digest_signature_for_dll_only_build_verifies(world):
    build_plugin(world, {"net11.0/p.dll": DLL})
    assert world.errors() == []


def test_legacy_dll_signature_accepted_for_dll_only_build(world):
    build_plugin(world, {"net11.0/p.dll": DLL, "net11.0/": None}, legacy=True)
    assert world.errors() == []


def test_legacy_dll_signature_refused_beside_other_files(world):
    build_plugin(world, {"net11.0/p.dll": DLL, "net11.0/p.deps.json": b"{}"}, legacy=True)
    assert "does not verify" in only_error(world)


def test_tampered_extra_file_fails_build_signature(world):
    signed = {"net11.0/p.dll": DLL, "net11.0/p.deps.json": b"{}"}
    build_plugin(world, {"net11.0/p.dll": DLL, "net11.0/p.deps.json": b"{ }"}, signed)
    assert "does not verify" in only_error(world)


def test_extra_file_added_after_signing_fails(world):
    build_plugin(world, {"net11.0/p.dll": DLL, "net11.0/evil.dll": b"x"}, {"net11.0/p.dll": DLL})
    assert "does not verify" in only_error(world)


def test_flat_plugin_build_digest_covers_layer_files(world):
    files = {"p.dll": DLL, "lib.dll": b"lib", "reeve-plugin.json": b"{}"}
    config = {"version": "1.0.0", "dllAssetName": "p.dll", "sha256": sha(DLL),
              "signature": sign_build(world.private, {"p.dll": DLL, "lib.dll": b"lib"}, "")}
    world.add_plugin(config, files)
    assert world.errors() == []


def test_flat_legacy_signature_refused_beside_other_files(world):
    config = {"version": "1.0.0", "dllAssetName": "p.dll", "sha256": sha(DLL), "signature": sign(world.private, sha(DLL))}
    world.add_plugin(config, {"p.dll": DLL, "lib.dll": b"lib"})
    assert "does not verify" in only_error(world)


def test_manifest_digest_mismatch(world):
    entry = world.add_plugin()
    entry["digest"] = "sha256:" + "0" * 64
    assert "manifest digest" in only_error(world)


def test_config_blob_digest_mismatch(world):
    world.add_plugin()
    config_url = next(u for u in world.net.blobs if u.endswith(sha(json.dumps(world.plugin_config()).encode())))
    world.net.blobs[config_url] = bi.Response(200, {}, b"{}")
    assert "config blob does not match" in only_error(world)


def test_layer_blob_digest_mismatch(world):
    world.add_plugin()
    layer_url = next(u for u in world.net.blobs if u.endswith(sha(tar_bytes({"net11.0/p.dll": DLL}))))
    world.net.blobs[layer_url] = bi.Response(200, {}, b"other")
    assert "layer blob does not match" in only_error(world)


def test_invalid_config_digest_shape(world):
    def mutate(manifest):
        manifest["config"]["digest"] = "sha256:../../x"

    world.add_plugin(mutate_manifest=mutate)
    assert "is not sha256:<64 hex>" in only_error(world)


def test_dll_hash_mismatch(world):
    world.add_plugin(files={"net11.0/p.dll": b"tampered"})
    assert "sha256 of net11.0/p.dll" in only_error(world)


def test_missing_dll_member(world):
    world.add_plugin(files={"net11.0/other.dll": DLL})
    assert "no member 'net11.0/p.dll'" in only_error(world)


def test_dll_member_must_be_regular_file(world):
    world.add_plugin(files={"net11.0/p.dll": None})
    assert "not a regular file" in only_error(world)


def test_bad_signature(world):
    config = world.plugin_config()
    config["builds"][0]["signature"] = base64.b64encode(b"\0" * 64).decode()
    world.add_plugin(config)
    assert "does not verify" in only_error(world)


def test_signature_by_another_key(world):
    config = world.plugin_config()
    config["builds"][0]["signature"] = sign(Ed25519PrivateKey.generate(), sha(DLL))
    world.add_plugin(config)
    assert "does not verify" in only_error(world)


def test_unsigned_build(world):
    config = world.plugin_config()
    del config["builds"][0]["signature"]
    world.add_plugin(config)
    assert "unsigned build" in only_error(world)


def test_signature_wrong_length(world):
    config = world.plugin_config()
    config["builds"][0]["signature"] = base64.b64encode(b"\0" * 10).decode()
    world.add_plugin(config)
    assert "expected 64" in only_error(world)


def test_signed_by_mismatch(world):
    world.add_plugin(world.plugin_config(signedBy="someone"))
    assert "signedBy" in only_error(world)


def test_plugin_version_mismatch(world):
    world.add_plugin(world.plugin_config(version="2.0.0"))
    assert "config version" in only_error(world)


def test_invalid_dll_asset_name(world):
    world.add_plugin(world.plugin_config(dllAssetName="../p.dll"))
    assert "dllAssetName" in only_error(world)


def test_plugin_without_publisher_key_fails(world):
    world.add_plugin()
    world.sources = {}
    world.index.pop("publisher")
    assert "not the official Reeve key" in only_error(world)


def test_publisher_key_must_be_the_official_one(monkeypatch):
    other = Ed25519PrivateKey.generate()
    block = {"publicKeyEd25519": public_b64(other), "signedBy": "reeve"}
    errors = vi.verify({"entries": [], "publisher": block}, {"publisher": block})
    assert errors == ["publisher in sources.json is not the official Reeve key signed by 'reeve'"]


def test_official_key_constant_and_signed_by():
    assert vi.OFFICIAL_PUBLIC_KEY == "cBRVRW8USjsP1GEff8x7fynepDJlyamt4Y05VY2//I8="
    assert vi.OFFICIAL_SIGNED_BY == "reeve"
    assert vi.official_key() is not None


def test_signed_by_other_than_official_refused(monkeypatch):
    block = {"publicKeyEd25519": vi.OFFICIAL_PUBLIC_KEY, "signedBy": "someone"}
    assert vi.verify({"entries": [], "publisher": block}, {"publisher": block})


def test_garbage_config_is_an_error_not_a_traceback(world):
    world.add_plugin({"version": "1.0.0", "dllAssetName": "p.dll", "builds": [5]})
    assert "builds[0]" in only_error(world)


def test_widget_missing_bundle_file(world):
    world.add_widget(files={"manifest.json": b"{}"})
    assert "no member 'bundle.js'" in only_error(world)


def test_widget_id_mismatch(world):
    world.add_widget({"id": "other", "version": "1.0.0", "manifestFile": "manifest.json", "bundleFiles": ["bundle.js"]})
    assert "config id" in only_error(world)


def test_widget_empty_bundle_files(world):
    world.add_widget({"id": "w", "version": "1.0.0", "manifestFile": "manifest.json", "bundleFiles": []})
    assert "bundleFiles" in only_error(world)


def test_blueprint_checksum_mismatch(world):
    world.add_blueprint(checksum="sha256:" + "0" * 64)
    assert "differs from entry digest" in only_error(world)


def test_blueprint_file_hash_mismatch(world):
    world.add_blueprint()
    world.net.http[FILE_URL] = b"changed"
    assert "hashes to" in only_error(world)


def test_blueprint_version_mismatch(world):
    world.add_blueprint(version="2.0.0")
    assert "catalogue version" in only_error(world)


def test_blueprint_missing_id(world):
    world.add_blueprint(id="other")
    assert "not listed" in only_error(world)


@pytest.mark.parametrize("file", ["../x.json", "/etc/passwd", "a/../b.json"])
def test_blueprint_unsafe_file(world, file):
    world.add_blueprint(file=file)
    assert "not a relative path" in only_error(world)


def test_blueprint_catalogue_fetched_once_per_repository(world, monkeypatch):
    world.add_blueprint()
    world.index["entries"].append(dict(world.index["entries"][0]))
    calls = []
    original = world.net.get
    monkeypatch.setattr(bi, "http_get", lambda url, headers=None: (calls.append(url), original(url, headers))[1])
    assert world.errors() == []
    assert calls.count(CATALOGUE_URL) == 1


def test_unsupported_type(world):
    world.index["entries"].append({"type": "theme", "id": "t", "source": "oci"})
    assert "unsupported type" in only_error(world)


def test_publisher_mismatch(world):
    world.add_blueprint()
    world.index["publisher"]["signedBy"] = "other"
    assert world.errors() == ["publisher in index.json differs from publisher in sources.json"]


def test_every_failing_entry_is_reported(world):
    world.add_plugin(world.plugin_config(version="2.0.0"))
    world.add_widget(files={"manifest.json": b"{}"})
    world.add_blueprint(version="2.0.0")
    assert len(world.errors()) == 3


def test_ref_tag_must_equal_version(world):
    entry = world.add_plugin()
    entry["ref"] = f"ghcr.io/{PLUGIN_PATH}:1.0.1"
    assert "differs from version" in only_error(world)


def redirect(location):
    return bi.Response(307, {"location": location}, b"")


def test_blob_redirect_drops_authorization_on_other_host_and_keeps_it_on_same_host(monkeypatch):
    net = Net(monkeypatch)
    url = "https://ghcr.io/v2/x/y/blobs/sha256:" + "a" * 64
    challenge = bi.Response(401, {"www-authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'}, b"")
    net.blobs[url] = challenge
    monkeypatch.setattr(bi, "_bearer_token", lambda u, c: "tok")
    answers = iter([challenge, redirect("https://ghcr.io/other"), redirect(OTHER_HOST), bi.Response(200, {}, b"data")])
    net.blob = lambda u, h: (net.blob_calls.append((u, dict(h))), next(answers))[1]
    monkeypatch.setattr(vi, "blob_transport", net.blob)
    assert vi.fetch_blob(url) == b"data"
    sent = {u: h for u, h in net.blob_calls}
    assert net.blob_calls[0][1] == {}
    assert net.blob_calls[1][1] == {"Authorization": "Bearer tok"}
    assert sent["https://ghcr.io/other"] == {"Authorization": "Bearer tok"}
    assert sent[OTHER_HOST] == {}


def test_non_https_redirect_refused(monkeypatch):
    net = Net(monkeypatch)
    url = "https://ghcr.io/v2/x/y/blobs/sha256:" + "a" * 64
    net.blobs[url] = redirect("http://evil.example/blob")
    with pytest.raises(vi.VerifyError, match="non-https"):
        vi.fetch_blob(url)


def test_redirect_loop_refused(monkeypatch):
    net = Net(monkeypatch)
    url = "https://ghcr.io/v2/x/y/blobs/sha256:" + "a" * 64
    net.blobs[url] = redirect(url)
    with pytest.raises(vi.VerifyError, match="too many redirects"):
        vi.fetch_blob(url)


def test_blob_over_cap_refused(monkeypatch):
    net = Net(monkeypatch)
    monkeypatch.setattr(vi, "BLOB_CAP_BYTES", 4)
    url = "https://ghcr.io/v2/x/y/blobs/sha256:" + "a" * 64
    net.blobs[url] = bi.Response(200, {}, b"12345")
    with pytest.raises(vi.VerifyError, match="larger than"):
        vi.fetch_blob(url)


def run_main(monkeypatch, world, capsys):
    monkeypatch.setattr(vi.bi, "INDEX_PATH", _Path(world.index))
    monkeypatch.setattr(vi.bi, "SOURCES_PATH", _Path(world.sources))
    with pytest.raises(SystemExit) as raised:
        vi.main()
    return raised.value.code, capsys.readouterr().err


class _Path:
    def __init__(self, document):
        self.document = document

    def read_text(self, encoding=None):
        return json.dumps(self.document)


def test_main_exit_one_and_every_error_printed(monkeypatch, world, capsys):
    world.add_plugin(world.plugin_config(version="2.0.0"))
    world.add_blueprint(version="2.0.0")
    code, err = run_main(monkeypatch, world, capsys)
    assert code == 1
    assert "ERROR: plugin p:" in err and "ERROR: blueprint b:" in err


def test_main_success_message_and_exit_zero(monkeypatch, world, capsys):
    world.add_blueprint()
    monkeypatch.setattr(vi.bi, "INDEX_PATH", _Path(world.index))
    monkeypatch.setattr(vi.bi, "SOURCES_PATH", _Path(world.sources))
    vi.main()
    assert capsys.readouterr().err == "Verified 1 entries\n"


@pytest.mark.parametrize("name", ["/p.dll", "./p.dll", "a\\p.dll", "a//p.dll", "a/./p.dll", "../p.dll", "a/../p.dll", "/"])
def test_unclean_member_name_refused(name):
    with pytest.raises(vi.VerifyError, match="not a clean relative path"):
        vi.tar_files(tar_bytes({name: b"x"}))


def test_directory_member_with_trailing_slash_allowed():
    assert vi.tar_files(tar_bytes({"net11.0/": None, "net11.0/p.dll": DLL}))["net11.0/p.dll"] == DLL


def test_duplicate_member_names_refused():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for content in (b"one", b"two"):
            info = tarfile.TarInfo("p.dll")
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    with pytest.raises(vi.VerifyError, match="two members"):
        vi.tar_files(buffer.getvalue())


def test_compressed_layer_refused():
    import gzip

    with pytest.raises(vi.VerifyError, match="not a readable tar"):
        vi.tar_files(gzip.compress(tar_bytes({"p.dll": DLL})))


def test_plugin_with_unclean_layer_is_an_entry_error(world):
    world.add_plugin(files={"./net11.0/p.dll": DLL})
    assert "clean relative path" in only_error(world)


def test_manifest_with_two_layers_refused(world):
    def mutate(manifest):
        manifest["layers"].append(dict(manifest["layers"][0]))

    world.add_plugin(mutate_manifest=mutate)
    assert "exactly one layer" in only_error(world)


def test_manifest_without_layers_refused(world):
    world.add_plugin(mutate_manifest=lambda manifest: manifest.update(layers=[]))
    assert "exactly one layer" in only_error(world)


def test_layer_media_type_must_be_reeve(world):
    def mutate(manifest):
        manifest["layers"][0]["mediaType"] = "application/vnd.oci.image.layer.v1.tar"

    world.add_plugin(mutate_manifest=mutate)
    assert "does not start with" in only_error(world)


def test_layer_media_type_prefix_is_case_insensitive(world):
    def mutate(manifest):
        manifest["layers"][0]["mediaType"] = "Application/VND.Reeve.plugin.layer.v1.tar"

    world.add_plugin(mutate_manifest=mutate)
    assert world.errors() == []


@pytest.mark.parametrize("field,value", [
    ("sha256", "a" * 64), ("signature", "x"), ("minBackendVersion", "1.0.0"), ("compatibility", {}),
    ("MinBackendVersion", "1.0.0"),
])
def test_top_level_field_beside_builds_refused(world, field, value):
    world.add_plugin(world.plugin_config(**{field: value}))
    assert "beside the top-level" in only_error(world)


def test_wasm_loader_with_builds_refused(world):
    world.add_plugin(world.plugin_config(loader=" WASM "))
    assert "WebAssembly" in only_error(world)


def test_unknown_build_field_refused(world):
    config = world.plugin_config()
    config["builds"][0]["extra"] = 1
    world.add_plugin(config)
    assert "unknown field 'extra'" in only_error(world)


@pytest.mark.parametrize("framework", ["net0.0", "net1000.0", "net11", "net11.0.1", "net01.0", "netcoreapp3.1", " net11.0"])
def test_bad_target_framework_refused(world, framework):
    config = world.plugin_config()
    config["builds"][0]["targetFramework"] = framework
    world.add_plugin(config, files={f"{framework}/p.dll": DLL})
    assert "targetFramework" in only_error(world)


def test_duplicate_target_framework_refused(world):
    config = world.plugin_config()
    config["builds"].append(dict(config["builds"][0]))
    world.add_plugin(config)
    assert "two builds declare" in only_error(world)


@pytest.mark.parametrize("floor", [5, "abc", "1.2.3.4", ""])
def test_bad_min_backend_version_refused(world, floor):
    config = world.plugin_config()
    config["builds"][0]["minBackendVersion"] = floor
    world.add_plugin(config)
    assert "minBackendVersion" in only_error(world)


def test_valid_min_backend_version_accepted(world):
    config = world.plugin_config()
    config["builds"][0]["minBackendVersion"] = "v1.2-rc.1"
    world.add_plugin(config)
    assert world.errors() == []


def test_http_exception_in_blob_fetch_is_a_verify_error(monkeypatch):
    import http.client

    class Opener:
        def open(self, request, timeout=None):
            raise http.client.IncompleteRead(b"")

    monkeypatch.setattr(vi, "_OPENER", Opener())
    with pytest.raises(vi.VerifyError):
        vi.blob_transport("https://ghcr.io/x", {})


def test_deeply_nested_json_is_a_verify_error(monkeypatch):
    def too_deep(*args, **kwargs):
        raise RecursionError
    monkeypatch.setattr(vi.json, "loads", too_deep)
    with pytest.raises(vi.VerifyError, match="nested too deeply"):
        vi._load_json(b"[[]]", "config")


def test_duplicate_json_keys_refused():
    with pytest.raises(vi.VerifyError, match="duplicate key"):
        vi._load_json(b'{"a": 1, "a": 2}', "config")


def test_duplicate_key_in_config_blob_is_an_entry_error(world):
    world.add_plugin()
    config_bytes = json.dumps(world.plugin_config()).encode()
    doubled = b'{"version": "9", ' + config_bytes[1:]
    url = next(u for u in world.net.blobs if u.endswith(sha(config_bytes)))
    del world.net.blobs[url]
    manifest_url = f"https://ghcr.io/v2/{PLUGIN_PATH}/manifests/1.0.0"
    manifest = json.loads(world.net.http[manifest_url])
    manifest["config"]["digest"] = "sha256:" + sha(doubled)
    body = json.dumps(manifest).encode()
    world.net.http[manifest_url] = body
    world.net.add_blob(PLUGIN_PATH, doubled)
    world.index["entries"][0]["digest"] = "sha256:" + sha(body)
    assert "duplicate key" in only_error(world)


def test_entry_without_id_or_type_is_an_entry_error(world):
    world.index["entries"].extend([{"type": "plugin"}, {"id": "x"}, 5])
    errors = world.errors()
    assert len(errors) == 3
    assert any("id is not a non-empty string" in e for e in errors)
    assert any("type is not a non-empty string" in e for e in errors)


def test_unexpected_exception_becomes_error_line_for_that_entry(world, monkeypatch):
    world.add_blueprint()
    world.add_widget()

    def boom(entry, key, catalogues):
        raise RuntimeError("boom")

    monkeypatch.setattr(vi, "verify_blueprint", lambda entry, catalogues: boom(entry, None, catalogues))
    errors = world.errors()
    assert len(errors) == 1 and "blueprint b: unexpected RuntimeError: boom" in errors[0]


def test_redirect_keeps_authorization_only_for_the_same_host_and_port(monkeypatch):
    net = Net(monkeypatch)
    url = "https://ghcr.io/v2/x/y/blobs/sha256:" + "a" * 64
    challenge = bi.Response(401, {"www-authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'}, b"")
    monkeypatch.setattr(bi, "_bearer_token", lambda u, c: "tok")
    answers = iter([challenge, redirect("https://ghcr.io:8443/other"), bi.Response(200, {}, b"data")])
    monkeypatch.setattr(vi, "blob_transport", lambda u, h: (net.blob_calls.append((u, dict(h))), next(answers))[1])
    assert vi.fetch_blob(url) == b"data"
    assert net.blob_calls[-1] == ("https://ghcr.io:8443/other", {})


@pytest.mark.parametrize("member_type", [tarfile.CONTTYPE, tarfile.GNUTYPE_SPARSE])
def test_dll_stored_as_other_file_type_is_not_a_regular_file(world, member_type):
    world.add_plugin(files={"net11.0/p.dll": (member_type, DLL)})
    assert "not a regular file" in only_error(world)


def test_widget_file_stored_as_contiguous_type_refused(world):
    world.add_widget(files={"manifest.json": b"{}", "bundle.js": (tarfile.CONTTYPE, b"x")})
    assert "not a regular file" in only_error(world)


def test_widget_config_keys_equal_ignoring_case_refused(world):
    config = {"id": "w", "version": "1.0.0", "manifestFile": "manifest.json", "bundleFiles": ["bundle.js"],
              "BundleFiles": ["bundle.js"]}
    world.add_widget(config)
    assert "duplicate key" in only_error(world)


def test_plugin_config_keys_equal_ignoring_case_refused(world):
    config = world.plugin_config()
    config["DllAssetName"] = "p.dll"
    world.add_plugin(config)
    assert "duplicate key" in only_error(world)


def flat_config(world, **extra):
    digest = sha(DLL)
    return {"version": "1.0.0", "dllAssetName": "p.dll", "sha256": digest,
            "signature": sign(world.private, digest), **extra}


@pytest.mark.parametrize("floor", ["abc", "1.2.3.4", "2147483648", "1.99999999999", "1.2.2147483648-rc"])
def test_flat_plugin_bad_min_backend_version_refused(world, floor):
    world.add_plugin(flat_config(world, minBackendVersion=floor), {"p.dll": DLL})
    assert "minBackendVersion" in only_error(world)


def test_flat_plugin_bad_min_backend_version_refused_in_any_case(world):
    world.add_plugin(flat_config(world, MinBackendVersion="abc"), {"p.dll": DLL})
    assert "minBackendVersion" in only_error(world)


def test_flat_plugin_bad_min_app_version_refused(world):
    world.add_plugin(flat_config(world, compatibility={"minAppVersion": "x"}), {"p.dll": DLL})
    assert "minAppVersion" in only_error(world)


@pytest.mark.parametrize("floor", ["2147483647.0.0", "v1.2-rc.1", "", "  ", 5, None])
def test_flat_plugin_valid_or_ignored_min_backend_version_accepted(world, floor):
    world.add_plugin(flat_config(world, minBackendVersion=floor), {"p.dll": DLL})
    assert world.errors() == []


def test_listed_build_version_above_int32_refused(world):
    config = world.plugin_config()
    config["builds"][0]["minBackendVersion"] = "1.0.2147483648"
    world.add_plugin(config)
    assert "minBackendVersion" in only_error(world)
