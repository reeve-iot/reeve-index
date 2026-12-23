import base64
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import plugin_signature as ps

VECTOR = pathlib.Path(__file__).resolve().parent / "testdata" / "sdk-vector"


def vector(name):
    return (VECTOR / name).read_text(encoding="utf-8")


def canonical(text, framework=None):
    return ps.canonicalize(text, framework).decode("utf-8")


def test_vector_manifest_digests_equal_the_sdk_digests():
    assert ps.manifest_digest(vector("manifest.json"), "net11.0") == vector("manifest-digest.txt")
    assert ps.manifest_digest(vector("single-manifest.json")) == vector("single-manifest-digest.txt")


def test_vector_build_signature_verifies():
    payload = ps.build_payload(vector("digest.txt"), vector("manifest-digest.txt"))
    assert ps.verify(vector("public.b64"), payload, vector("signature.b64")) is True


def test_vector_single_file_signature_verifies():
    payload = ps.file_payload(vector("digest.txt"), vector("single-manifest-digest.txt"))
    assert ps.verify(vector("public.b64"), payload, vector("single-signature.b64")) is True


def test_vector_build_signature_is_not_a_single_file_signature_and_the_reverse():
    build = ps.build_payload(vector("digest.txt"), vector("single-manifest-digest.txt"))
    single = ps.file_payload(vector("digest.txt"), vector("manifest-digest.txt"))
    assert ps.verify(vector("public.b64"), single, vector("signature.b64")) is False
    assert ps.verify(vector("public.b64"), build, vector("single-signature.b64")) is False
    assert ps.verify(vector("public.b64"), ps.file_payload(vector("digest.txt"), vector("single-manifest-digest.txt")), vector("signature.b64")) is False


@pytest.mark.parametrize("rid,other", [("linux-x64", "linux-arm64"), ("linux-arm64", "linux-x64")])
def test_native_vector_signature_verifies_for_its_platform_only(rid, other):
    text = vector("native-manifest.json")
    build = next(b for b in json.loads(text)["builds"] if b["runtimeIdentifier"] == rid)
    digests = json.loads(vector("native-digests.json"))
    manifest_digest = ps.manifest_digest(text, rid)
    assert manifest_digest == build["manifestSha256"]
    assert ps.verify(vector("native-public.b64"), ps.build_payload(digests[rid], manifest_digest), build["signature"]) is True
    assert ps.verify(vector("native-public.b64"), ps.build_payload(digests[other], ps.manifest_digest(text, other)), build["signature"]) is False


def test_vector_signature_fails_for_another_build_digest():
    digest = vector("digest.txt")
    other = digest[:-1] + ("1" if digest[-1] == "0" else "0")
    assert ps.verify(vector("public.b64"), ps.build_payload(other, vector("manifest-digest.txt")), vector("signature.b64")) is False


def test_vector_signature_fails_for_a_tampered_manifest():
    manifest = json.loads(vector("manifest.json"))
    manifest["builds"][0]["minSdkVersion"] = "1.3.0"
    tampered = ps.manifest_digest(json.dumps(manifest), "net11.0")
    assert tampered != vector("manifest-digest.txt")
    assert ps.verify(vector("public.b64"), ps.build_payload(vector("digest.txt"), tampered), vector("signature.b64")) is False


def test_vector_signature_fails_for_a_tampered_top_level_field():
    manifest = json.loads(vector("manifest.json"))
    manifest["permissions"]["hosts"] = ["evil.example"]
    tampered = ps.manifest_digest(json.dumps(manifest), "net11.0")
    assert ps.verify(vector("public.b64"), ps.build_payload(vector("digest.txt"), tampered), vector("signature.b64")) is False


def test_vector_signature_fails_with_another_key(other_signer):
    payload = ps.build_payload(vector("digest.txt"), vector("manifest-digest.txt"))
    assert ps.verify(other_signer.public_b64, payload, vector("signature.b64")) is False


def test_other_builds_do_not_change_a_build_digest():
    manifest = json.loads(vector("manifest.json"))
    manifest["builds"][1]["minSdkVersion"] = "1.9.0"
    assert ps.manifest_digest(json.dumps(manifest), "net11.0") == vector("manifest-digest.txt")


def test_signature_and_declared_digest_are_not_part_of_the_digest():
    manifest = json.loads(vector("manifest.json"))
    manifest["signature"] = "x"
    manifest["manifestSha256"] = "y"
    manifest["builds"][0]["signature"] = "z"
    manifest["builds"][0]["manifestSha256"] = "w"
    assert ps.manifest_digest(json.dumps(manifest), "net11.0") == vector("manifest-digest.txt")


def test_members_are_ordered_by_utf16_code_units_and_whitespace_is_dropped():
    assert canonical('{ "b": 1, "a": [ true, null, "x" ], "￿": 2, "\U0001f600": 3 }') == \
        '{"a":[true,null,"x"],"b":1,"\U0001f600":3,"￿":2}'


def test_strings_are_escaped_as_rfc_8785_requires():
    text = '{"s":"\\"\\\\\\/\\b\\f\\n\\r\\t\\u0001\\u001f\\u007f\\u2028\\u00e9"}'
    assert canonical(text) == '{"s":"\\"\\\\/\\b\\f\\n\\r\\t\\u0001\\u001f\u007f é"}'


def test_escaped_and_literal_spellings_have_one_digest():
    assert ps.manifest_digest('{"a":"A\\u00e9"}') == ps.manifest_digest('{"a":"Aé"}')


def test_flat_digest_keeps_nested_signature_members():
    text = '{"a":1,"signature":"s","manifestSha256":"d","n":{"signature":"kept","manifestSha256":"kept"}}'
    assert canonical(text) == '{"a":1,"n":{"manifestSha256":"kept","signature":"kept"}}'


def test_build_digest_keeps_top_level_and_only_its_own_entry():
    text = ('{"v":1,"signature":"s","manifestSha256":"d","builds":[{"targetFramework":"net10.0","sha256":"x"},'
            '{"targetFramework":"net11.0","sha256":"y","minSdkVersion":"1.4.0","signature":"b","manifestSha256":"e"}]}')
    assert canonical(text, "net11.0") == '{"builds":[{"minSdkVersion":"1.4.0","sha256":"y","targetFramework":"net11.0"}],"v":1}'


def test_native_build_digest_keeps_only_the_entry_of_its_runtime_identifier():
    text = ('{"executable":"p","builds":[{"runtimeIdentifier":"linux-x64","sha256":"x","signature":"b"},'
            '{"runtimeIdentifier":"linux-arm64","sha256":"y","minSdkVersion":"1.14.0","signature":"b","manifestSha256":"e"}]}')
    assert canonical(text, "linux-arm64") == \
        '{"builds":[{"minSdkVersion":"1.14.0","runtimeIdentifier":"linux-arm64","sha256":"y"}],"executable":"p"}'


@pytest.mark.parametrize("text", [
    '{"v":1}',
    '{"builds":[{"targetFramework":"net10.0"}]}',
    '{"builds":[{"targetFramework":"net11.0"},{"targetFramework":"net11.0"}]}',
    '{"builds":"x"}',
])
def test_build_digest_needs_exactly_one_build_with_that_framework(text):
    with pytest.raises(ps.SignatureError):
        ps.manifest_digest(text, "net11.0")


@pytest.mark.parametrize("number", ["0", "-7", "9007199254740991", "-9007199254740991"])
def test_safe_integer_is_kept(number):
    assert canonical('{"n":' + number + "}") == '{"n":' + number + "}"


@pytest.mark.parametrize("number", ["1.5", "1.0", "1e3", "-0", "9007199254740992", "-9007199254740992", "123456789012345678901234567890"])
def test_number_that_is_not_a_safe_integer_is_refused(number):
    with pytest.raises(ps.SignatureError, match="integer"):
        ps.manifest_digest('{"timeout":' + number + "}")


@pytest.mark.parametrize("text", [
    '{"a":1,"a":2}',
    '{"a":1,"\\u0061":2}',
    '{"o":[{"a":1,"a":1}]}',
    '{"signature":1,"signature":2}',
    '{"builds":[{"targetFramework":"net11.0"},{"targetFramework":"net12.0","a":1,"a":2}]}',
])
def test_duplicate_member_name_is_refused_anywhere(text):
    with pytest.raises(ps.SignatureError, match="twice"):
        ps.manifest_digest(text, "net11.0" if "builds" in text else None)


def test_number_in_a_removed_member_is_refused():
    with pytest.raises(ps.SignatureError):
        ps.manifest_digest('{"signature":1.5}')


@pytest.mark.parametrize("text", ["﻿{}", "[]", "5", "{", "", '{"a":NaN}', '{"a":"\\ud800"}'])
def test_text_that_cannot_be_canonicalised_is_refused(text):
    with pytest.raises(ps.SignatureError):
        ps.manifest_digest(text)


@pytest.mark.parametrize("open_,close", [('{"a":', "}"), ("[", "]")])
def test_sixty_four_nested_containers_around_a_scalar_are_accepted(open_, close):
    text = '{"a":' + open_ * 63 + "1" + close * 63 + "}" if open_ == "[" else open_ * 64 + "1" + close * 64
    assert len(ps.manifest_digest(text)) == 64


@pytest.mark.parametrize("open_,close", [('{"a":', "}"), ("[", "]")])
def test_sixty_five_nested_containers_are_refused(open_, close):
    text = '{"a":' + open_ * 64 + "1" + close * 64 + "}" if open_ == "[" else open_ * 65 + "1" + close * 65
    with pytest.raises(ps.SignatureError, match="nested"):
        ps.manifest_digest(text)


@pytest.mark.parametrize("text", [
    '{"a":"\ud800"}',
    '{"a":"\udc00"}',
    '{"\ud800":1}',
    '{"signature":"\ud800"}',
    '{"manifestSha256":"x\udfff"}',
    '{"a":["\ud83d"]}',
    '{"builds":[{"targetFramework":"net11.0","signature":"\ud800"},{"targetFramework":"net12.0"}]}',
])
def test_unpaired_surrogate_is_refused_in_every_name_and_string(text):
    with pytest.raises(ps.SignatureError, match="surrogate"):
        ps.manifest_digest(text, "net11.0" if "builds" in text else None)


def test_surrogate_pair_escape_is_one_character():
    assert canonical('{"a":"\\ud83d\\ude00"}') == '{"a":"\U0001f600"}'


@pytest.mark.parametrize("key,signature,message", [
    ("", "AAAA", "public key"),
    ("%%%", "AAAA", "public key"),
    (base64.b64encode(bytes(32)).decode(), "AAAA", "public key"),
    (None, "AAAA", "public key"),
])
def test_malformed_public_key_is_refused(key, signature, message):
    with pytest.raises(ps.SignatureError, match=message):
        ps.verify(key, b"x", signature)


@pytest.mark.parametrize("signature", ["", "not base64 !!", base64.b64encode(bytes(64)).decode(), vector("signature.b64")[:-8], vector("signature.b64") + "\n"])
def test_malformed_signature_is_refused(signature):
    with pytest.raises(ps.SignatureError, match="signature"):
        ps.verify(vector("public.b64"), b"x", signature)


def test_all_zero_public_key_is_refused_or_does_not_verify():
    key = base64.b64encode(bytes(ps.PUBLIC_KEY_BYTES)).decode()
    try:
        assert ps.verify(key, b"x", vector("signature.b64")) is False
    except ps.SignatureError:
        pass


def test_signature_made_by_openssl_verifies_only_for_its_payload(signer):
    payload = b"payload"
    assert ps.verify(signer.public_b64, payload, signer.sign(payload)) is True
    assert ps.verify(signer.public_b64, b"other", signer.sign(payload)) is False
