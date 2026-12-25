# Index format

This page describes `sources.json`, how the builder resolves it, and the `index.json` it writes.

## sources.json

```json
{
  "publisher": {
    "name": "reeve",
    "publicKeyMlDsa65": "<base64 of 1952 bytes>",
    "signedBy": "reeve"
  },
  "plugins": [
    { "id": "bluetooth", "repository": "ghcr.io/reeve-iot/reeve-plugin-bt" }
  ],
  "widgets": [
    { "id": "energy-monitor", "repository": "ghcr.io/reeve-iot/reeve-widgets/energy-monitor" }
  ],
  "blueprints": [
    { "repo": "https://github.com/reeve-iot/reeve-blueprints", "ref": "main" }
  ]
}
```

| Key | Meaning |
|---|---|
| `publisher` | Optional. The key Reeve offers the operator as a candidate for the plugin repositories this index creates. `publicKeyMlDsa65` is required: base64 of the 1952 raw bytes of an ML-DSA-65 public key. `name` and `signedBy` are optional, at most 200 characters each |
| `plugins` | Plugins published as OCI artifacts. Each item has exactly `id` and `repository` |
| `widgets` | Widgets published as OCI artifacts, one repository per widget. Each item has exactly `id` and `repository` |
| `blueprints` | Blueprint repositories. Each item has `repo` and an optional `ref` (branch, default `main`) |

An `id` starts with a lower-case letter or digit and uses lower-case letters, digits, `.`, `_` and `-`, at most
200 characters. `repository` is the full package path on `ghcr.io`, without a tag or digest, for example
`ghcr.io/reeve-iot/reeve-plugin-bt`, at most 200 characters. `ghcr.io` is the only OCI registry a default Reeve
installation allows. `repo` is the repository URL, `https://github.com/<owner>/<name>`. Any other key is an error,
including one inside `publisher`.

## How the builder resolves a source

Plugins and widgets:

1. List the repository's tags on `ghcr.io`, anonymously.
2. Take the highest tag of the form `X.Y.Z`, compared by number, so `1.10.0` is newer than `1.9.0`. Tags such as
   `latest`, `v1.2.3`, `01.2.0` or `1.2.3-rc.1` are ignored.
3. Fetch that tag's manifest and record the sha256 of the manifest bytes as the digest. The manifest must be a
   single image manifest, not an image index, with the config media type
   `application/vnd.reeve.plugin.config.v1+json` for a plugin or `application/vnd.reeve.widget.config.v1+json`
   for a widget.

Blueprints: fetch `https://raw.githubusercontent.com/<owner>/<name>/<ref>/reeve-blueprints.json` and emit one entry
per blueprint it lists.

## index.json

```json
{
  "schemaVersion": 1,
  "publisher": {
    "name": "reeve",
    "publicKeyMlDsa65": "<base64 of 1952 bytes>",
    "signedBy": "reeve"
  },
  "entries": [
    {
      "type": "blueprint",
      "id": "close-cover",
      "source": "raw",
      "repo": "https://github.com/reeve-iot/reeve-blueprints",
      "ref": "main",
      "version": "1.0.0",
      "digest": "sha256:<hex>"
    },
    {
      "type": "plugin",
      "id": "bluetooth",
      "source": "oci",
      "ref": "ghcr.io/reeve-iot/reeve-plugin-bt:1.0.0",
      "version": "1.0.0",
      "digest": "sha256:<hex>"
    }
  ]
}
```

`publisher` appears only when `sources.json` declares it. Entries are sorted by `type`, then `id`. The file has no
timestamp, so an unchanged input gives an identical file.

| Field | Plugin and widget | Blueprint |
|---|---|---|
| `type` | `plugin` or `widget` | `blueprint` |
| `id` | The `id` from `sources.json` | The blueprint id from `reeve-blueprints.json` |
| `source` | `oci` | `raw` |
| `ref` | `<repository>:<version>` | The branch |
| `repo` | Not present | The repository URL from `sources.json` |
| `version` | The newest `X.Y.Z` tag | The blueprint's `version` |
| `digest` | sha256 of the tag's manifest | The blueprint's `checksum` |

An entry does not say what a plugin version runs on. The config of the artifact at `ref`, which `digest` pins, does:
each item of its `builds` names a .NET framework as `targetFramework`, or, for a native plugin (a program written in
Rust, C or another language), a platform as `runtimeIdentifier`: `linux-x64` or `linux-arm64`.

What Reeve does with an entry:

- A plugin or widget `version` is the newest version Reeve offers. Reeve shows no newer tag. A widget is installed
  at exactly this version.
- Reeve hashes the manifest it receives for the listed version and refuses that version when the hash differs from
  `digest`.
- For blueprints Reeve reads the catalogue from `repo` at branch `ref`. It checks each blueprint against the
  checksum in that catalogue, not against the index.
- The `publisher` key verifies nothing until an operator pins it. Plugin signatures are checked against the keys
  the installation trusts, which include the official `reeve` key.

## Verification

`python3 tools/verify_index.py` checks `index.json` against what is published, the way Reeve checks it on
install. It never writes files. It refuses to run unless `publisher` in `sources.json` is Reeve's official key
(the `publicKeyMlDsa65` in this repository's `sources.json`, signed by `reeve`), and `publisher` in `index.json` must equal it.
Config blobs, manifests and blueprint catalogues are refused when a JSON object repeats a key.

- Plugin and widget: the manifest of the listed tag hashes to `digest`. It has exactly one layer, whose media type
  starts with `application/vnd.reeve.` (any case). The config and layer blobs match their digests (a config or
  layer digest must be `sha256:` and 64 lower-case hex digits; blobs are at most 64 MiB, and a redirect to another
  host or port is followed without the registry credentials). The layer is an uncompressed tar archive. Every
  member name is a clean relative path (no leading `/` or `./`, no `\`, no empty, `.` or `..` segment) and no name
  appears twice.
- Plugin config: `version` equals the entry's, and `signedBy`, when present, is `reeve`. The config declares exactly one
  of `dllAssetName`, a plain `.dll` file name, for a .NET plugin and `executable`, a plain file name without a leading
  dot, for a native plugin. A native plugin always has `builds` and never a `deployment`. One written in Python says in
  `python` which Python it runs on: either `versions`, a list of one to 8 versions such as `["3.14", "3.15"]` in ascending
  order, or `minimum`, one version. A plugin declares the lowest Reeve SDK version it runs on as
  `minSdkVersion`, a version in every build (at the top level of a config without `builds`). `minBackendVersion` is
  refused wherever it appears: it marks a release built before Reeve SDK 1.4.0, which the current Reeve refuses, and so
  does a `compatibility` block in a config without `builds`.
- Plugin builds: a manifest with `builds` is not WebAssembly (`loader` is not `wasm`) and has no top-level `sha256`,
  `signature`, `minSdkVersion`, `minBackendVersion` or `compatibility`. Each build has only its name, `sha256`,
  `signature`, `manifestSha256` (64 lower-case hex digits, when present) and `minSdkVersion`, and no two builds share a
  name. The name is `targetFramework` beside `dllAssetName`, `netN.0` with N from 1 to 999, and `runtimeIdentifier`
  beside `executable`, `linux-x64` or `linux-arm64`; the two kinds do not mix. Every build is signed. The file named by
  `dllAssetName` or `executable` (under `<build name>/` for a build list) is a regular file in the layer and its sha256
  equals the build's `sha256`. Every native build holds a `reeve-native.json` that names the same `executable`,
  `version` and `python` as the config; a .NET build holds no file of that name at its top.
- Plugin signature: the config blob is the manifest, decoded as UTF-8 without a byte order mark. The manifest digest
  is the lower-case hex SHA-256 of its RFC 8785 (JCS) canonical JSON, taken after the top-level `signature` and
  `manifestSha256` are removed and, for a build, `builds` is replaced by an array that holds only that build's entry
  without its `signature` and `manifestSha256`; so the signature covers every other top-level field and the build's
  own name, `minSdkVersion` and `sha256`, and nothing of the other builds. A number that is not an
  integer within ±2^53, a member name repeated anywhere and nesting deeper than 64 levels are refused. The ML-DSA-65
  signature (FIPS 204, pure mode, empty context; 3309 bytes, base64) verifies with the official key over the UTF-8
  text `reeve-build-v2:<build digest>:<manifest digest>`. The build digest is the lower-case hex SHA-256 of a listing
  with one line `<sha256 hex>  <path>` per regular file of the build (the files under `<build name>/`; paths
  relative to the build, `/` separated, ordered by UTF-8 bytes, without a top-level `reeve-plugin.json` or
  `.artifact-sha256`). A config without `builds` signs `reeve-file-v2:<sha256 hex of the DLL>:<manifest digest>`
  and its layer may hold no file besides the DLL. When a signature fails and the manifest digest differs from
  `manifestSha256`, the error says the manifest was changed after it was signed. The verification runs the
  `openssl` command line (3.5 or newer), which is the only external tool the verifier needs.
- Widget config: `id` and `version` equal the entry's, and `manifestFile` and every `bundleFiles` item are regular
  files in the layer.
- Blueprint: the catalogue at `repo` and `ref` lists the id with the entry's `version` and a `checksum` equal to
  `digest`, and the file it names hashes to that checksum.

Each failed entry prints `ERROR: <type> <id>: <problem>`; an unexpected exception in one entry is reported the same
way. The exit status is 1 if any entry failed, otherwise the last line is `Verified <n> entries`.

## Build errors

The builder resolves every source and reports every problem before it exits. It writes `index.json` only when there
was none.

| Message | Cause |
|---|---|
| `sources.json: unknown key ...`, `... must be an object with exactly 'id' and 'repository'` | A typo or an unsupported field in `sources.json` |
| `... 'id' must match ...` | The id is longer than 200 characters, does not start with a letter or digit, or has upper-case letters, spaces or other characters outside the allowed set |
| `... repository must be a ghcr.io/<path> repository without tag or digest` | The artifact is on another registry, or the value is longer than 200 characters or carries a tag, a digest or upper-case letters |
| `... repo must be https://github.com/<owner>/<name>` | The blueprint repository is not a GitHub URL |
| `... ref must be a plain branch name` | The blueprint `ref` has spaces, `..` or other characters a branch name cannot have |
| `plugin <id>: ... HTTP 403` or `HTTP 404` | The package does not exist on `ghcr.io` or is not public |
| `plugin <id>: ...: no release tag` | The package has no `X.Y.Z` tag yet |
| `... image index refused` | The tag points at a multi-platform image index instead of a single manifest |
| `... config mediaType ..., expected ...` | The repository holds something other than a Reeve plugin or widget, for example a container image |
| `... more than 1000 tags` | The tag list spans several pages |
| `blueprints <repo>: ... HTTP 404` | The branch or the `reeve-blueprints.json` at the repository root does not exist |
| `blueprints <repo>: ... blueprints[<n>] needs non-blank id, version and checksum` | The blueprint catalogue is malformed |
| `duplicate entry <type> <id>` | Two sources give the same id for one type |
| `sources.json 'publisher' ...` | The publisher block is not an object, has an unknown member, a `name` or `signedBy` over 200 characters, or a key that is missing, not base64 or not 1952 bytes |
| `...: redirect to ... refused` | A registry or GitHub answered with a redirect. The builder does not follow redirects |
