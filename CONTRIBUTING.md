# Contributing

## Requirements

Python 3.10 or later. The builder and the verifier use only the standard library; the tests need the packages in
`.github/ci-requirements.txt`. The verifier and the tests run the `openssl` command line, version 3.5 or newer
(Ubuntu 26.04), because plugin signatures are ML-DSA-65.

## Testing

```bash
pip install -r .github/ci-requirements.txt
python3 -m pytest tools -v
```

The tests replace every network call with fixtures and run offline.

## Building the index locally

```bash
python3 tools/build_index.py
python3 tools/verify_index.py
git diff index.json
```

The builder reads `ghcr.io` and `raw.githubusercontent.com` anonymously. It writes `index.json` only when every
source resolved. Otherwise it prints one `ERROR:` line per problem and exits with status 1, leaving `index.json`
as it was. [docs/index-format.md](docs/index-format.md#build-errors) explains the messages. The verifier downloads
every listed artifact, prints one `ERROR:` line per failed entry and exits with status 1, or prints
`Verified <n> entries`. [docs/index-format.md](docs/index-format.md#verification) lists what it checks.

## Adding or removing an entry

1. Publish the artifact first. A plugin or widget needs a public package on `ghcr.io` with at least one `X.Y.Z`
   tag; a blueprint repository needs a `reeve-blueprints.json` at its root.
2. Add the item to `sources.json` (see [docs/index-format.md](docs/index-format.md#sourcesjson)), or delete it
   to remove the entry.
3. Run `python3 tools/build_index.py` and `python3 tools/verify_index.py` and check the new entry in
   `index.json`.
4. Commit `sources.json` and `index.json` together and open a pull request.

The index lists only public artifacts that work with the current Reeve release.

## The daily refresh

The [Refresh](.github/workflows/refresh.yml) workflow runs every day at 04:23 UTC and can be started by hand from
the Actions tab. It has two jobs. `build` has a read-only token that is not kept in the checkout: it runs the
tests, rebuilds `index.json`, verifies every entry and uploads the file as an artifact. `publish` runs only after
`build` succeeded, installs and runs nothing from the network, and has the write token. It downloads the artifact
and, if the file changed, pushes it to the `refresh-index` branch, opens a pull request titled "Refresh resource
index" and merges it at once, so `main` updates without a maintainer. The merge names the pushed commit, so only
that commit is merged, and only if `main` has not moved since the build started. A merge from another pull
request can still land in the short window after that check; the next run's build checks it again. A failed
build or verification publishes nothing, and the next run tries again. If `main` is already up to date, the
workflow closes a leftover refresh pull request.

A new version with a new digest is the usual change. In the history of merged refresh pull requests, a changed
digest with the same version means the tag was pushed again, and a lower version means the newest tag was deleted.

GitHub does not start other workflows for a pull request that a workflow opened, so CI does not run on the
refresh pull request. The refresh workflow runs the same tests and the verification before it merges. For the
same reason the ruleset on `main` must not require approvals or status checks, or the workflow cannot merge.

The setting "Allow GitHub Actions to create and approve pull requests" (Settings, Actions, General) must be on
for both the organisation and the repository, or the workflow fails when it tries to open the pull request.

GitHub disables scheduled workflows in a public repository after 60 days without activity. If the daily runs stop,
enable the workflow again on the Actions tab.

## Pull requests

Open a pull request against `main`. CI runs the tests and checks that `sources.json` and `index.json` are valid
JSON. Every change to `main` goes through a pull request. Refresh pull requests are merged by the workflow,
other pull requests by a maintainer after review.

CodeRabbit reviews a pull request once, when it is opened against `main`. Later pushes are not reviewed automatically:
comment `@coderabbitai review` to review the commits since the last review, or `@coderabbitai full review` to review the
whole change again. Pull requests from Renovate and `github-actions[bot]`, which include the daily refresh, are skipped.
Its settings live in `.coderabbit.yaml`.

## Releases

There are none. Reeve reads `index.json` from `main`, so a merged change is live for every installation at its
next index sync.
