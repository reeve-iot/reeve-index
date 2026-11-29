# Contributing

## Requirements

Python 3.10 or later. The builder uses only the standard library; the tests need pytest.

## Testing

```bash
pip install -r .github/ci-requirements.txt
python3 -m pytest tools/test_build_index.py -v
```

The tests replace every network call with fixtures and run offline.

## Building the index locally

```bash
python3 tools/build_index.py
git diff index.json
```

The builder reads `ghcr.io` and `raw.githubusercontent.com` anonymously. It writes `index.json` only when every
source resolved. Otherwise it prints one `ERROR:` line per problem and exits with status 1, leaving `index.json`
as it was. [docs/index-format.md](docs/index-format.md#build-errors) explains the messages.

## Adding or removing an entry

1. Publish the artifact first. A plugin or widget needs a public package on `ghcr.io` with at least one `X.Y.Z`
   tag; a blueprint repository needs a `reeve-blueprints.json` at its root.
2. Add the item to `sources.json` (see [docs/index-format.md](docs/index-format.md#sourcesjson)), or delete it
   to remove the entry.
3. Run `python3 tools/build_index.py` and check the new entry in `index.json`.
4. Commit `sources.json` and `index.json` together and open a pull request.

The index lists only public artifacts that work with the current Reeve release.

## The daily refresh

The [Refresh](.github/workflows/refresh.yml) workflow runs every day at 04:23 UTC and can be started by hand from
the Actions tab. It runs the tests, rebuilds `index.json` and, if the file changed, pushes it to the
`refresh-index` branch and opens a pull request titled "Refresh resource index", or updates the open one. A
maintainer reviews the diff and merges it. If `main` is already up to date, the workflow closes a leftover
refresh pull request.

A new version with a new digest is the usual change. A changed digest with the same version means the tag was
pushed again, and a lower version means the newest tag was deleted. Check with the publishing repository before
merging either. A refresh pull request closed without merging comes back at the next run while the difference
remains.

GitHub does not start other workflows for a pull request that a workflow opened, so CI does not run on the
refresh pull request. The refresh workflow runs the same tests before it builds.

The setting "Allow GitHub Actions to create and approve pull requests" (Settings, Actions, General) must be on
for both the organisation and the repository, or the workflow fails when it tries to open the pull request.

GitHub disables scheduled workflows in a public repository after 60 days without activity. If the daily runs stop,
enable the workflow again on the Actions tab.

## Pull requests

Open a pull request against `main`. CI runs the tests and checks that `sources.json` and `index.json` are valid
JSON. Every change to `main` goes through a reviewed pull request.

## Releases

There are none. Reeve reads `index.json` from `main`, so a merged change is live for every installation at its
next index sync.
