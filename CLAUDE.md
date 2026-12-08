# CLAUDE.md

This file guides Claude Code and contributors working in this repository. [README.md](README.md) introduces the index,
[CONTRIBUTING.md](CONTRIBUTING.md) covers testing, adding an entry and the daily refresh, and
[docs/index-format.md](docs/index-format.md) describes both files, the builder and the verifier.

## What this repository is

The official Reeve resource index: a hand-edited `sources.json`, the generated `index.json`, a Python builder and a
verifier. Every Reeve installation ([reeve-iot/reeve](https://github.com/reeve-iot/reeve)) reads `index.json` raw from
`main`, so a merged change is live at the next index sync. The index lists public plugins and widgets published on
`ghcr.io` and public blueprint repositories.

## Build and test

```bash
pip install -r .github/ci-requirements.txt
python3 -m pytest tools -v
python3 tools/build_index.py
python3 tools/verify_index.py
```

The verifier and the tests need `openssl` 3.5 or newer for ML-DSA-65.
The tests are offline and replace every network call with fixtures. The builder and the verifier read `ghcr.io` and
`raw.githubusercontent.com` anonymously. A daily workflow rebuilds and verifies the index and merges a refresh pull
request on its own; [CONTRIBUTING.md](CONTRIBUTING.md#the-daily-refresh) explains it.

## Rules to read before changing code

- `index.json` is generated. Never edit it by hand: change `sources.json` or the tools. Both files stay at the
  repository root, where Reeve reads them.
- Only public artifacts that work with the current Reeve release are listed.
- The build is all-or-nothing: it writes `index.json` only when every source resolved, and the verifier re-checks every
  entry against the published artifacts before a refresh is merged. Never list an entry without a digest.
- Registry and repository content is untrusted. Validate digests before using them in a URL, report malformed fields as
  errors rather than tracebacks, refuse redirects for manifests and tag lists, and never send credentials to another
  host.
- The builder uses the Python standard library only, and its output is deterministic: sorted entries and no timestamp.

## Engineering principles

Refuse rare cases instead of building mechanisms for them. The code does not have to survive every misuse: whoever
sets out to break an installation will manage it, and what matters is that the damage is noticed early and named in
plain words. Before adding a fallback, recovery path, retry, second check, compatibility shim or tolerant reader, ask
how often the case really occurs. If it is extremely rare, or only hand-crafted input reaches it, detect it, refuse it
with a clear error that says what the operator can do, and document the refusal. Stopping is a valid outcome; the
system does not have to recover from everything. When the choice is between a cheap detection with a refusal and heavy
machinery or a hopeful rescue, choose the refusal.

Source code carries no comments. Do not add any, including the explanatory comments a generated change tends to
carry: names, types and tests carry the meaning, and the documentation carries what code cannot show. The exceptions
are tool and compiler directives, documentation comments on the public API of published packages, and licence
headers of vendored files.

When review finds a serious defect, fix its cause and every other place that relies on the same assumption, not only
the line that showed it. When a plan disagrees with the code, the code wins.

Never claim a build or a test passed without the output that shows it. If you could not run something, say so.

## Tests

A test proves behaviour, never a value: assert what the code does, not that a constant holds its literal or that a
file contains a line. A new behaviour gets a unit test, and no test touches a live registry. No fixed sleeps and no
wall-clock assertions; use fake time or an awaited signal.

## Documentation

Update the documentation a change affects in the same pull request, including the error table in
[docs/index-format.md](docs/index-format.md) when a message changes. Describe the system as it is now, without history.
Use no internal hostnames, private addresses, home paths or credentials, in docs or anywhere else in a diff. Do not
commit plans, task lists, notes or scratch files.

## Pull requests

Open a pull request against `main` when the branch is finished and its tests pass, and push follow-up commits rather
than force-pushing during review. Leave the Claude Code session link out of pull request descriptions, comments and
reviews, and end a description written by Claude with:

`🤖 Generated with [Claude Code](https://claude.com/claude-code)`
