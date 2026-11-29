# Security policy

## Reporting a vulnerability

Report privately through GitHub private vulnerability reporting: use **Report a vulnerability** on this
repository's **Security** tab, or open [a new advisory](https://github.com/reeve-iot/reeve-index/security/advisories/new).
Do not open a public issue or pull request for a vulnerability.

Include the affected entry or file, how to reproduce the problem, and what an attacker gains.

## Scope

This repository lists artifacts that other repositories publish. A wrong digest, an entry that points at an
artifact the project did not publish, or a flaw in the builder belongs here. A vulnerability in a plugin, widget or
blueprint belongs to the repository that publishes it, and one in Reeve itself to
[`reeve-iot/reeve`](https://github.com/reeve-iot/reeve/security).

## What Reeve trusts in the index

Reeve refuses an OCI artifact whose manifest does not hash to the digest listed here, and offers no version newer
than the listed one. Plugin signatures are checked against the keys the Reeve installation trusts; the
`publisher` key in the index is only offered to the operator as a candidate and verifies nothing until it is
pinned.
