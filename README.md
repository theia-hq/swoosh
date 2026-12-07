# swoosh

swoosh reaches a machine by its public key instead of its IP address: ping it, measure the link, ssh
in, send files, reach any service it serves, fetch through it, and share access. You give it a peer's
key (a short
base32 string) and it dials that peer directly, wherever the peer is, across home routers and NATs. No
address to look up and no account.
<!-- CANDIDATE (founder): swoosh reaches a machine by its public key instead of its IP address. With a machine's key you can ping it, measure the connection, ssh in, send files, reach a website through it, and use any service it serves. You can also hand someone one of those services with a link that ends on its own. The key is a short base32 string; it stays the same when the machine changes networks and works across home routers and NATs. There is no account and no address to look up. | WHY: the current lines 3-7 are untrue as written: "dials that peer directly" fails whenever a relay carries the connection, and a firewall that blocks direct paths keeps it relayed (src/reach.rs:353-376, docs/transports.md:17-24); it also says "fetch" (not a command; the verb is `proxy`, tests/tree.txt:79) and "dials", words in RETIRED (src/bin/swoosh/screen/law.rs:204-210). This candidate says no "directly" -->
<!-- CANDIDATE (founder): same as above, then a second paragraph: By default swoosh uses relays and a lookup service that n0 runs. They see your key and your IP address. You can run your own: see docs/transports.md. | WHY: "no account" is true but silent on what a first run depends on; the code defaults to n0's servers (src/transport_tests.rs:272, src/reaching.rs:86; docs/transports.md:8-10); names n0, the operator in the default servers' host names (`relay.n0.iroh.link`, `dns.iroh.link`); the record is made by your machine and stored at the lookup service, so it is not named as n0's -->
<!-- CANDIDATE (founder): same as the first, then a second paragraph: By default swoosh uses relays and a lookup service that someone else runs. They see your key and your IP address. You can run your own: see docs/transports.md. | WHY: the same, without naming the operator -->

A key does not change when a machine moves networks, and the connection is authenticated end to end by
that key, so you reach the machine you meant and no one sits in the middle.
<!-- CANDIDATE (founder): A key does not change when a machine moves networks. The connection is encrypted and authenticated end to end by that key. A relay may carry it. A relay sees both machines' keys and IP addresses, and how much is sent and when; it cannot read or change what is sent, and it can stop the connection. You reach the machine you meant only if the key you were given is right. | WHY: the current lines 11-12 are untrue as written: "no one sits in the middle" fails when a relay carries the connection; it cannot read or change the content, but it sees both ends and can cut it (docs/transports.md:32-40, docs/keys.md:11-14) -->
<!-- CANDIDATE (founder): A key stays the same when a machine moves networks. Connections are encrypted end to end by the key, so a relay that carries one cannot read or change what is sent. It sees both machines' keys and IP addresses, and how much is sent and when, and it can stop the connection. Check that you were given the right key. | WHY: same, shorter -->

> Experimental. The CLI, wire protocol, and identity format will change; not ready for production use.
<!-- CANDIDATE (founder): > Pre-release. The commands, wire protocol and key formats will change, and a new build does not read an old home: start fresh. Not ready for production use. | WHY: "identity" is in RETIRED (law.rs:205); the start-fresh rule is CHANGELOG.md:5 and was missing -->
<!-- CANDIDATE (founder): > Pre-release, not ready for production use. The commands, wire protocol and key formats will change, and a new build does not read an old home: start fresh. A key has no lock until you add one (`swoosh lock passphrase`), and each of your devices can use every service your other devices serve, a shell included where one is served. | WHY: states the defaults the front door was silent on (src/bin/swoosh/commands/join.rs:486 "This machine's key has no lock."; docs/keys.md:73-75); a default `serve` serves only `ping` and `speed`, so a shell exists only on a machine that serves `ssh` (src/serve.rs:99) -->

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/theia-hq/swoosh/main/scripts/install.sh | sh
```

Downloads the right binary for your platform, verifies its checksum (and, with the GitHub CLI, its
build-provenance attestation), and installs it to `~/.local/bin`. Prebuilt for x86_64 and aarch64
Linux and Apple Silicon macOS. Prefer to do it yourself? Grab a binary from the
[releases page](https://github.com/theia-hq/swoosh/releases) and verify it yourself:

```sh
shasum -a 256 -c swoosh-aarch64-macos.sha256   # or sha256sum -c, on Linux
gh attestation verify swoosh-aarch64-macos --repo theia-hq/swoosh
```

## First reach

On the machine you want to reach, open two diagnostics to anyone and note the key it prints:

```sh
swoosh serve --public ping,speed
```

The first `serve` on a machine makes its key, with no lock. `swoosh lock passphrase` adds one.

From another machine, reach it by that key:

```sh
swoosh ping ed01hcq6balrlxwadoj6w5kuws7teeydqwewgekucw2duevh72yu6k2q  # example key; round trip, across NATs
swoosh contact add alice/desk ed01hcq6balrlxwadoj6w5kuws7teeydqwewgekucw2duevh72yu6k2q  # name it once
swoosh ping alice/desk     # then reach it by name
```

The [getting-started guide](docs/getting-started.md) walks this end to end in two minutes.

## Docs

- [Getting started](docs/getting-started.md) zero to your first reach.
- [Share one service](docs/capabilities.md) hand someone one service with a link that ends on its own and can be revoked.
- [Keys](docs/keys.md) the whole model: five nouns, one gate, one trade. Read it early.
<!-- CANDIDATE (founder): - [Keys](docs/keys.md) the whole model: key, device, root, link and contact. Read it early. | WHY: "gate" is a retired word (law.rs:206) and docs/keys.md no longer uses it; its glossary now has five nouns (keys.md:3,144-150) -->
<!-- CANDIDATE (founder): - [Keys](docs/keys.md) the whole model: key, device, root, link and contact, and the one trade between a link for who you named and a link for anyone. Read it early. | WHY: keeps "one trade", which keys.md still has as a heading (keys.md:123) -->
- [Use cases](docs/use-cases/README.md) reach your own devices, give a contractor one service, run a CI
  job, and more.
- [Root backup](docs/root-backup.md) back up the one key you cannot regenerate, and restore it.
- [Commands](docs/reference/commands.md) every verb and flag.
- [Transports](docs/transports.md) · [Troubleshooting](docs/troubleshooting.md) ·
  [Demo](docs/demo.md) · [Roadmap](docs/roadmap.md)

This page describes the default branch; the released docs are at the newest tag.

## Layout

- The CLI (`src/`): `swoosh` itself, one file per command under `src/bin/swoosh/commands`.
- The code behind `ssh`, `ping`, `speed`, file receiving and `proxy` lives in
  [theia-hq/services](https://github.com/theia-hq/services).

## License

MIT OR Apache-2.0. The wordlist swoosh makes passphrases from is the EFF's, under CC BY 3.0 US: see [NOTICE](NOTICE).
