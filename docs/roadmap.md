# Roadmap

swoosh is one tool for working with a machine addressed by its key. Every verb is the same thing
underneath, a gated byte-stream to a key, with a thin front door per job. Shipped today is ticked; the
rest is planned and lands as it is built.
<!-- CANDIDATE (founder): swoosh reaches a machine by its key. A ticked item works today; an unticked one is not built. | WHY: "a gated byte-stream to a key" says how the commands are built, not what they do, and "gated" is a retired word (src/bin/swoosh/screen/law.rs:207); "lands as it is built" reads as a schedule the list does not hold -->

> Experimental. The CLI, wire protocol, and identity format will change; not ready for production use.
<!-- CANDIDATE (founder): > Pre-release. The commands, wire protocol and key formats will change, and a new build does not read an old home: start fresh. Not ready for production use. | WHY: the current line is true; "identity" is a retired word (src/bin/swoosh/screen/law.rs:205) and the start-fresh rule (CHANGELOG.md:5) is missing; same words as the README line -->

## Shipped

- [x] `serve` be online, publish gated services under a persisted key; `--expires` bounds its own life
- [x] `ping` round-trip time to a peer, `ping(8)`-shaped
- [x] `speed` throughput to a peer, `iperf`-shaped, one direction or `--bidir`
- [x] `status` connection path to a peer: direct vs relayed
- [x] `service` read a peer's served services and their gates
<!-- CANDIDATE (founder): - [x] `service` show or change what this machine serves; `status me/<name>` lists what one of your devices serves | WHY: STALE. `service` no longer reads another machine's services; it shows and changes this machine's own (tests/tree.txt:26-41, CHANGELOG Unreleased "swoosh service add, rm, on and off") -->
- [x] `contact` a local address book (`add` / `signet` / `ls` / `rm`), petname resolution everywhere
<!-- CANDIDATE (founder): - [x] `contact` save or remove another person's key under a name (`add` / `rm`); `status` lists your contacts | WHY: STALE. `signet` and `ls` no longer exist (tests/tree.txt:104-112); `status` prints a `contacts` block (CHANGELOG Unreleased "swoosh status prints blocks"); "petname" is a retired word -->
- [x] `status` print this machine's key and what it is, minting a key if absent
<!-- CANDIDATE (founder): - [x] `key` show this machine's key, making it first if there is none | WHY: STALE. `status` no longer makes a key; `swoosh key` does (tests/tree.txt:113, CHANGELOG Unreleased "swoosh key shows this machine's key"). Or remove the row: the `status` row above already covers `status` -->
- [x] `invite add` / `adopt` enroll a second machine under your signet via a signed invite
<!-- CANDIDATE (founder): - [x] `invite` and `join` add a second machine as one of your devices, from an invite | WHY: STALE. `invite add` and `adopt` no longer exist; the commands are `invite <name> <key>` or `--new-key`, and `join` (tests/tree.txt:139-157, CHANGELOG Unreleased "swoosh invite adds one of your devices"); "signet" and "enroll" are retired words -->
- [x] `ssh` open an ssh session to a peer over the overlay
- [x] `forward` forward a machine's service to a local port or stdout
- [x] `send` push a file or directory to a peer
- [x] `proxy` get a local URL that reaches a site through a machine you name
- [x] `sync` bring your device list up to date with your other devices, both ways
- [x] `share` a link to one service, for anyone or bound to a machine or a person's root, and shorter copies of a link
- [x] `revoke` take back a link, one of your devices, or everything you shared with a contact
- [x] `stop` stop swoosh serve here or on one of your own devices

## Planned

- [ ] **A daemon.** A background node so `service` can read your own node, names resolve without a
  running `serve`, and the grants a node was handed are remembered instead of presented each dial.
- [ ] **A people group.** Name a set of people and grant the whole group one service at once, instead of
  granting each member.
- [ ] `send` more sources: the same verb for piped stdin, the clipboard, or a fetched URL's result.
- [ ] `ssh config`: emit ssh `Host` aliases for devices that advertise ssh.
- [ ] A machine group (`cluster`): name a local set of machines and share the whole group as one capability link.
- [ ] `run`: run code at a peer addressed by its key.
- [ ] Names that resolve: type `ssh desk.alice` into any app.

## Next

- [Getting started](getting-started.md) what works today, in two minutes.
- [Use cases](use-cases/README.md) the shipped verbs in real tasks.
