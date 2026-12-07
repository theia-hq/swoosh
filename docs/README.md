# swoosh docs

swoosh reaches a machine by its public key: ping it, measure it, ssh in, send files, reach any service
it serves, fetch through it, and share access, across any network with no address to look up and no
account.
<!-- CANDIDATE (founder): swoosh reaches a machine by its public key: ping it, measure it, ssh in, send files, reach a website through it, use any service it serves, and share access, across any network with no address to look up and no account. By default it uses n0's public relays and lookup service, which see your key and IP address; you can run your own. | WHY: "fetch" is not a command (the verb is `proxy`, tests/tree.txt:79) and is retired (law.rs:205); the default servers are n0's (docs/transports.md:8-10) -->
<!-- CANDIDATE (founder): swoosh reaches a machine by its public key: ping it, measure it, ssh in, send files, reach a website through it, use any service it serves, and share access, across any network with no address to look up and no account. By default it uses public relays and a lookup service that someone else runs, which see your key and IP address; you can run your own. | WHY: the same, without naming the operator -->
These docs take you from your first reach to every command.

These pages describe the default branch; the released docs are at the newest tag.

**Start here:** [Getting started](getting-started.md), then [Keys](keys.md).

## The map

- [Getting started](getting-started.md) zero to your first reach, in two minutes.
- [Share one service](capabilities.md) hand someone one service with a link that ends on its own, or revoke it sooner.
- [Keys](keys.md) the whole model on one page: five nouns, one gate, one trade. Read it early;
  everything else assumes it.
<!-- CANDIDATE (founder): - [Keys](keys.md) the whole model on one page: key, device, root, link and contact. Read it early; everything else assumes it. | WHY: "gate" is retired (law.rs:206) and keys.md no longer uses it; the nouns are named in keys.md:3 -->
- [Root backup](root-backup.md) back up the one key you cannot regenerate, restore it, and what still
  works if you lose it.
- [Use cases](use-cases/README.md) pick the real situation that matches yours, from reaching your own
  laptop to sharing a media box with family.
- [Commands](reference/commands.md) every verb, with an example and the one thing to know, including
  [root](reference/commands/root.md).
- [Services](reference/services.md) what a machine can serve today, who gets in to each, and its limits.
- [Transports](transports.md) how swoosh finds and reaches a machine, and the relay and resolver you can run.
- [Troubleshooting](troubleshooting.md) what a refusal or a failed connection means, and the fix. It has
  more entries for [devices and invites](troubleshooting-devices.md), [your root](troubleshooting-root.md)
  and [serve](troubleshooting-serve.md).
- [Demo](demo.md) admit a second machine by its key, with a stranger refused.
- [Roadmap](roadmap.md) what ships today and what is planned.

## Next

- [Getting started](getting-started.md) if you want to try it now.
- [Keys](keys.md) if you want the model first.
