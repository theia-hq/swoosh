# Keys: the whole model, on one page

Read this first. Every other page assumes it. Five nouns cover it: key, device, root, link and contact.

## You are your key

swoosh reaches a machine by its **public key**, not its IP address. A key is a short base32 string like
`ed01hcq6…`. You hand someone your key; they reach you, wherever you are, across home routers and NATs,
with no address to look up. Anyone with your key can look up where your machine is reached while it serves.

An IP address changes: you move networks, your router hands out a new lease. A key does not. Reach a
key and you reach the machine that holds its secret, every time. The connection is encrypted and
authenticated end to end by that key. A relay may carry it; the relay sees who connects to whom, and cannot
read or change what is sent. You reach the machine you meant only if the key you were given is right.

That is the whole promise: **an identity nothing can take from you.** No account, no registrar, no
provider that can revoke your name. The key is yours because you hold the secret behind it.

## <a id="identity-your-signet-and-your-devices"></a>Your root and your devices

### Root

Your **root** is the one key that stands for you. Your first `swoosh invite` makes it on that machine and
asks for its passphrase. The root signs every device you add. It is kept on that machine and nowhere else
until you back it up: see [backing up your root](root-backup.md).

### Device

Each machine you own is a **device**, with its own key, named `me/<name>`. Your laptop, your desktop, a
server: each is a separate device, and your root signs for each.

You do not copy your root onto every machine. Instead you make an invite for each new device, on the machine
that keeps your root. `swoosh invite laptop <key>` adds the device that made `<key>` (`swoosh key` on it
prints the key), and the invite carries no secret. `swoosh invite laptop --new-key` makes a key for a
machine with no console, and the invite carries it: whoever holds that invite is a whole device until its
date, so send it privately and set a short `--expires`. Either way it prints a single `invite:` line to hand
to the new machine.

A device runs 90 days unless you pass `--expires`, from 1h to 365d; see
[`swoosh invite`](reference/commands/invite.md).

The new machine reads the invite with `swoosh join` and becomes one of your devices:

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh join < laptop.invite
This machine is now me/laptop, a device of this root, until 8 Mar 2027:
  root:ed01sm4c3hobultxwwkplaetwvux7rqvc5q5uad7mtwcynhneuulxxca

An invite alone does not prove who sent it.
On the machine that keeps your root, check that swoosh status shows that root.
If it does not, leave this root:
  swoosh leave

This machine's key has no lock.
To lock it with Touch ID:
  swoosh lock touch-id
To lock it with a passphrase:
  swoosh lock passphrase
```

The lock lines show where the key has no lock yet, and offer Touch ID on a Mac only.

An invite does not prove who sent it, so anyone who can swap the message can name their own root. After
joining, compare the root key `join` printed with the `key` row under `your root` in `swoosh status` on the
machine that keeps your root. If they differ, run `swoosh leave`. Until you compare, this machine admits
every device of the root in the invite, so compare before you run `swoosh serve`.

An invite made with `--new-key` also gives the new machine its key, so whoever made the invite may hold that
key too. `swoosh status` and `swoosh key` say when this machine's key came in an invite, and `swoosh leave`
sets it aside.

A device reaches every service your other machines serve, with nothing to set per service. That includes a
shell on any machine that serves `ssh`, so a lost device is revoked, not only replaced. To open one service
instead, to one machine or to every machine of a person's root, use [`swoosh share`](reference/commands.md#share).

## <a id="the-gate"></a>Who gets in

`swoosh serve` checks every connection before it answers. It admits your own devices and whoever a link
made on this machine names, and turns everyone else away. `swoosh serve --admit root:<key>` adds another
root's devices for that run. The check is made on this machine, from signatures:
no server is asked. Opening a service to the public is a deliberate `--public` (see
[public services](use-cases/public-service.md)).

<a id="revocation"></a>`swoosh revoke` takes effect on the machine you run it on, with no restart. A running
`swoosh serve` there refuses the revoked link or device from its next connection, and ends sessions already
open under it. Your other devices stop admitting a revoked device once they have the revoke: where your root
is kept, `swoosh revoke` offers it to them and says which took it, and the rest get it at their next sync.
Until a device has it, that device keeps admitting the revoked one, up to its date. A service opened with
`--public` stays open to anyone, a revoked key included. People who shared with
your root keep admitting your devices until each one's date: tell them. A revoked device needs a new key
(`swoosh leave --new-key`) before it can be invited again.

## Letting other people in

### Contact

A **contact** is another person's key saved under a name that is yours alone: it is not sent anywhere, and
the other person keeps their own names. `swoosh contact add alice root:<key>` saves the root of a person,
which they read from the `key` row under `your root` in `swoosh status` on their own machine and send to
you. Check that key with them by another channel before you save it. Sharing with `alice` then covers every
machine of that root, including ones they add later.
`swoosh contact add alice/laptop <key>` saves one machine.

### <a id="grant"></a>Link

A **link** is a `swoosh:` string that lets whoever it names use one of your services, until a date: 1 hour
unless you pass `--expires`, up to 365d. You make one with `swoosh share <service> <who>`, hand it over, and
the holder presents it when they connect. This machine checks it, and no server is asked. A link for a
person, a machine or a key is safe to send over any channel (chat, a QR code); a link for anyone is not.

There are five ways in, tightest first:

1. **Your own devices.** They join your root once (above). Every service, with nothing to set per service.
2. **One machine, one service:** `swoosh share ssh alice/laptop`. The link works only from that machine's
   key, and it cannot be passed on.
3. **A whole person, one service:** `swoosh share ssh alice`. The link works from every machine of the root
   you saved for alice. `swoosh revoke alice` ends it for all of them at once.
4. **Whoever holds the link:** `swoosh share <service> anyone`. It is refused by what the service is, not
   its name: the shell (`sshd:`), `ping`, `speed` and file receiving (`recv:`). A forward to a local port
   (`tcp:` or `unix:`) is not refused, so that link reaches the port for whoever holds it.
5. **Anyone:** `swoosh serve --public ping,speed`. The named services answer everyone, with no link.

## The one trade

A link is either for who you named, or for anyone. A link for a person, a machine or a key works only from
there and cannot be passed on: a stolen copy is worthless.

A link for anyone works for whoever holds it. Whoever holds an unexpired, un-revoked one can use that one
service until it ends or you revoke it. Only the link's own text revokes it: `swoosh revoke <link>`, so keep
the text. Naming a person or a key does not end it. Send it privately, and keep it short.

## <a id="using-a-grant-you-were-given"></a>Using a link you were given

Everything above is how you hand access out. Using a link someone handed you is the mirror image. A `swoosh:`
link names the machine to reach and the one service it allows, so you pass it in place of a machine on any
command that reaches one, such as `swoosh ping swoosh:…`.

Nothing else is needed. The link works only for that service, and stops when it ends or its maker revokes it.

Your own devices never need a link: being one of your devices gets them in.

## Glossary

| Noun | What it is |
| --- | --- |
| [key](#you-are-your-key) | what names a machine: a public key, `ed01…` |
| [device](#device) | one machine you own; its own key, signed for by your root |
| [root](#root) | the key that stands for you; it signs your devices and stays on one machine |
| [link](#grant) | a `swoosh:` string that lets its holder use one service on the machine that made it; commands name it `<link>` |
| [contact](#contact) | another person's key saved under a name only you use |

## Next

- [Getting started](getting-started.md) run your first reach.
- [Use cases](use-cases/README.md) pick the situation that matches yours.
- [Commands](reference/commands.md) every verb and flag.
