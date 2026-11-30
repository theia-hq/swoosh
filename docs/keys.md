# Keys: the whole model, on one page

Read this first. Every other page assumes it. It is short on purpose: eight nouns, one gate, and one
trade the math forces on you. Once you hold these, the rest of swoosh is just verbs.

## You are your key

swoosh reaches a machine by its **public key**, not its IP address. A key is a short base32 string like
`ed01hcq6…`. You hand someone your key; they reach you, wherever you are, across home routers and NATs,
with no address to look up.

An IP address changes: you move networks, your router hands out a new lease. A key does not. Reach a
key and you reach the same machine every time, and the link is authenticated end to end by that key, so
you know you reached the machine you meant and no one sits in the middle.

That is the whole promise: **an identity nothing can take from you.** No account, no registrar, no
provider that can revoke your name. The key is yours because you hold the secret behind it.

## Identity: your signet and your devices

Two nouns cover who you are.

### Signet

Your **signet** is your root identity: one key that means "me." It is the key on the machine where you
first ran swoosh. Everything else you own is signed by it. You keep it; you do not hand it out.

It is one file, and nothing else holds a copy: see [signet backup](signet-backup.md) for the sealed
backup to take and what you lose without it.

### Device

Each machine you own is a **device**, with its own key. Your laptop, your desktop, a server: each is a
separate device with a separate key, all vouched for by your one signet.

You do not copy your signet onto every machine. Instead you create an invite for each new device from a
machine that already holds your signet: `swoosh invite laptop --new-key` records the device as `me/laptop`
and prints a single `invite:` line to hand to the new machine. `swoosh invite laptop <key>` does the same
for a key the new machine made itself, and the invite then carries no secret.

An invite lasts 90 days unless you pass `--expires`; see [`swoosh invite`](reference/commands/invite.md).

The new machine reads the invite with `swoosh join` and becomes a device your signet trusts. An invite made
with `--new-key` carries the device's new key, so send it privately:

<!-- live-run: sample output; the root key is cut -->
```console
$ swoosh join
This machine is now me/laptop, a device of this root, until 2027-02-28:
  root:ed017wl7czfj…

An invite alone does not prove who sent it.
On the machine that keeps your root, check that swoosh status shows that key.
If it does not, leave this root:
  swoosh leave

This machine's key has no lock.
To lock it with Touch ID:
  swoosh lock touch-id
To lock it with a passphrase:
  swoosh lock passphrase
```

An invite is not signed by the sender, so anyone who can swap the message can name their own root. After
joining, compare the root key `join` printed with the one `swoosh status` shows on the machine that keeps
your root.

An invite is **membership**: it admits one device at your whole gate. To open one service instead, to one
machine or to every machine of a person's root, use [`swoosh share`](reference/commands.md#share).

### Membership

The proof a device gets in joining is its **membership**: a signature, made by your signet and locked
to that device's key, that says "this machine is mine." A device carrying your membership reaches every
gated service on any node you run, with no per-service step. That is how your laptop, your desktop, and
a server all get in at once.

A device stores that membership as its **badge**, and presents it on every gated dial.

## The gate

`swoosh serve` puts a **gate** in front of every service it publishes. When a machine dials, the gate
answers one question: *are you allowed?* It phones no server to decide. The answer is a signature it
checks on the spot, against your key.

By default the gate admits your own devices (they carry your membership) and turns everyone else away.
Opening a service to the public is a deliberate, named opt-out (see [public services](use-cases/public-service.md)).

The only list the gate ever keeps is a **denylist** a revoke writes. There is no allowlist to maintain:
a valid signature gets in, so a new device you enroll or a new person you grant just works, with nothing
to sync.

A <a id="revocation"></a>revoke lands live: the gate re-reads the denylist when its file changes, so a
revoke written while a node runs takes effect on the next dial, typically within a couple of seconds, no
restart. It ends sessions already open under the revoked link or device.

## Sharing access: fleets and grants

Two more nouns cover letting other people in.

### Fleet

A **fleet** is one person's devices: everything their signet vouches for. Grant a fleet and every
machine that person owns, now or later, is covered. To grant someone's fleet you first record their
signet, which they read from the `key` row under `your root` in `swoosh status` on their own machine and send you.

### Grant

A **grant** is access to one of your services. Its shareable form is a **capability link** (a `swoosh:`
link): a signed token, rooted at your key, that a gate checks offline with no server and no allowlist
to sync. You make a grant with `swoosh share`, hand the link over any channel (chat, a QR code),
and the holder presents it when they dial.

There are five ways in, tightest first:

1. **Your own devices.** They join your root once (above). Whole-node, standing, nothing per service.
2. **One device, one service:** `swoosh share ssh alice/laptop`. A grant locked to one
   machine's key. A stolen copy is useless to anyone else; it cannot be passed on.
3. **A whole person, one service:** `swoosh share ssh alice`. A grant locked to a
   person's signet, so every machine they own can use it. Revoke it once (`swoosh revoke alice`) and their
   whole fleet loses access.
4. **Whoever holds the link:** `swoosh share ssh anyone --once`. A bearer grant: anyone holding it may
   use it, once, within 15 minutes. It cannot be passed on.
5. **Anyone:** `swoosh serve --public ping,speed`. The named services answer everyone, no credential.

## The one trade

A link is either **bound** to the person, machine or key you named, or a **bearer** link for anyone.
A bound link works only from its key and cannot be handed on.

A bound link is theft-resistant: a stolen copy is worthless. A bearer link works for whoever holds it, so
`swoosh share <service> anyone --once` makes it work once, for 15 minutes at most.

**A bearer link is a bearer token.** Whoever holds an unexpired, un-revoked one gets that one service until
it is used (with `--once`), it expires, or you revoke it. Keep bearer links short-lived.

## Using a grant you were given

Everything above is how you hand access OUT. Using a grant someone handed YOU is the mirror image. A
`swoosh:` link carries both the node to reach and the grant to present, so you pass it in place of a peer on
any reach verb.

Nothing else is needed: the link names the node, names the one service it grants, and proves you may reach
it. It works only for that service, and stops the moment it expires or the issuer revokes it.

Your own devices never need a link: their membership gets them in.

## Glossary

| Noun | What it is |
| --- | --- |
| [signet](#signet) | your root identity; one key that means "me" |
| [device](#device) | one machine you own; its own key, vouched for by your signet |
| [membership](#membership) | the signature that proves a device is yours; admits it to your gated services |
| [invite](reference/commands.md#invite) | a one-device token from your signet; joining with it stores that device's membership |
| [badge](#membership) | a device's membership as a credential: the signet-signed proof it stores and presents |
| [fleet](#fleet) | one person's devices; everything their signet vouches for |
| [grant](#grant) | access to one service; its shareable form is a `swoosh:` capability link, checked offline |
| [capability link](#grant) | a grant's shareable form, a `swoosh:` link; commands name it `<link>` |

## Next

- [Getting started](getting-started.md) run your first reach.
- [Use cases](use-cases/README.md) pick the situation that matches yours.
- [Commands](reference/commands.md) every verb and flag.
