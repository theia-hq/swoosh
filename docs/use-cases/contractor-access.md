# Contractor access

You are bringing in a contractor for a few weeks. They need ssh to one build box. No shared password to
rotate, no VPN account to remember to delete.

Give them a link to that one service with a short life. It works from the machines of the contractor's
root, and it ends on its own.

## What a shell gives them

Read this before you share. `ssh` gives them a shell on the build box, as the user who runs `swoosh serve`.
They can read that user's files, including the swoosh home and this machine's key, and if the box is one of
your devices, your other devices are in reach from there. The link names one service, and that service is a
shell.

Revoking the link ends their connection. It does not undo what they copied or left behind. So share from a
box that holds nothing else you mind them reading, and serve it as a user you would give them.

If they need one app and not a shell, share a forward to that app's port instead: serve it with
`swoosh serve --with app=tcp:127.0.0.1:8080`, then `swoosh share app contractor`. That reaches one port,
not the box.

## Share one service, timed

The contractor installs swoosh ([Getting started](../getting-started.md)). Ask them for their
[root](../keys.md#root): on their machine, the `key` row under `your root` in `swoosh status`. A contractor
with one machine and no root can send that machine's key (`swoosh key`) instead; save it as
`contractor/laptop` and share to that name.

`swoosh contact add` saves any key it is given, and the link then opens a shell for whoever holds that key.
Check the key with the contractor by another channel, not the message it came in, before you save it.

On the build box, save the contractor's root under a name, and make sure the box lists `ssh` among the
services it serves:

<!-- pending live-run: R8 -->
```console
$ swoosh contact add contractor root:ed01kjlxf3j52iczpxujf7enec2knb7jwho5ota2oj7pcit3jtw2e5eq
Saved root:ed01kjlxf3j5… as contractor's root.

$ swoosh service add ssh
Added ssh to the saved list.
```

Serve, and leave it running:

<!-- manual: long-running serve -->
```console
$ swoosh serve
```

In a second terminal on the build box, share `ssh` with the contractor for 14 days:

<!-- live-run: sample output from a Mac; the link is cut, and keys, times and dates differ on every run -->
```console
$ swoosh share ssh contractor --expires 14d
All of contractor's machines can open a shell on this machine until 22 Dec 2026 (14d).
The link works while this machine serves ssh.
That shell can reach your other devices.

swoosh:ed01fgs4w6nlurbkwkvcqfkz7srrmnsflteo2hbtrp5wptm6y7ggguva.clwaecx7aefa6ylvorug64tjor4v6ytpovxgicrymvsdamjxoe3xomrupftxa3…

To stop sharing with contractor:
  swoosh revoke contractor
```

The `swoosh:` line is the [link](../keys.md#link), one long line, cut here with `…`. Hand it to the contractor.

## What the contractor does

They give the link where they would give a machine name. Any machine of their root can use it, so their
work laptop and their spare both reach the box, with the same link:

<!-- manual: interactive ssh -->
```console
$ swoosh ssh swoosh:<the whole link>
```

The link names one service, `ssh`. It covers no other service on the box.

## What you have shared

`swoosh status` lists each link you made under `links you shared`, with the end date:

<!-- pending live-run: R6 -->
```console
$ swoosh status
…
contacts
  contractor  root:ed01kjlxf3j5…

links you shared
  9bcd00e7  ssh  root:ed01kjlxf3j5…  until 22 Dec 2026
```

## Cut them off

The link ends on its own at the end of the engagement. To cut access early, revoke the contractor:

<!-- live-run: sample output from a Mac -->
```console
$ swoosh revoke contractor
Revoked contractor.
  this machine   blocks it now
  your devices   none ever admitted it
```

This ends their connection and refuses the link from then on. It does not undo what they copied or left
behind: remove that yourself, and change any secret the box held.

A revoke acts on the machine you run it on, and on the links that machine made. If another machine of yours
made a link for them, run `swoosh revoke contractor` there too.

## The limit

The link works from every machine of the contractor's root until it ends or you revoke it. The contractor
decides which machines those are, so keep the expiry short. If they revoke a lost machine on their side,
this box keeps admitting it until its date or the link's end, whichever is first: revoke the contractor
here to stop it.

A revoke needs no restart: a running `swoosh serve` refuses the link from its next connection and ends the
connections open under it. See [who gets in](../keys.md#who-gets-in).

## Next

- [Keys](../keys.md) what a device and a link are.
- [Share one service](../capabilities.md) the same steps with `ping`, on one machine.
- [CI runner](ci-runner.md) a machine you can revoke, for automation.
- [`share`](../reference/commands/share.md) makes a link and shorter copies; [`revoke`](../reference/commands/revoke.md) takes them back.
