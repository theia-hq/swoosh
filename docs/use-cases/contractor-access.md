# Contractor access

You are bringing in a contractor for a few weeks. They need one service on one machine, say ssh to a
build box, and nothing else. When the engagement ends, access ends. No shared password to rotate, no VPN
account to remember to delete.

Give them a link to that one service with a short life. Only their machines can use it, it covers every
machine they own, and it ends on its own.

## Share one service, timed

The contractor installs swoosh ([Getting started](../getting-started.md)). Ask them for their root: on their
machine, the `key` row under `your root` in `swoosh status`. A contractor with one machine and no root can
send that machine's key (`swoosh status --key`) instead; save it as `contractor/laptop` and share to that
name.

On the build box, save the contractor's root under a name, and make sure the box lists `ssh` among the
services it serves:

<!-- live-run: the root key differs per run -->
```console
$ swoosh contact add contractor root:ed01kjlxf3j52iczpxujf7enec2knb7jwho5ota2oj7pcit3jtw2e5eq
Saved root:ed01kjlxf3j5… as contractor's root.

$ swoosh service add ssh
Added ssh to the saved list.
```

Then share `ssh` with them for 14 days:

<!-- live-run: the end date and the link differ per run; the link is one long line, cut here with … -->
```console
$ swoosh share ssh contractor --expires 14d
All of contractor's machines can open a shell on this machine until 14 Dec 2026 (14d).
the link dials this machine: it works while this machine serves ssh.
This link is for the next bare swoosh serve.
Saved policy does not mark ssh off.
That shell can reach your other devices.

swoosh:ed016uhcii7rrh32jb76cdssftkzbdrlkfc7nad3veish26j5jtw54ua.clwaecx7aefa6ylvorug64tjor4v6ytpovxgicrymvsdamllnjwhqzrtni2te2…

To stop sharing with contractor:
  swoosh revoke contractor
```

Hand them the `swoosh:` line. On the build box, serve:

<!-- manual: long-running serve -->
```console
$ swoosh serve
```

## What the contractor does

They give the link where they would give a machine name. Any machine of theirs can use it, so their work
laptop and their spare both reach the box, with the same link:

<!-- manual: interactive ssh -->
```console
$ swoosh ssh swoosh:<the whole link>
```

They reach `ssh` and nothing else. The link names one service; the gate refuses everything it does not
name.

## What you have shared

`swoosh status` lists each link you made under `links you shared`, with the end date:

<!-- live-run: the link's id, the root and the end differ per run; only this block of the report is shown -->
```console
$ swoosh status
…
contacts
  contractor  root:ed01kjlxf3j5…

links you shared
  9bcd00e7  ssh  root:ed01kjlxf3j5…  until 2026-12-14
```

## Cut them off

The link ends on its own at the end of the engagement. To cut access early, revoke the contractor:

<!-- live-run: the contact's name here is contractor -->
```console
$ swoosh revoke contractor
Revoked contractor.
  this machine   blocks it now
  your devices   none ever admitted it
```

## The limit

A link is for whoever holds a machine of the contractor's until it ends or you revoke it, so keep the expiry
short. `swoosh share` says `That shell can reach your other devices`, so share it only from a box you accept
that for. A revoke needs no restart: a running `swoosh serve` picks it up
and ends the sessions open under that link. See [revocation](../keys.md#revocation).

## Next

- [Keys](../keys.md) what a device and a link are.
- [CI runner](ci-runner.md) a machine you can revoke, for automation.
- [Commands](../reference/commands.md#share) `share` makes a link and shorter copies; [revoke](../reference/commands.md#revoke) takes them back.
