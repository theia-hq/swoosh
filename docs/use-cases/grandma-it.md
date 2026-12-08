# Remote IT for a relative

You are the one a relative asks for tech help. Their computer needs fixing remotely, without walking
them through anything, without a paid remote-desktop account, and without their machine needing a public
IP. Set it up once, in person or on one guided call, then reach it whenever it breaks. After setup they
never run a command again.

The setup: make their machine one of *your* devices, so it trusts you and you can reach its shell any time.

This gives their machine the access your own devices have: a device reaches every service your other devices serve, a
shell included where one is served. If that is more than you want, a contact and a [link](../keys.md#link) are narrower: you get
one service on their machine, and they get nothing on yours.

## Set it up once (on their machine)

On their machine, install swoosh ([Getting started](../getting-started.md)). `swoosh join` makes the machine's
key and prints the command to run on your own machine:

<!-- live-run: sample output from a terminal; the name `grandma-pc` stands in for this computer's hostname, and the key differs on every run -->
```console
$ swoosh join
Made this machine's key, with no lock.

To get an invite for this machine, run this where your root is kept,
or on your first machine if you have no root yet:

  swoosh invite grandma-pc ed0137rfucihibjwsdw5nfjkzhx6m5azcpy5ebmhsjmlpytntbl7rodq

The name comes from this machine's hostname.

Then paste the invite it prints.
Invite:
```

Sample output: the name comes from their machine's hostname, and the sample uses `grandma-pc`. On the machine
where your root is kept, run that command. It asks for your root's passphrase and prints the invite, which
holds no secret and joins only the machine that made that key. The invite is one long line; the sample cuts it
with `…`:

<!-- pending live-run: R4 -->
```console
$ swoosh invite grandma-pc ed01xit3ttgrt4l2amqm3dne66e2ohl3y2w7g7khznwcxqszwxskcpma
Root passphrase:
me/grandma-pc will be one of your own devices.
It reaches everything your devices serve.
invite:ed016uhcii7rrh32jb76cdssftkzbdrlkfc7nad3veish26j5jtw54ua.…
me/grandma-pc runs 90d from now, until 28 Feb 2027.
Change it with --expires, from 1h to 365d.
```

Paste the invite into their waiting `swoosh join`:

<!-- pending live-run: R4 -->
```console
This machine is now me/grandma-pc, a device of this root, until 28 Feb 2027:
  root:ed01q4yf4w4ya6mbn3zdswlqpvbh7xsllkavdiuh6nmuh7ceie2eot2a

An invite alone does not prove who sent it.
On the machine that keeps your root, check that swoosh status shows that root.
If it does not, leave this root:
  swoosh leave

This machine's key has no lock.
To lock it with a passphrase:
  swoosh lock passphrase
```

On a Mac the last lines also offer Touch ID. An invite does not prove who sent it, so compare that root with the `key` row under `your root` in
`swoosh status` on your machine. Then, on their machine, serve a shell that comes back on reboot:

<!-- manual: runs on their machine -->
```console
$ swoosh service add ssh
Added ssh to the saved list.
```

Then [run `swoosh serve` at login](run-at-login.md), so the machine is reachable whenever it is on. That is
the last thing they ever have to touch.

If you cannot be on a call, `swoosh invite grandma-pc --new-key` makes an invite that carries a new key for
the machine. Anyone holding it becomes `me/grandma-pc` until its date, so send it privately. On their machine,
which must not have a key yet, `swoosh join` reads it.

A machine joined this way is not renewed on its own. Before its date, run `swoosh invite grandma-pc` where your
root is kept; their machine picks the renewal up. Never run `--new-key` for it again: that moves
`me/grandma-pc` to a key their machine does not have.

## Fix it from home, any time

Their machine is now `me/grandma-pc` among your devices. ssh straight in by name; it needs no public IP:

<!-- manual: interactive ssh -->
```console
$ swoosh ssh me/grandma-pc
```

Run a one-off command without a full session:

<!-- manual: runs on a second machine -->
```console
$ swoosh ssh me/grandma-pc -- sudo apt upgrade -y
```

It admits you because you are one of its devices.

## The limit

Their machine trusts your root fully: joining makes it one of your devices, so you can reach every service it
serves. That is the point here, but only do this on a machine you are meant to administer. If you stop being
their IT, revoke the device where your root is kept: `swoosh revoke me/grandma-pc`. A device that has not
learned of the revoke keeps admitting it until its date; see [Who gets in](../keys.md#who-gets-in).

## Next

- [Keys](../keys.md) how `swoosh serve` decides who gets in.
- [Reach your own devices](reach-your-own-devices.md) the same steps, for your own machines.
- [Commands](../reference/commands.md#ssh) ssh to a machine by name, and one-off commands.
