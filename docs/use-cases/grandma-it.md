# Remote IT for a relative

You are the family tech support. A relative has a computer you want to fix remotely, without walking
them through anything, without a paid remote-desktop account, and without their machine needing a public
IP. Set it up once, in person or on one guided call, then reach it whenever it breaks. After setup they
never run a command again.

The setup: make their machine one of *your* devices, so it trusts you and you can reach its shell any time.

## Set it up once (on their machine)

On their machine, install swoosh ([Getting started](../getting-started.md)). `swoosh join` makes the machine's
key and prints the line to run on your own machine:

<!-- live-run: the key and the name differ per run, and `grandma-pc` replaces the name it was captured with; shown from a terminal, where it then waits for the invite -->
```console
$ swoosh join
This machine's key: ed01xit3ttgrt4l2amqm3dne66e2ohl3y2w7g7khznwcxqszwxskcpma
On the machine where your root is kept:  swoosh invite grandma-pc ed01xit3ttgrt4l2amqm3dne66e2ohl3y2w7g7khznwcxqszwxskcpma
Then paste the invite here:
```

Sample output: the name in that line is the machine's own, and the sample uses `grandma-pc` for it. On your
machine, run that line. It asks for your root's passphrase and prints the invite, which holds no secret:

<!-- live-run: the root, the dates and the invite differ per run; the invite is one long line, cut here with …; `grandma-pc` replaces the name it was captured with -->
```console
$ swoosh invite grandma-pc ed01xit3ttgrt4l2amqm3dne66e2ohl3y2w7g7khznwcxqszwxskcpma
Root passphrase:
me/grandma-pc will be one of your own devices: it reaches everything your devices serve.
invite:ed016uhcii7rrh32jb76cdssftkzbdrlkfc7nad3veish26j5jtw54ua.…
me/grandma-pc runs 90d from now, until 2027-02-28 (the default; --expires sets 1h to 365d).
```

Paste the invite into their waiting `swoosh join`:

<!-- live-run: the root and the date differ per run, and `grandma-pc` replaces the name it was captured with; the lines about locking the key are cut -->
```console
This machine is now me/grandma-pc, a device of this root, until 2027-02-28:
  root:ed01q4yf4w4ya6mbn3zdswlqpvbh7xsllkavdiuh6nmuh7ceie2eot2a

An invite alone does not prove who sent it.
On the machine that keeps your root, check that swoosh status shows that key.
If it does not, leave this root:
  swoosh leave
```

Compare that root with the `key` row under `your root` in `swoosh status` on your machine. On their machine,
start a shell that comes back on reboot:

<!-- manual: runs on their machine -->
```console
$ swoosh service add ssh
Added ssh to the saved list.
```

Then [run `swoosh serve` at login](run-at-login.md), so the machine is reachable whenever it is on. That is
the last thing they ever have to touch.

If you cannot be on a call, `swoosh invite grandma-pc --new-key` makes an invite that carries the machine's
key. Anyone holding it becomes `me/grandma-pc`, so send it privately; the machine pipes it to `swoosh join`.

## Fix it from home, any time

Their machine is now `me/grandma-pc` among your devices. ssh straight in over the overlay, no public IP:

<!-- manual: interactive ssh -->
```console
$ swoosh ssh me/grandma-pc
```

Run a one-off command without a full session:

<!-- manual: runs on a second machine -->
```console
$ swoosh ssh me/grandma-pc -- sudo apt upgrade -y
```

The machine admits you because it is one of your devices. Nobody else gets in.

## The limit

Their machine trusts your root fully: joining makes it one of your devices, so you can reach every service it
serves. That is the point here, but you should only do this on a machine you are meant to administer. If you
stop being their IT, revoke the device where your root is kept: `swoosh revoke me/grandma-pc`.

## Next

- [Keys](../keys.md) how the gate decides who gets in.
- [Reach your own devices](reach-your-own-devices.md) the same enrollment, for your own machines.
- [Commands](../reference/commands.md#ssh) ssh over the overlay, and one-off commands.
