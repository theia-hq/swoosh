# Reach your own devices

You have a laptop, a desktop, and maybe a home server. You want to reach any of them from any of the
others, wherever you are, without a public IP, a VPN, or a port forward. Enroll each machine under your
one identity once; after that they all reach each other by name.

This uses your [root and devices](../keys.md#identity-your-signet-and-your-devices). Nothing here is
per-service: a device you enroll reaches everything your devices serve.

## Enroll a second device

Your **root** is kept on the first machine you add a device from. On the new machine, install swoosh
([Getting started](../getting-started.md)) and run `swoosh join`. It makes the machine's key and prints the
line to run where your root is kept:

<!-- live-run: the key and the name differ per run; `laptop` replaces the name it was captured with; shown from a terminal, where it then waits for the invite -->
```console
$ swoosh join
This machine's key: ed01xit3ttgrt4l2amqm3dne66e2ohl3y2w7g7khznwcxqszwxskcpma
On the machine where your root is kept:  swoosh invite laptop ed01xit3ttgrt4l2amqm3dne66e2ohl3y2w7g7khznwcxqszwxskcpma
Then paste the invite here:
```

Run that line where your root is kept. The first time, it makes your root and asks you to choose its
passphrase; after that it asks for the passphrase each time you add, renew or revoke a device. It prints the
invite, which holds no secret and joins only the machine that made that key:

<!-- live-run: the root, the dates and the invite differ per run; the invite is one long line, cut here with …; `laptop` replaces the name it was captured with -->
```console
$ swoosh invite laptop ed01xit3ttgrt4l2amqm3dne66e2ohl3y2w7g7khznwcxqszwxskcpma
Root passphrase:
me/laptop will be one of your own devices: it reaches everything your devices serve.
invite:ed016uhcii7rrh32jb76cdssftkzbdrlkfc7nad3veish26j5jtw54ua.…
me/laptop runs 90d from now, until 2027-02-28 (the default; --expires sets 1h to 365d).
```

Paste it into the waiting `swoosh join` on the new machine, or pipe a file to it:
`swoosh join < laptop.invite`.

<!-- live-run: the root and the date differ per run; the lines about locking the key are cut -->
```console
This machine is now me/laptop, a device of this root, until 2027-02-28:
  root:ed01q4yf4w4ya6mbn3zdswlqpvbh7xsllkavdiuh6nmuh7ceie2eot2a

An invite alone does not prove who sent it.
On the machine that keeps your root, check that swoosh status shows that key.
If it does not, leave this root:
  swoosh leave
```

An invite is a token, not proof of who sent it: compare that root with the `key` row under `your root` in
`swoosh status` where your root is kept. The laptop is now one of your devices. Repeat once per machine. A
machine with no console takes `swoosh invite <name> --new-key`, whose invite carries the key and is a
secret: [CI runner](ci-runner.md) shows it.

## Reach any of them

On the machine you want to reach, stay online. A device serves what its saved list says; `swoosh serve` with
service names serves exactly those for this run:

<!-- live-run: the key and the network address differ per run -->
```console
$ swoosh serve ssh ping speed
swoosh is serving

  key            ed01innk7onrsvq76ndhyshcee6sj74moeqym233akcdqojqamejolkq

reach
  internet       on
  this network   172.20.10.3:61929

serving
  selection  this run only (not saved)
  ssh        your devices  sshd:
  ping       your devices  ping:
  speed      your devices  speed:
```

Sample output. The banner also has a `this machine` row, such as `me/desk`, when the machine has a name. At a terminal it ends with `Press ctrl-c to stop.` Every device of yours is named
`me/<name>`, so reach it by that name from any other device. Both machines are yours, so the gate admits you
with nothing to present:

<!-- live-run: round-trip times differ per run; this run was on one network, so the path is direct; `me/desk` replaces the name it was captured with -->
```console
$ swoosh ping me/desk -c 4
me/desk, direct

    0.3 ms
    0.5 ms
    0.6 ms
    0.5 ms

4 of 4 answered   min 0.3 ms   avg 0.5 ms   max 0.6 ms
```

Over the internet the first line can read `relayed through <relay>` until a direct path forms; see
[transports](../transports.md#iroh). `swoosh status me/desk` shows the same in one line, and for your own
devices what each one serves:

<!-- live-run: the path and the time differ per run; `me/desk` replaces the name it was captured with -->
```console
$ swoosh status me/desk
me/desk   reachable, direct, 1.2 ms; serving ssh, tv
```

`swoosh speed me/desk` measures throughput the same way.

## ssh in, keyless setup

If the desktop serves its shell, ssh to it by name over the overlay. There is no public IP or port to
expose:

<!-- manual: interactive ssh -->
```console
$ swoosh ssh me/desk
```

The desktop offers its shell once with `swoosh serve ssh` (a keyless shell, for your devices only) or points
at an existing sshd with `swoosh serve ssh=tcp:127.0.0.1:22` to use your normal ssh keys. To serve it on
every start, save it with `swoosh service add ssh`.

## The limit

A device of yours reaches every service any of your devices serves. If a device is lost or stolen, revoke it
where your root is kept: `swoosh revoke me/laptop`. It blocks the device on this machine, asks for your root's
passphrase, and says which of your devices took the revoke and which did not. A running `swoosh serve` picks
it up without a restart. A device that never syncs keeps admitting the revoked one until its date. See
[revocation](../keys.md#revocation).

## Next

- [Keys](../keys.md) what a root and a device are.
- [Family media center](family-media-center.md) a box the whole household reaches, owned by no one.
- [Commands](../reference/commands.md#ssh) ssh, ping, and send over the overlay.
