# Reach your own devices

You have a laptop, a desktop, and maybe a home server. You want to reach any of them from any of the
others, wherever you are, without a public IP, a VPN, or a port forward. Add each machine as one of your
devices once; after that they all reach each other by name.

This uses your [root](../keys.md#root) and your [devices](../keys.md#device). Nothing here is per-service: a
device you add reaches everything your devices serve.

## Add a second device

Your root is made on the first machine you run `swoosh invite` on, and stays there; see
[backing up your root](../root-backup.md). On the new machine, install swoosh
([Getting started](../getting-started.md)) and run `swoosh join`. It makes the machine's key and prints the
command to run where your root is kept:

<!-- live-run: sample output from a terminal; the name `laptop` stands in for this computer's hostname, and the key differs on every run -->
```console
$ swoosh join
Made this machine's key, with no lock.

To get an invite for this machine, run this where your root is kept,
or on your first machine if you have no root yet:

  swoosh invite laptop ed0137rfucihibjwsdw5nfjkzhx6m5azcpy5ebmhsjmlpytntbl7rodq

The name comes from this machine's hostname.

Then paste the invite it prints.
Invite:
```

Run that command where your root is kept. The first time, it makes your root, asks you to choose its
passphrase, and prints your root's key, your devices, and the command that backs the root up. The invite
holds no secret and joins only the machine that made that key. It is one long line; the sample cuts it with
`…`:

<!-- live-run: sample output from a Mac; `me/desk` replaces the name it was captured with, the passphrase is typed hidden, and keys and dates differ on every run -->
```console
$ swoosh invite laptop ed0137rfucihibjwsdw5nfjkzhx6m5azcpy5ebmhsjmlpytntbl7rodq
This is your first invite, so it makes your root on this machine.
Your root is a key that vouches for each of your devices.
Its passphrase is asked whenever you add, renew or revoke a device.

Choose a passphrase of at least 15 characters, or press Enter for one.
Passphrase:

Type it again:

Made this machine's key, with no lock.
To lock it with Touch ID:
  swoosh lock touch-id

Made your root and invited laptop.
This machine is me/desk, named from its hostname.

your root        on this machine
  key            root:ed01sm4c3hobultxwwkplaetwvux7rqvc5q5uad7mtwcynhneuulxxca
  lock           passphrase

devices
  me/desk     this machine, until 8 Mar 2027
  me/laptop   can join until 8 Mar 2027

Back up your root now, to a drive off this disk:
  swoosh root backup <dir>
invite:ed01uuabvub4…
```

A later invite asks for the passphrase and prints the invite and its date:

<!-- pending live-run: R4 -->
```console
$ swoosh invite laptop ed01xit3ttgrt4l2amqm3dne66e2ohl3y2w7g7khznwcxqszwxskcpma
Root passphrase:
me/laptop will be one of your own devices.
It reaches everything your devices serve.
invite:ed016uhcii7rrh32jb76cdssftkzbdrlkfc7nad3veish26j5jtw54ua.…
me/laptop runs 90d from now, until 28 Feb 2027.
Change it with --expires, from 1h to 365d.
```

Paste the invite into the waiting `swoosh join` on the new machine, or give it a file:
`swoosh join < laptop.invite`.

<!-- pending live-run: R4 -->
```console
This machine is now me/laptop, a device of this root, until 28 Feb 2027:
  root:ed01q4yf4w4ya6mbn3zdswlqpvbh7xsllkavdiuh6nmuh7ceie2eot2a

An invite alone does not prove who sent it.
On the machine that keeps your root, check that swoosh status shows that root.
If it does not, leave this root:
  swoosh leave

This machine's key has no lock.
To lock it with a passphrase:
  swoosh lock passphrase
```

On a Mac the last lines also offer Touch ID. An invite does not prove who sent it, so compare the root `join`
printed with the `key` row under `your root` in `swoosh status` on the machine that keeps your root. The
laptop is now one of your devices. Repeat once per machine.

A machine with no console takes `swoosh invite <name> --new-key`. That invite carries the machine's key, so
whoever holds it is a whole device until its date: send it privately. [CI runner](ci-runner.md) shows it.

## Reach any of them

On the machine you want to reach, keep `swoosh serve` running. A bare `swoosh serve` serves the machine's
saved list; with service names it serves exactly those for this run:

<!-- live-run: sample output from a Mac; `me/desk` replaces the name it was captured with, and keys, ports and addresses differ on every run -->
```console
$ swoosh serve ssh ping speed
swoosh is serving

  this machine   me/desk
  key            ed01gmkcha3alghjgdpwmavabxq5kfhmvaahbdysiaca5uhlsytjrrcq

reach
  relays         on
  this network   192.168.0.126:60588

serving
  selection  this run only (not saved)
  ssh        your devices  sshd:
  ping       your devices  ping:
  speed      your devices  speed:

Press ctrl-c to stop.
```

Every device of yours is named `me/<name>`, so reach it by that name from any other device. Both machines are
yours, so `serve` admits you with nothing to present:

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
[transports](../transports.md). `swoosh status me/desk` shows the same in one line, and what that device
serves:

<!-- live-run: sample output from a Mac; `me/desk` replaces the name it was captured with, and the time differs on every run -->
```console
$ swoosh status me/desk
me/desk   reachable, direct, 0.6 ms; serving ping, speed, ssh
```

`swoosh speed me/desk` measures throughput the same way.

## ssh in

If the desktop serves a shell, ssh to it by name. There is no public IP or port to expose:

<!-- manual: interactive ssh -->
```console
$ swoosh ssh me/desk
```

The desktop serves a shell with `swoosh serve ssh`, which only your devices can reach, or points at an
existing sshd with `swoosh serve ssh=tcp:127.0.0.1:22` to use your normal ssh keys. To serve it on every
start, save it with `swoosh service add ssh`.

## The limit

A device of yours reaches every service any of your devices serves, a shell included where one is served. If a device is lost or
stolen, revoke it where your root is kept: `swoosh revoke me/laptop`. It blocks the device on this machine,
asks for your root's passphrase, and says which of your devices have the revoke and which did not answer. A
running `swoosh serve` here refuses the device without a restart. A device that has not learned of the revoke
keeps admitting the revoked one until its date. See [Who gets in](../keys.md#who-gets-in).

## Next

- [Keys](../keys.md) what a root and a device are.
- [Family media center](family-media-center.md) one machine several people reach, owned by no one.
- [Commands](../reference/commands.md#ssh) ssh, ping, and send between your machines.
