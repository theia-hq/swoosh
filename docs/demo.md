# Demo: admit a machine, refuse a stranger

Admit a second machine to a node you run. Reach it by its public key. A stranger who was never admitted is
refused at the door.

You address *who* (an ed25519 public key), never *where*. swoosh runs `ping` and `speed` from the member
over iroh (QUIC, NAT traversal, relays), and the gate holds: the member is in, the stranger is out.
<!-- CANDIDATE (founder): Admit a second machine to a machine you run, reach it by its public key, and watch a stranger who was never admitted get refused. | WHY: the lead names retired words (node, member, gate, iroh: src/bin/swoosh/screen/law.rs:205-210) and "over iroh (QUIC, NAT traversal, relays)" says what the transport is made of, not what the demo shows -->
<!-- CANDIDATE (founder): You address a machine by its key, never by where it is. The demo runs `ping` and `speed` from a second machine, and the server answers only the machines it admitted. | WHY: says what the demo does in plain words; the key is an ed25519 key either way -->

Reproduce it:

<!-- manual: runs the full demo including the network leg -->
```console
$ cargo build
$ scripts/demo.sh
```

The script prints each step and asks you to choose a passphrase for the new root. It needs n0's public
discovery service reachable ([what the defaults depend on](transports.md#defaults)). The transcripts below
are sample output from one run on one computer, with three homes standing in for three machines.

## The cast

Three keys, each in its own home, so this is a real story of one machine admitting another and not a machine
talking to itself:

- **the server** the machine you run. It stays reachable and answers `ping` and `speed`, which by default
  only your own devices may use. Its first `invite` makes your root: a second key, kept on the server, that
  vouches for each of your devices.
- **the laptop** a second machine the server admits. The server makes an invite for it; the laptop joins
  with that invite and becomes one of your devices.
- **the stranger** a third key that is never admitted. It connects and is refused. Admitting is real only if
  a machine that was not admitted is actually turned away.

## Part 1: admit the laptop

The server makes an invite for a new device, `laptop`. On a home with no key, this first invite also makes
the server's key and your root. It asks you to choose the root's passphrase, then prints what it made and
the invite:

<!-- pending live-run: R4 -->
```console
$ swoosh invite laptop --new-key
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
This machine is me/server, named from its hostname.

your root        on this machine
  key            root:ed017wl7czfj…
  lock           passphrase

devices
  me/server   this machine, until 28 Feb 2027
  me/laptop   can join until 28 Feb 2027

Back up your root now, to a drive off this disk:
  swoosh root backup <dir>
invite:g5np5g23qreenagzpclbkv72…
anyone holding this invite becomes me/laptop until 28 Feb 2027: send it privately.
it ends on 28 Feb 2027 and is not renewed on its own
```

The invite is one long line that carries the laptop's new key, cut here. The lines above it go to stderr
and the invite alone goes to stdout. Lines about locking a key offer Touch ID on a Mac and a passphrase
elsewhere. The laptop reads the invite on standard input:

<!-- pending live-run: R4 -->
```console
$ swoosh join
This machine is now me/laptop, a device of this root, until 28 Feb 2027:
  root:ed017wl7czfj…

An invite alone does not prove who sent it.
This machine's key came in that invite.
Whoever made the invite may hold the key too.
On the machine that keeps your root, check that swoosh status shows that root.
If it does not, leave this root and set this machine's key aside:
  swoosh leave

This machine's key has no lock.
To lock it with Touch ID:
  swoosh lock touch-id
To lock it with a passphrase:
  swoosh lock passphrase
```

The laptop is a separate key that the server's root vouches for. A machine cannot connect to its own key, so
the demo needs a second one.

## Part 2: reach it by its key

Start `serve` on the server. The laptop finds it by its key, through n0's public discovery service or, on the
same network, by mDNS, so it needs no address:

<!-- pending live-run: R1 -->
```console
$ swoosh serve
swoosh is serving

  this machine   me/server
  key            ed01kywx6j7s…

reach
  relays         on
  this network   192.168.x.x:53843

serving
  selection  default services
  ping       your devices  ping:
  speed      your devices  speed:

Press ctrl-c to stop.
```

The laptop runs `ping` and `speed` against the server's key:

<!-- live-run: sample output; the name `server` stands in for this computer's name, and the times, rates and path differ on every run -->
```console
$ swoosh ping <key> -c 5 -i 0.2
me/server, direct

    0.4 ms
    0.7 ms
    0.6 ms
    0.7 ms
    0.5 ms

5 of 5 answered   min 0.4 ms   avg 0.6 ms   max 0.7 ms
$ swoosh speed <key> --down -t 3
me/server, download

  1 s    51.0 MiB/s
  2 s    52.3 MiB/s

path       direct
download   52.2 MiB/s   156.6 MiB in 3.0 s
```

Over the internet the path can start `relayed` and switch to `direct`. `ping` prints `now direct` between
its rows when that happens ([why a path changes](transports.md#iroh)).

## Part 3: the stranger is refused

A third key, never admitted, connects to the same server. The server's `ping` answers only your own devices,
so the stranger is turned away:

<!-- live-run: sample output; the stranger's home never joined -->
```console
$ swoosh ping <key> -c 3 -i 0.2
error: that machine refused ping
  It does not serve ping, or its owner has not shared ping with you.
```

It exits 1. The laptop is in; the stranger is out.

## The limits

- The demo needs n0's public discovery service reachable. When it is down, the first `ping` fails and the
  script prints `unreachable (n0 discovery down)`.

## Next

- [Transports](transports.md) how swoosh reaches a machine.
- [Contractor access](use-cases/contractor-access.md) admit an outsider by a capability link, then revoke.
- [Keys](keys.md) the model behind who gets in.
