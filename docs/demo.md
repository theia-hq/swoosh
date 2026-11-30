# Demo: admit a machine, refuse a stranger

Admit a second machine to a node you run. Reach it by its public key. A stranger who was never admitted is
refused at the door.

You address *who* (an ed25519 public key), never *where*. swoosh runs `ping` and `speed` from the member
over iroh (QUIC, NAT traversal, relays), and the gate holds: the member is in, the stranger is out.

Reproduce it:

<!-- manual: runs the full demo including the network leg -->
```console
$ cargo build
$ scripts/demo.sh
```

The script prints each step and asks you to choose a passphrase for the new root. It needs n0 discovery
reachable. The transcripts below are sample output from one run on one computer, with three homes standing
in for three machines.

## The cast

Three identities, each in its own home, so this is a real membership story and not a node talking to
itself:

- **the server** the node you run. It stays reachable and answers `ping`/`speed`, which by default only
  your own devices may use. Its first `invite` makes your root: a second key, kept on the server, that
  vouches for each of your devices.
- **the member** a second machine the server admits. The server makes an invite for it; the member
  joins with that invite and becomes one of your devices.
- **the stranger** a third identity that is never admitted. It dials and is refused. Membership is real
  only if a non-member is actually turned away.

## Part 1: admit the member

The server makes an invite for a new device, `laptop`. It asks for the root's passphrase, then prints the
invite:

<!-- live-run: sample output from a terminal; the name `server` stands in for this computer's name, and the invite, one long line that carries the device's new key, is cut -->
```console
$ swoosh invite laptop --new-key
This makes your root on this machine: a second key, not a machine, that vouches for all your devices.
It is locked with a passphrase, which you type whenever you add, renew or revoke a device.
Choose a passphrase of at least 15 characters, or press Enter for one.
Passphrase:
Type it again:
me/laptop will be one of your own devices: it reaches everything your devices serve.
made your root root:ed017wl7czfj…, kept on this machine, locked with a passphrase.
This machine is me/server until 2027-02-28. me/laptop can join until 2027-02-28.
Back up your root now, off this disk: swoosh root backup <dir>
To keep it off this machine, back it up, then: swoosh root forget <dir>
invite:g5np5g23qreenagzpclbkv72…
me/laptop runs 90d from now, until 2027-02-28 (the default; --expires sets 1h to 365d).
anyone holding this invite becomes me/laptop until 2027-02-28: send it privately.
it ends on 2027-02-28 and is not renewed on its own
```

The member reads the invite on standard input:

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

The member is a distinct identity (its own key) that the server's root vouches for. A node cannot connect to
its own key, so a one-key demo could not run over iroh.

## Part 2: reach it by its key

Start `serve` on the server. iroh self-discovers over the internet, so the member needs no address:

<!-- live-run: sample output from a terminal; the name `server` stands in for this computer's name, the key is cut, and 192.168.x.x stands in for its address -->
```console
$ swoosh serve
swoosh is serving

  this machine   me/server
  key            ed01kywx6j7s…

reach
  internet       on
  this network   192.168.x.x:53843

serving
  selection  default services
  ping       your devices  ping:
  speed      your devices  speed:

Press ctrl-c to stop.
```

The member runs `ping` and `speed` against the server's key:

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

A third identity, never admitted, dials the same server. The server's `ping` answers only your own devices,
so the gate turns the stranger away:

<!-- live-run: sample output; the stranger's home never joined -->
```console
$ swoosh ping <key> -c 3 -i 0.2
error: that machine refused ping
  It does not serve ping, or its owner has not shared ping with you.
```

It exits 1. The member is in; the stranger is out.

## The limits

- The demo needs n0 discovery reachable. When it is down, a dial reports "unreachable" and the script says so.

## Next

- [Transports](transports.md) how swoosh reaches a machine.
- [Contractor access](use-cases/contractor-access.md) admit an outsider by a capability link, then revoke.
- [Keys](keys.md) the model the gate enforces.
