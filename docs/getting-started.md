# Getting started

Reach one machine from another by its public key, across the internet, in a couple of minutes. No
account, no server to set up. Start with the frictionless win: open a service to anyone, reach it from
another machine, done. Auth, names, and sharing come after, each a small addition on this.

You will need two machines (your laptop and a desktop, a home box, or a cheap VPS).

## 1. Install

<!-- manual: installs a released binary over the network -->
```console
$ curl -fsSL https://raw.githubusercontent.com/theia-hq/swoosh/main/scripts/install.sh | sh
```

This downloads the right binary for your platform, verifies its checksum, and installs it to
`~/.local/bin`. Do it on both machines. Prefer to do it yourself? Grab a binary from the
[releases page](https://github.com/theia-hq/swoosh/releases); each carries a checksum and a
build-provenance attestation (`gh attestation verify`).

## 2. Open a service to anyone (machine A)

On the machine you want to reach, open two diagnostics to anyone and note the key it prints:

<!-- live-run: sample output from a terminal; the key is cut and 192.168.x.x stands in for this host's address -->
```console
$ swoosh serve --public ping,speed
swoosh is serving

  key            ed01jchm2w6v…

reach
  internet       on
  this network   192.168.x.x:54459

serving
  selection  default services
  ping       anyone  ping:
  speed      anyone  speed:

Press ctrl-c to stop.
```

The `key` row is machine A's public key. The banner prints all of it; copy it. Leave this running.

## 3. Reach it (machine B)

On the other machine, ping and speed-test machine A by its key. There is nothing to set up on B and no
credential to present:

<!-- live-run: sample output; the numbers differ on every run, and this sample ran between two homes on one computer -->
```console
$ swoosh ping <key> -c 4
ed01jchm2w6v…, direct

  273.5 ms
    0.9 ms
    0.8 ms
    0.7 ms

4 of 4 answered   min 0.7 ms   avg 68.9 ms   max 273.5 ms
```

<!-- live-run: sample output; the rate differs on every run, and this sample ran between two homes on one computer -->
```console
$ swoosh speed <key> --down -t 5
ed01jchm2w6v…, download

  1 s    38.2 MiB/s

path       direct
download   42.5 MiB/s   64.0 MiB in 1.5 s
```

An open route is metered: 64 MiB per direction per stream, so the test may stop before `-t`. This one
did, after 1.5 s.

Each probe prints its round-trip time in ms. The first is slower because it sets up the connection. The
`path` row says whether the link was `direct` or `relayed`.

That is a real round trip and real throughput to another machine, reached by key alone, with no account
anywhere. That is your first success.

## Where to go next: climb the ladder

You just did the zero-auth version. Each step from here adds exactly one thing:

- **Enroll your own machines.** `swoosh invite <name>` on the machine that keeps your root makes an invite;
  `swoosh join` on the new machine reads it. Your devices then reach each other with no per-service step. See
  [Reach your own devices](use-cases/reach-your-own-devices.md).
- **Add a gate.** Drop `--public` and the same services admit only your own devices, refusing strangers.
  See [Keys: the gate](keys.md#the-gate).
- **Reach by name.** Save a machine's key under a name once, then use the name everywhere:
  `swoosh contact add alice/desk <key>`, then `swoosh ping alice/desk`. See [contact](reference/commands.md#contact).
- **Let other people in.** `swoosh share` makes a link to one service, for one person, one of their
  machines or a key, until a time you pick. A link to anyone works once, within 15 minutes.
  [Capabilities](capabilities.md) walks the whole loop in a minute.

## Next

- [Keys](keys.md) the model in five nouns: read this next.
- [Use cases](use-cases/README.md) pick the situation that matches yours.
- [Commands](reference/commands.md) every verb and flag.
