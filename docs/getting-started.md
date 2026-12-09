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

<!-- pending live-run: R1 -->
```console
$ swoosh serve --public ping,speed
Made this machine's key, with no lock.
To lock it with a passphrase:
  swoosh lock passphrase

swoosh is serving

  key            ed01jchm2w6vqx7ekgz3fbnpl5ths4rdyoa2iu6cwmv7xjenlk5tq3sa

reach
  relays         on
  this network   192.168.1.20:54459

serving
  selection  default services
  ping       anyone  ping:
  speed      anyone  speed:

Press ctrl-c to stop.
```

The first `serve` on a machine makes its key and says so above the banner. The sample is from Linux; at a
Mac's own terminal the lock step is `swoosh lock touch-id`. The `key` row is machine A's public key. The banner prints all
of it; copy it. Leave this running.

## 3. Reach it (machine B)

On the other machine, ping and speed-test machine A by its key. There is nothing to set up on B and no
credential to present:

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh ping <key> -c 4
ed01jchm2w6v…, direct

    4.0 ms
    1.0 ms
    5.0 ms
    1.4 ms

4 of 4 answered   min 1.0 ms   avg 2.8 ms   max 5.0 ms
```

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh speed <key> --down -t 5
ed01jchm2w6v…, download

  1 s    23.6 MiB/s
  2 s    24.2 MiB/s

path       now direct
download   24.0 MiB/s   64.0 MiB in 2.7 s
```

A `speed` service open to anyone is capped at 64 MiB per direction per stream, so the test may stop before `-t`.
This one did, after 2.7 s.

Each probe prints its round-trip time in ms. The first can be slower, because it sets up the connection. The
first line of `ping` and the `path` row of `speed` say whether the link was `direct` or `relayed`; `now direct`
means it became direct during the run. A connection that takes over a second shows `Reaching that machine…`
(the name, for a saved machine) at the terminal until it opens.

That is a real round trip and real throughput to another machine, reached by key alone, with no account
anywhere. That is your first success.

## Where to go next: climb the ladder

You just did the zero-auth version. Each step from here adds exactly one thing:

- **Add your own machines.** `swoosh join` on the new machine prints the `swoosh invite <name> <key>` command
  to run where your root is kept, or on your first machine if you have no root yet. Paste the invite it
  prints back into `join`. Your devices then reach each other with no per-service step. See
  [Reach your own devices](use-cases/reach-your-own-devices.md).
- **Close it to strangers.** Drop `--public` and the same services admit only your own devices. See
  [Keys](keys.md).
- **Reach by name.** Save a machine's key under a name once, then use the name everywhere:
  `swoosh contact add alice/desk <key>`, then `swoosh ping alice/desk`. See [contact](reference/commands.md#contact).
- **Let other people in.** `swoosh share <service> <who>` makes a link to one service for one person, one
  of their machines or a key, until a time you pick. A link to `anyone` is refused for some services, such as
  ssh and `ping`. [Share one service](capabilities.md) walks through one.

## Next

- [Keys](keys.md) what a key, a device, a root and a link are: read this next.
- [Use cases](use-cases/README.md) pick the situation that matches yours.
- [Commands](reference/commands.md) every verb and flag.
