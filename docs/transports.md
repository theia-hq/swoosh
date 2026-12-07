# Transports

swoosh reaches every machine over iroh. It finds peers across the internet, punching through NATs. You
give it a key; it does the rest. There is no transport to choose, and no addresses to pass.
<!-- CANDIDATE (founder): swoosh reaches a machine by its key. By default it finds the machine through discovery and relay servers that n0 runs; you can run your own, or turn them off with `--local`. | WHY: "no addresses to pass" and "it does the rest" are untrue under `--local`, which needs mDNS or a `--peer` address (src/transport.rs:3-6, src/reach.rs:274-277), and the default depends on n0's servers (src/transport.rs:8-10); "iroh" is a retired word (src/bin/swoosh/screen/law.rs:210) -->
<!-- CANDIDATE (founder): swoosh reaches a machine by its key, with no address to pass. A default `swoosh serve` relies on public servers run by n0 to be found; [what the defaults depend on](#defaults) names them and says how to avoid them. | WHY: same facts as above, said with a link so the lead stays short -->

## <a id="iroh"></a>iroh
<!-- CANDIDATE (founder): ## <a id="iroh"></a>How a machine is found | WHY: "iroh" is a retired word (src/bin/swoosh/screen/law.rs:210); keeps the `#iroh` anchor that demo.md links to -->

Finding a peer and the relay fallback are iroh's: a serving node publishes where it can be reached to
n0's public discovery service, and when a direct path fails, n0's public relays forward encrypted bytes
they cannot read.
<!-- CANDIDATE (founder): By default a serving machine publishes a signed record under its key to n0's public discovery service. When no direct path forms, n0's public relays carry its connections. A relay sees who connects to whom and cannot read what is sent. | WHY: the current line is true but leaves out what a relay sees, which keys.md:13 and serve.md:124 already say; "iroh's", "peer" and "node" are retired words (src/bin/swoosh/screen/law.rs:205-210) -->
<!-- CANDIDATE (founder): A default `swoosh serve` depends on two public services run by n0: a discovery service that holds the record telling others how to reach it, and relays that carry a connection when no direct path forms. | WHY: names both dependencies in one sentence, the shape item 29 asks for -->

A relayed path is not a settled one. A session can start relayed and upgrade to direct the moment a hole
punch lands, so the same machine can read `relayed through <relay>` on one run of
[`swoosh status`](reference/commands/status.md) and `direct` on the next. That is the punch landing, not
a fault, and either path is encrypted end to end.

A machine behind a strict network, such as a firewall that blocks direct connections, may never get a
direct path. With relays on, its connections stay relayed. With `--local` there is no relay, so it may not
be reachable at all ([`--local`](#local)).

## <a id="defaults"></a>What a default `swoosh serve` depends on

A `swoosh serve` with no flags depends on servers that other people run. All four things below are on when
the banner's `relays` row reads `on`. The row shows the setting, not a connection: it does not say a relay is
reachable.

- **Relays.** n0's public relays, at names under `relay.n0.iroh.link`. A relay carries a connection between
  two machines that cannot reach each other directly. It sees who connects to whom. What it carries is
  encrypted between the two machines.
- **Lookup.** n0's public discovery service, at `https://dns.iroh.link/pkarr`. A machine that wants to reach
  a key asks it for that key's record, so the service sees which keys are asked for.
- **The published key record.** A record signed with a serving machine's key and stored at the discovery
  service under that key. Anyone with the key can read it. By default it names the machine's home relay and
  holds no IP address. Only `serve` publishes it; a command that only connects does not.
- **Router port mapping.** swoosh asks the router on the machine's network, by UPnP, NAT-PMP or PCP, to open
  a port. The request goes to the router, and whether it answers depends on the router.

On its own network a serving machine also tries to announce itself by mDNS, with relays on or off. Nobody
else runs that.

If the relays or the discovery service are down or blocked, a connection by key can fail while both
machines are up. An address given with `--peer` does not depend on the lookup.

What you can do about each:

- `--local` turns off all four ([`--local`](#local)).
- `--relay <url>` names your own relay, and `--resolver <url>` your own lookup and record server
  ([run them yourself](#self-run)).
- `--peer <key>=<address>` gives an address by hand ([`--peer`](#peer)).

There is no flag that turns off the router port mapping alone.

## <a id="self-run"></a>Run the relay and the resolver yourself

The steps in this section come from reading the code. They have not been run end to end yet.

Both are programs from the iroh project. Run them on a server with a certificate the public trusts: swoosh
accepts `https` URLs only.

- `iroh-relay` forwards encrypted bytes between machines that cannot reach each other directly.
- `iroh-dns-server` stores and serves the signed records a serving machine publishes and a connecting
  machine reads.

Point swoosh at them with `--relay <url>` and `--resolver <url>`. The relay URL is the bare address, with
no path. The resolver URL is the server's `/pkarr` path, not its bare address. On the machine that serves:

<!-- pending live-run: R11 -->
```console
$ swoosh serve --relay https://relay.example --resolver https://dns.example/pkarr
```

On another machine, name the same resolver:

<!-- pending live-run: R11 -->
```console
$ swoosh ping <key> --resolver https://dns.example/pkarr
```

If the machines cannot reach each other directly, the first line of `ping` reads `relayed through
relay.example`, with the name in your relay's URL, until a direct path forms.

`serve` saves each URL it was given in the home's `serve.toml`, so a later `serve` and the commands under
that home use the same servers with no flags to repeat. While `serve` runs, other commands under that home
refuse `--local`, `--relay` and `--resolver`; set them on `serve` instead. When `serve` is not running, a
flag on a command overrides the saved one for that run.

**Machines that must find each other share one resolver; each machine has its own relay.** Two machines
find each other only if both resolve through the same resolver, so every machine that needs to be found
names the same one. A relay travels in the record a machine publishes, and you reach a machine through the
relay its record names, so each serving machine names its own.

Either flag stands alone. `--relay` without `--resolver` leaves lookup and the record to n0. `--resolver`
without `--relay` leaves the relay to n0. The `serve` banner does not name either server: its `relays` row
reads `on`, the same as with n0's.

An `iroh-relay` relays for anyone by default. Its `access` setting names the keys allowed to relay, and
its `limits` setting caps the bytes per second it takes from each client.

## <a id="peer"></a>Advanced: `--peer`, when discovery cannot reach them

`--peer <key>=<address>` (or `SWOOSH_PEER`) gives a machine's address by hand. You need it only when
discovery cannot reach the machine: a locked-down network where automatic discovery is blocked, or under
`--local`. Take an address from the `this network` row of the banner that machine's `serve` printed, or from
`reach` in its `swoosh status`, and pass it back:

<!-- manual: needs a second machine and its address -->
```console
$ swoosh ping ed01hcq6… --peer ed01hcq6…=127.0.0.1:50902 -c 4
```

You rarely need this: a machine is found from its key. If a connection cannot reach a machine, the machine
is likely offline or discovery is down, not missing an address.

## <a id="local"></a>`--local`: relays off

`--local` turns off four things: relays, lookup, the published key record and the router port mapping.
swoosh then finds a machine on this network by mDNS, or at the address `--peer` gives.

It does not keep a machine to this network. A machine with a public address can still be reached at it, and
an address given with `--peer` can be anywhere. Who gets in is decided the same way with or without
`--local`: see [Keys](keys.md#the-gate).

With relays off:

- A machine on another network cannot be found by its key. It is reached only at an address you give with
  `--peer`, and only if that address can be reached from where you are.
- There is no relay to fall back on, so a machine behind a firewall or NAT that blocks direct connections may
  not be reachable at all.
- `--relay` and `--resolver` are refused, since nothing would use them.
- The `serve` banner title reads `swoosh is serving, with relays off`, its `relays` row reads
  `off (--local)`, and it lists every address the machine has.

## <a id="variables"></a>Every flag here has a variable

The flags on this page are left out of `--help`. Each can be set once in the environment instead:
`SWOOSH_LOCAL`, `SWOOSH_PEER`, `SWOOSH_RELAY`, `SWOOSH_RESOLVER`. A flag beats its
variable. `SWOOSH_PEER` takes several `<key>=<address>`, comma-separated.

## Next

- [Getting started](getting-started.md) the first run.
- [Demo](demo.md) admit a second machine and refuse a stranger.
- [Troubleshooting](troubleshooting.md) when a connection cannot reach.
