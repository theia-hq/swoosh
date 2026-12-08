# Public service

You want to offer a service to anyone, no credential: a public ping target, a speed-test endpoint, a
proxy to one site. By default swoosh refuses strangers, so opening a service to the world is a deliberate,
named opt-out.

## Open named services

Name the services you want public. Everything else stays closed to strangers ([who gets
in](../keys.md#who-gets-in)):

<!-- live-run: sample output; keys, addresses, ports and round-trip times differ on every run -->
```console
$ swoosh serve --public ping,speed
swoosh is serving

  key            ed01mxd3jevlegp2trp56eoaw3h4gvxbzytynyw6pkh66pledepiz5la

reach
  relays         on
  this network   192.168.0.126:52353

serving
  selection  default services
  ping       anyone  ping:
  speed      anyone  speed:
```

Sample output. At a terminal the banner ends with `Press ctrl-c to stop.` Anyone with the key reaches the
two public services and nothing else. There is no link to hand out and nothing to present. Every caller gets
the limits in [The limit](#the-limit), your own devices too. A direct connection also shows the caller this
machine's address:

<!-- live-run: sample output; keys, addresses, ports and round-trip times differ on every run -->
```console
$ swoosh ping ed01mxd3jevlegp2trp56eoaw3h4gvxbzytynyw6pkh66pledepiz5la -c 4
ed01mxd3jevl…, direct

    4.0 ms
    1.0 ms
    5.0 ms
    1.4 ms

4 of 4 answered   min 1.0 ms   avg 2.8 ms   max 5.0 ms
```

Over the internet the first line can read `relayed through <relay>` until a direct path forms.

## The rules on `--public`

- **You must name the services.** There is no wildcard.
- **Not every service opens.** The shell (`sshd:`) and file receiving (`recv:`) have no public form.
  `control.serve` answers only your own devices.
- **A forward opens.** `--public web` for a `tcp:` or `unix:` forward hands that port or socket to
  anyone with your key, with no login from swoosh. Name only a port you would put on the internet.
- **A raw stream needs `--public-unsafe`.** It serves a file's, pipe's or stdin's bytes (`file:`, `fifo:`,
  `stdin:`) to whoever connects.
- **It lasts for the run.** `--public` applies to this `serve` only. `swoosh service off <name>` stops a
  service for everyone, live.

## The limit

Four public streams run at once on a machine, across all open services. One stranger can hold all four,
and your own devices are then refused `ping` and `speed` until one ends. A forward or raw stream holds its
place until it ends, even idle, and a fifth is refused until a place frees.

An open `ping` allows one run per caller per second, and a stream ends at 60 s or 1 GiB. An open `speed`
stream ends at 64 MiB per direction or 15 s, and one transfer runs at a time. These apply to your own
devices too while `ping` and `speed` are in `--public`. To give your own devices the uncapped ones, serve
them without `--public`.

## Next

- [Keys](../keys.md#who-gets-in) what `serve` admits by default.
- [Family media center](family-media-center.md) share a service with named people instead of everyone.
- [`serve`](../reference/commands/serve.md) every flag, and [services](../reference/services.md) every service form.
