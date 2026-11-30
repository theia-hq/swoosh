# Public service

You want to offer a service to anyone, no credential: a public ping target, a speed-test endpoint, a
fetch relay. By default swoosh refuses strangers, so opening a service to the world is a deliberate,
named opt-out.

## Open named services

Name the services you want public. Everything else stays [gated](../keys.md#the-gate):

<!-- live-run: the key and the network address differ per run -->
```console
$ swoosh serve --public ping,speed
swoosh is serving

  key            ed01mxogc4cbhidxd6judy4y3s6pxa3xhejfuyity4rpl2ofamrsxata

reach
  internet       on
  this network   172.20.10.3:53788

serving
  selection  default services
  ping       anyone  ping:
  speed      anyone  speed:
```

Sample output. At a terminal the banner ends with `Press ctrl-c to stop.` Anyone with the key reaches the
two public services and nothing else. There is no link to hand out and nothing to present:

<!-- live-run: round-trip times differ per run; this run was on one network, so the path is direct -->
```console
$ swoosh ping ed01mxogc4cbhidxd6judy4y3s6pxa3xhejfuyity4rpl2ofamrsxata -c 4
ed01mxogc4cb…, direct

    0.3 ms
    0.9 ms
    1.1 ms
    0.9 ms

4 of 4 answered   min 0.3 ms   avg 0.8 ms   max 1.1 ms
```

Over the internet the first line can read `relayed through <relay>` until a direct path forms; see
[transports](../transports.md#iroh).

## The rules on `--public`

- **You must name the services.** There is no `all` or `*`.
- **Not every service opens.** A keyless shell ([`sshd:`](../reference/services.md#sshd)) has no
  public form. `control.serve` never opens: only your own devices can stop the machine or list what it serves.
- **Public streams share a node-wide pool of four.** Four connected public streams fill it, on any mix
  of public services; each holds its slot until its stream ends, even if idle. A fifth public dial is
  refused until a slot frees, and gated services are outside the pool.

## The limit

An open `ping` or `speed` is metered: one run per caller per second, and a stream caps at 60 s/1 GiB
(ping) or 64 MiB/15 s (speed). Keep diagnostics gated if you need the full link.

## Next

- [Keys](../keys.md#the-gate) why the default is refuse, and what the gate checks.
- [Family media center](family-media-center.md) admit a known group instead of everyone.
- [Commands](../reference/commands.md#serve) serve, and every service form.
