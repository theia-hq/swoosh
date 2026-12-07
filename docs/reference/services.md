# Services: what a machine can serve

A service is a named target this machine serves: `name=target`. `swoosh serve` checks every connection before it
answers ([who gets in](../keys.md#who-gets-in)). A caller it admits gets a byte stream to the target it named:
the name is what a caller asks for, the target is what the bytes come from. A <a id="names"></a>name is an
address, not a permission. Two names can point at the same target (`a=sshd: b=sshd:`); each has its own links,
its own `swoosh service on` and `off` setting, and its own opening to anyone.

This page is the catalog: every target you can serve, what it does, and who it is open to.

## Available today

A bare `swoosh serve` serves this machine's saved list of services ([`swoosh service`](commands/service.md)),
or `ping` and `speed` if no list was ever saved. [`swoosh serve`](commands/serve.md) lists every form an
entry takes, and its flags. A scheme that takes no argument refuses one: `ping=ping:80` is an error, not a
forward to a machine called `ping`.

### `ping:`

Round-trip time probe. A caller runs `swoosh ping <machine>` against it.

- Open to: your devices and links this machine made, uncapped. `--public ping` opens it to anyone, and
  then every caller, your own devices too, gets one ping run per second and a stream that ends at 60 seconds
  or 1 GiB.
- Example: `swoosh serve ping`
- Limits: [measure](https://github.com/theia-hq/services/blob/main/crates/measure/README.md).

### `speed:`

Throughput test. A caller runs `swoosh speed <machine>` against it.

- Open to: your devices and links this machine made, uncapped. `--public speed` opens it to anyone, and
  then every caller, your own devices too, gets one transfer at a time, 64 MiB per direction and a stream that
  ends at 15 seconds.
- Example: `swoosh serve speed`
- Limits: [measure](https://github.com/theia-hq/services/blob/main/crates/measure/README.md).

### `sshd:`

A shell on this machine, run as the user that runs `serve`, with no ssh keys or passwords to set up. Serve it
as `ssh`, the name `swoosh ssh` asks for by default.

- Open to: your devices and links this machine made. It is never open to anyone: `--public ssh` is refused, and
  so is a link to `anyone`.
- Example: `swoosh serve ssh`
- To front an existing sshd instead, use a forward: `swoosh serve ssh=tcp:127.0.0.1:22` keeps SSH's own
  auth.
- Turning it off or removing it leaves an open shell running: see [service](commands/service.md).
- Limits: [the shell engine](https://github.com/theia-hq/services/blob/main/crates/sshh/README.md).

### `recv:<dir>`

Receive pushed files into a directory.

- Open to: your devices and links this machine made. It is never open to anyone.
- Example: `swoosh serve recv:/srv/releases`
- <a id="inbox"></a>`recv:` alone saves into an inbox:
  `~/Library/Application Support/swoosh-inbox` on macOS; on Linux `$XDG_DATA_HOME/swoosh/inbox`, or
  `~/.local/share/swoosh/inbox` when that is not set.
- Refused: your home directory, the swoosh home (its default, or the directory `--home` names), a
  directory that holds it, and a directory inside it.
- Limits: [transfer](https://github.com/theia-hq/services/blob/main/crates/transfer/README.md).

### `proxy:<url>`

The machine makes an HTTP `GET`/`HEAD` to the site for the caller and streams the response back.

- Open to: your devices and links this machine made. `swoosh serve proxy:<url>` serves it as `proxy`;
  `<name>=proxy:<url>` names another. It reaches only the site its URL names, and `--public <name>` opens it to
  anyone, for that site only. A proxy is always served with its URL.
- Example: `swoosh serve news=proxy:https://news.example`
- Limits: [the proxy engine](https://github.com/theia-hq/services/blob/main/crates/fetch/README.md).

### `tcp:<address>:<port>` and `unix:<path>`

Serve an existing local TCP port or Unix socket. The bytes pass through, so the service keeps its own protocol
and login.

- Open to: your devices and links this machine made. `--public web` is allowed: you stood the socket up, and
  opening it gives that socket to anyone.
- Example: `swoosh serve web=tcp:127.0.0.1:8080` or `swoosh serve db=unix:/run/db.sock`
- Limits: [tightbeam](https://github.com/theia-hq/tightbeam#what-a-forward-carries).

### The raw streams: `file:`, `fifo:`, `stdin:`

Serve bytes out of a path or this process's stdin. A `stdin:` or `fifo:` source serves one consumer by
default; append `+lossy` to fan out to many, dropping bytes for a consumer that falls behind (a live
feed, never exact bytes).

- Open to: your devices and links this machine made. A raw stream has no login of its own, so `--public` refuses
  it and points at `--public-unsafe`, which shows the resolved absolute path (or the piped stdin) in the
  banner.
- Example: `swoosh serve logs=file:/var/log/app.log`, then `--public-unsafe logs` to open it.
- `+lossy` is refused on any other scheme, `file:` included.
- Limits: [tightbeam](https://github.com/theia-hq/tightbeam#what-a-forward-carries).

### `echo:`

Returns the caller's own bytes and opens nothing else on this machine.

- Open to: your devices and links this machine made. `--public demo` is allowed: nothing local is exposed, and
  it can only reflect the bytes the caller sent.
- Example: `swoosh serve demo=echo:`
- Limits: [tightbeam](https://github.com/theia-hq/tightbeam).

### `control.sync`

How your devices keep one list of your devices. Every `swoosh serve` serves it, whatever else you name;
no entry can name it. Your other devices reach it on their own, and with `swoosh sync`.

- Open to: your devices only, like `control.serve`. A `swoosh:` link naming it is refused at the
  route. It has no cap, and no public form can open it.
- Limits: [sync](commands/sync.md).

### <a id="control-serve"></a>`control.serve`

How your devices stop a machine and list what it serves. Every `swoosh serve` serves it, whatever else
you name; no entry can name it.

- Open to: your devices only. Anyone else is refused, and a `swoosh:` link naming it is refused at the route.
- Client: `swoosh stop me/<name>` and `swoosh status me/<name>`.
- Limits: [stop](commands/stop.md), [status](commands/status.md).

## Who gets in

A service is open to your own devices and to links this machine made unless you open it.

- `--public <name>` opens a named service that has a public form: `ping`, `speed`, a proxy to one site, a
  forward, `echo`. The shell and `recv:` are refused, and so are `control.*` names.
- `--public-unsafe <name>` is the separate, louder opt-in for a raw stream (`file:`, `fifo:`, `stdin:`).
  `--public` refuses those and points here; a service that is not a raw stream is pointed back at `--public`.
- Each flag must name a service you serve; an unknown name fails at startup, before `serve` serves.
- Four public streams run at once on a machine, across every open service. One caller can hold all four, and
  your own devices are then refused `ping` and `speed` until one ends: see
  [Public service](../use-cases/public-service.md#the-limit).

## Adding your own

swoosh serves only the forms above; there is no plugin loader. A service of your own is code in a program that
uses the [tightbeam](https://github.com/theia-hq/tightbeam#inject-a-named-service) library, with the
[services](https://github.com/theia-hq/services) crates for the ones swoosh serves.

## Limits

Every service row links the doc that owns its sharp edges. The limits of each service live in the
[services repo](https://github.com/theia-hq/services); the raw-stream and forward rules live in the
[tightbeam README](https://github.com/theia-hq/tightbeam#what-a-forward-carries). On the command side:
[serve](commands/serve.md) for the flags, and [send](commands/send.md), [proxy](commands/proxy.md),
[ssh](commands/ssh.md), [forward](commands/forward.md), [service](commands/service.md),
[stop](commands/stop.md), and [sync](commands/sync.md) for the client verbs. Who gets in is
[Keys](../keys.md#who-gets-in). An open `ping` or `speed` is limited, per
[Public service](../use-cases/public-service.md#the-limit).

## Next

- [`swoosh serve`](commands/serve.md) serve services, and every flag.
- [Keys](../keys.md#who-gets-in) who gets in.
- [Public service](../use-cases/public-service.md) open a named service to anyone, deliberately.
