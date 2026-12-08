Back to [Commands index](../commands.md).

# <a id="serve"></a>`swoosh serve`

Serve services on this machine for those you admit. A `serve` that names services serves exactly those for
this run and saves nothing. A bare `serve` serves the saved services, or `ping` and `speed` if none are saved;
[`swoosh service`](service.md) changes what is saved.

<!-- generated: usage from `swoosh serve -h`; option lines curated -->
```
Usage: swoosh serve [OPTIONS] [service]...
  [service]...               Serve exactly these for this run, without saving them
  --with <service>           Also serve this service, for this run
  --without <service>        Omit a saved/default service for this run
  --public <service>         Open these services to anyone, comma-separated
  --public-unsafe <service>  Open these raw streams to anyone
  --expires <d>              Serve for this long, then stop (30m, 2h, 1d)
  --admit <root key>         Admit another root's devices, for this run
```

**Example.** `swoosh serve ssh tv=tcp:127.0.0.1:8096` serves a shell and a local TCP service for this run.
`swoosh serve --with web=tcp:127.0.0.1:3000 --without ping` serves the saved services with `web` added and `ping`
left out.

**Things to know.**

```
Built in, served under their own names:
  ssh                   a shell on this machine
  ping                  round-trip probe
  speed                 throughput test
  proxy:<url>           requests to one site, from this machine
  recv:<dir>            files sent here, to <dir>, else the inbox

Under a name you give (web=tcp:localhost:3000):
  tcp:<address>:<port>  a TCP service this machine reaches
  unix:<path>           a Unix socket on this machine
  file:<path>           a file's bytes
  fifo:<path>           a named pipe, live
  stdin:                this process's stdin
  echo:                 sends back whatever it receives
```

[Services](../services.md) has the rest.

`--with` and `--without` start from the saved services, or `ping` and `speed` if none are saved. Both repeat, and
neither goes with services typed after `serve`. `--with` takes a name that is already saved only with the same
target, and `--without` refuses a name that is not in that list. Neither changes the saved services or which
are off.

A running `serve` keeps the services it started with. A saved service added or given a new target is not served
until the next start, and `serve` warns on stderr. A service that is off says so at the start, with the command to
turn it on. Both are on stderr, the notice when `serve` starts and the warning when the file changes:

```console
tv is off.
To turn it on:
  swoosh service on tv
warning: service web changed in serve.toml
  It applies to the next bare start, or one with --with or --without.
```

A bare `serve` serves the saved or default services, and removing a service from the saved list makes it refuse
new connections to that service while it runs. A `serve` given its services, typed or with `--with` or
`--without`, keeps serving them whatever is saved. `swoosh service off <service>` makes either refuse new
connections to that service, and `on` ends that. A connection already open is not ended by a removal, `off` or
`on`. A `serve` that cannot read `serve.toml` refuses new connections to its services until it can. Each start,
including one a service manager makes, reads the saved or default services again.

Every `serve` also answers a few internal routes no service list names, such as `control.serve`, which your
devices use to stop it. Bare `swoosh status` lists them under `internal routes` while `serve` runs.
Each file a receive service lands prints one line on stderr, such as
`00:47  me/laptop sent 1.5 KiB: notes.txt`: the time, the sender, the size, then the file name. A sender with
no name here shows its whole key, and the file name goes on the next line.
The sender chooses the name, so control characters in it are shown escaped. If stderr falls behind, some
lines are dropped and a line says how many.

The banner prints on stdout when `serve` is ready. It gives this machine's name when it has one, its key,
how it is reached under `reach`, and what it serves. The `selection` row says where the list came from: `this run
only (not saved)`, `saved services, adjusted for this run`, `saved services` or `default services`. Each service
shows who it is open to: `your devices`, `anyone` where `--public` or `--public-unsafe` opened it, or `off`.
With `--expires` the banner ends with when `serve` stops. At a terminal, with no service manager running `serve`, it ends with `Press ctrl-c to stop.` To start
`serve` at login, see [Run swoosh at login](../../use-cases/run-at-login.md). Output from a new home with no
name, run from a script, so without the ctrl-c line:

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh serve --expires 1h ssh tv=tcp:127.0.0.1:8096
swoosh is serving

  key            ed01etoq4hmxulkpak6ggne65z67mkxgianr5eyla4sqjtmvlkfkkfnq

reach
  relays         on
  this network   192.168.0.126:52255

serving
  selection  this run only (not saved)
  ssh        your devices  sshd:
  tv         your devices  tcp:127.0.0.1:8096

Serving until 04:19 (1h).
```

The `relays` row shows the setting, not a connection: `on` means relays, lookup, the published key record and the
router port mapping are enabled, whether or not a relay is connected. `--local` turns off all four. With it the
title reads `swoosh is serving, with relays off`, the row reads `off (--local)`, and the banner lists each kind
of address this machine has. A machine with a public address can still be reached at it, and an address given
with `--peer` can be anywhere.

However `serve` ends (`--expires`, `swoosh stop`, ctrl-c, a service manager's stop), it prints a blank line
and `Stopped serving.` on stderr.

Your own devices reach every service this machine serves, a shell included where one is served. Everyone else gets in through a
link this machine made ([`swoosh share`](share.md)), or through a service you open:

- `--public <service>` opens that service to anyone, with no link. The shell and file receiving are never open
  to anyone. While `ping` or `speed` is public, the same limits apply to your own devices: see
  [Public service](../../use-cases/public-service.md#the-limit).
- `--public-unsafe <service>` opens a raw stream (`file:`, `fifo:`, `stdin:`) to anyone. A raw stream has no
  auth of its own, so `--public` refuses it and points at `--public-unsafe`: name only a file you mean to hand
  out.
- A direct connection shows the caller this machine's address, and a relay may carry a connection and sees who
  connects to whom.

A `file:` path or a `recv:<dir>` directory you type that does not exist, or sits under something that is not a
directory, refuses the start with `error: <path> does not exist` and exit 1, before `serve` binds. `serve` never
creates a named `recv:` directory, so a volume that is not mounted fails instead of filling the disk under it.
Plain `recv:` is the default inbox, and `serve` makes it when it is absent. A target saved in `serve.toml` is not
checked.
Every `serve` holds its home's lock, so `swoosh stop` and `swoosh status` find it, and a second `serve` for
the same home refuses; backgrounding is the supervisor's job. On Linux it needs `XDG_RUNTIME_DIR` set to a private directory.
Nothing typed after `serve` is kept for the next one: the services, `--with`, `--without`, `--public`,
`--public-unsafe`, `--admit` and `--expires` apply to that run only.
`--admit root:<key>` lets in the devices of that root for this run only, on a machine that trusts no
root; nothing is saved. Before `serve` starts, it prints on stderr `Admitting the devices of this root for
this run:`, the root's key, `This machine does not get the keys that root revoked.` and `A device that root
revoked still gets in.` It refuses this machine's
own key, a root revoked here, and a root saved as a person's, and `swoosh join` refuses while it runs.

See also [Services](../services.md) for every service form and who it is open to, [Commands index](../commands.md),
and [Common options](../commands.md#common-options).
