Back to [Commands index](../commands.md).

# <a id="service"></a>`swoosh service`

Show or change what this machine serves

<!-- generated: usage from `swoosh service -h`; option lines curated -->
```
Usage: swoosh service [OPTIONS] [COMMAND]
  add <service>...   Add services to what this machine serves
  rm <service>...    Remove services from what this machine serves
  on <service>       Turn a service on here
  off <service>      Turn a service off here
```

**Example.** With `web=tcp:localhost:3000` configured and serving:
<!-- capture: swoosh service -->
```console
$ swoosh service
  web  tcp:localhost:3000  on
```

**Things to know.** Bare output lists the saved services in configured order. While serving, a service that is running but not saved follows them as `on, not saved`, and a name marked off with no saved service as `off, no service saved`. A service the running serve is refusing, for example one just removed, reads `refusing new connections`. A running service shows the target it started with; a changed target appears in the state column for the next start. `off` comes from the saved file, and `from the next start` marks an added service that is not yet running. These are local snapshots, not health checks; the saved list and running state can change between reads. Targets are escaped and printed whole. Expanded rows put the target and state below the service name. With no `serve` running, the list ends with `Not serving now.` and the command to start one.

If detail exceeds its display limits, the listing fails without partial rows. Those limits do not apply to [`swoosh status`](status.md), which reports names without targets.

`add` and `rm` change this machine's list, which a bare `swoosh serve` serves; `add` takes
`serve`'s forms ([Services](../services.md)), and refuses a name already saved with another target: remove it,
then add it. A running bare `serve` serves an added service, or a new target, from its next start, and refuses new
connections to a removed one. A `serve` given its services (typed after `serve`, or with `--with` or `--without`)
keeps them whatever is saved. `off` turns any named service off, saved or not, and `on` clears that, for a saved
service or a name marked off. Both act on new connections of either kind of `serve`, and `off` holds across
restarts. A connection already open is not ended by `add`, `rm`, `on` or `off`: `swoosh stop` ends it, and
so does a [revoke](revoke.md) of the link or device it came in on. They act on this machine only; for another of your machines, run them there:
`swoosh ssh me/nas -- swoosh service off ssh`.

Each result is on stderr, one sentence to a line. `off` for a name that is not saved says so on a second line:

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh service add web=tcp:127.0.0.1:3000
Added web to the saved list.
$ swoosh service off web
Turned web off here.
$ swoosh service off db
Turned db off here.
It is not saved here.
$ swoosh service on web
Turned web on here.
$ swoosh service rm web
Removed web.
$ swoosh service on cache
error: cache is not saved here; add it: swoosh service add cache=tcp:<address>:<port>
```

`on` refuses a name that is neither saved nor marked off, as the last line shows.

See also [Commands index](../commands.md) and [Common options](../commands.md#common-options).
