Back to [Commands index](../commands.md).

# <a id="status"></a>`swoosh status`

Show this machine: its key, lock, root, devices, contacts, links and services. `status <machine>` shows
how you reach one.

<!-- generated: usage from `swoosh status -h`; option lines curated -->
```
Usage: swoosh status [OPTIONS] [machine]
  [machine]  me/<name>, <person>/<name>, a person, key or link
```

**Example.** With a key, no saved service list and nothing running, `swoosh status` starts with this block:

<!-- live-run: local status with a key, no saved service list and no running serve; only the first block captured; the step below it is left out -->
```console
this machine     not one of your devices yet
  key            ed01slc6uxmtglqlm77rtvyq6mkcwkd5nhumkipcpkgoemdmxchhoa6a
  lock           none
  serving        ping, speed, when swoosh serve runs
  home           /home/ada/.local/state/swoosh
```

**Things to know.** Bare `status` reads this machine's own files and never dials, so it runs with nothing
serving and never asks for a passphrase. The report is on stdout; notices are on stderr. `swoosh key` prints
the key alone, for a script.

A machine that is not one of your devices ends the report with one step: run `swoosh join` on a machine to make it one.

The report is blocks a blank line apart: `this machine`, `your root`, `reach`, `internal routes`, `devices`,
`contacts` and `links you shared`, in that order. A block with no row is left out, and `this machine` always
ends with its `home` row. On a device, `devices` is your root's list, and its title reads
`devices (as of the last sync, …)`. A contact saved as one machine reads `one machine` beside its key.

The `serving` row appears on every home with a key. It shows service names, with `(off)` beside those turned off.
Use those names with `swoosh service on` or `swoosh service off`.

- While `swoosh serve` runs, the row names what is running: a running service that is not saved is listed after the saved ones, and a saved one not yet running is left out. A name `swoosh serve` is refusing reads `(refusing new connections)`; retargeted names still refer to the old route.
- When no `swoosh serve` runs for this home, the row says what `swoosh serve` would start. An emptied list says `nothing, even when swoosh serve runs`.
- If `serve.toml` cannot be read or its service list is invalid, the row says `unknown`; stderr names the file
  and the reason, and `status` still exits 0.
- If `swoosh serve` runs for this home and `status` cannot reach it, the row says
  `swoosh serve runs here, but this command cannot reach it`; stderr gives the reason, and `status` still exits 0.
- When admitting devices, `admitting root:` and the root key follow the service list.

With `swoosh serve` running here, bare `status` also lists how it is reached under `reach`, with the public, tunnel and
this computer addresses the banner can leave out, and the routes it answers under `internal routes`, and who reaches each.
Both are left out when the serving row says `unknown`.

**With a machine,** `status` dials it and probes it once. A healthy machine prints one line on stdout: the name, the path
and the round-trip time. For one of your own devices the line ends with what it serves (`; serving ssh, web`, or
`; serving nothing`). The path is `direct` or `relayed through <host>`; a relay sees who connects to whom
([Keys](../../keys.md#you-are-your-key)).

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh status me/nas
me/nas   reachable, direct, 168.1 ms; serving ping, speed, ssh
```

While a connection takes over a second to open, `status` shows `Reaching me/nas…` on stderr at a terminal, and
erases it when the connection opens or fails.

Any other result exits 1 with one `error:` line on stderr and nothing on stdout:

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh status <key>
error: ed012f2dq3gx…: reached, but refused
  It does not answer ping for you.
```

- `could not reach me/nas`.
- `me/nas: reached, but refused`, then a reason line: `nas does not count this machine as one of your devices.` from one of your devices, or `It does not answer ping for you.` from any other machine. Any other refusal is `me/nas: reached, but refused (<its reason>)`.
- `me/nas: reached, but the probe failed`, then either a sentence of swoosh's own or the machine's words on a
  `  reason   <text>` row. One of your devices that answers its list with anything but the list fails this way, and the sentence says what it sent, or that it ended the request without an answer.
- `me/nas: reached, but the probe went unanswered (1 sent, 0 back)`.

When the name leaves too little room, the reason of a refusal also goes on a `  reason   <text>` row.
The path is read after the probe, so one machine can show `relayed through <host>` on one run and `direct` on the
next. [Why a path changes](../../transports.md). `status` works the same through `swoosh serve`. If the path
cannot be read, the line has no path, stderr says `warning: could not read the path of this run`, and the
exit code is unchanged.

See also [Commands index](../commands.md) and [Common options](../commands.md#common-options).
