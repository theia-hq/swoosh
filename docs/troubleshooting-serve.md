# Troubleshooting: swoosh serve

Back to [troubleshooting](troubleshooting.md). These are the lines `swoosh serve` prints, and the ones other
commands print when they meet a `swoosh serve` running on the same machine. `<name>` and `<path>` stand for what
swoosh printed there.

## does not apply while swoosh serve runs here

```
error: --relay or SWOOSH_RELAY does not apply while swoosh serve runs here
  Commands here connect through swoosh serve.
  Set it on swoosh serve, or stop swoosh serve and run this command again.
```

While `swoosh serve` runs on this machine, commands that reach a machine go through it, so `--local`, `--relay`
and `--resolver` (and their `SWOOSH_` variables) belong on `serve`.

## swoosh serve is running

```
error: swoosh serve is running
  Stop it first:
    swoosh stop
```

A `swoosh serve --admit` run is going here, and this command would change which root this machine trusts. Stop
it, run the command, then start `swoosh serve` again.

## swoosh serve is running, or this machine's key is being replaced

```
error: swoosh serve is running, or this machine's key is being replaced
  If it is serve, stop it:
    swoosh stop
  If it is a key replacement, wait for it to finish.
```

Either `swoosh serve` runs here, or `swoosh leave --new-key` is replacing this machine's key in another
terminal.

## swoosh serve is already running here

```
error: swoosh serve is already running here (pid <n>)
  It serves ping, speed.
```

A second `swoosh serve` for the same home cannot start. The lines under the head name what the running one serves
and the one command that fits what you typed: `swoosh stop` first for a flag that changes how it runs,
`swoosh service on <name>` for a service it has turned off, or `swoosh service add <name>` to save one for the
next bare start.

## swoosh serve is running for this home, but this command cannot reach it

<!-- pending live-run: R10 -->
```
error: swoosh serve is running for this home, but this command cannot reach it
  Nothing answers at <path>.
  If swoosh serve has just started, run this command again.
  Otherwise set XDG_RUNTIME_DIR to the value swoosh serve has.
```

<!-- pending live-run: R10 -->
```
error: swoosh serve is running for this home, but this command cannot reach it
  Nothing answers at <path>.
  If swoosh serve has just started, run this command again.
  Nothing was stopped.
  To stop it, end the swoosh serve process for this home where it runs.
```

The command found that `swoosh serve` holds this home but could not find its socket. On Linux both find it
through `XDG_RUNTIME_DIR`, so the two shells need the same value. If it is unset the line says so and names
`/run/user/$(id -u)`. `swoosh stop` and `swoosh status` meet the same case. `stop` adds `Nothing was stopped.`,
then `kill <pid>` or the line that says to end the `swoosh serve` process where it runs. `status` shows it on its
`serving` row and prints the same lines on stderr, without `error:` and without the lines after the third.

## swoosh serve on this machine is a different version, swoosh serve did not answer here

```
error: swoosh serve on this machine is a different version
  Restart it with this version.
```

```
error: swoosh serve here is a different version
  Restart it with this swoosh.
```

```
error: swoosh serve did not answer here
  Restart it.
```

```
error: swoosh serve did not answer here
  Run this command again.
  If swoosh serve still does not answer, restart it.
```

The command went through the `swoosh serve` running here and it could not take the request. The first two heads
mean that `swoosh serve` is another version of swoosh than the command. The last variant means a phase of the
exchange ran out of time: run the command again once, and restart `swoosh serve` if it fails again. To restart,
stop it and start it again:

```
swoosh stop
```

`swoosh stop` goes over the same socket the command used, so it can fail the same way. If it does not answer,
end the `swoosh serve` process with your system's tools. Starting `swoosh serve` while it runs prints its pid, as
`swoosh serve is already running here (pid <n>)`. Then start `swoosh serve` again.

When `revoke` prints one of these after its change landed, the lines end `Restart it; the sync it runs as it
starts tells your devices.` or `Restart it with this version; the sync it runs as it starts tells your devices.`
When `invite` or `root restore` prints it, the change is made and saved here and your devices have not been told
yet.

## swoosh serve stopped here and ended the connection

```
error: swoosh serve stopped here and ended the connection to me/nas
  Commands here connect through it while it runs.
  Run this command again to reconnect.
```

`swoosh serve` stopped while the command was using it. Run the command again. The last line differs when the
act had already landed, and then a rerun is not advised, because it may refuse or repeat the act:

```
  Start it again.
  Start it again; the sync it runs as it starts tells your devices.
```

The first is for `invite`, `root restore` or a `revoke` a newer list kept back. The second is for a `revoke`
that was published: a restarted `swoosh serve` tells your devices as it starts. For `send`, the last line reads
``Run this command again to reconnect, without the files already marked `sent`.``, so a rerun does not send
those again, or ``Every file was marked `sent`.`` when nothing is left to send.

## swoosh serve's socket is not private to you

```
error: swoosh serve's socket is not private to you
  <path> is not yours alone.
  Nothing was sent through it.
```

The socket or its directory is owned by another user, is open to others, or is a symbolic link. Nothing was sent
through it. This can be a mistake, or another user placing a socket where your commands send requests. Check who
owns the path before you do anything else.

```
ls -ld <path>
```

`swoosh stop` goes over this same socket, so it is refused with the same line. If the owner is not you, do not
use the socket; set `XDG_RUNTIME_DIR` to a directory only you can use.

When the second line reads `The process answering at <path> is not known to be yours.`, the path is fine and the
process answering at it is another user's or could not be identified, and swoosh prints no number for it.

When the head reads `another process is answering swoosh serve's socket`, the answering process is yours but is
not the one `serve.lock` records, and the line names its number. Check what it is, and end it only if it is a
`swoosh serve` you no longer want:

```
ps -o user=,comm= -p <pid>
```

Start `swoosh serve` again only once you know what that process was.

## swoosh serve needs a private runtime directory

```
error: swoosh serve needs a private runtime directory
  Set XDG_RUNTIME_DIR to a directory only you can use.
  For example:
    export XDG_RUNTIME_DIR=/run/user/$(id -u)
  Or run it as a systemd --user service.
```

On Linux, `swoosh serve` and the commands that talk to it find each other under `XDG_RUNTIME_DIR`. Set it to a
directory only you can use.

## <path> does not exist

```
error: <path> does not exist
```

`swoosh serve` was given a `file:` service or a `recv:<dir>` directory that is not there, and refuses to start. For
`recv:<dir>`, make the directory or mount its volume; `serve` does not create it. Otherwise fix the path or take
the service out of the command.

## serve.toml

`serve.toml` is the file in your home where `swoosh service add` saves what `swoosh serve` starts with. swoosh
writes it; edit it only through `swoosh service`.

<!-- live-run: sample output from a Mac; from a `swoosh serve` that was running when the file changed -->
```
warning: the relay in serve.toml changed
  It takes effect at the next start.
```

<!-- live-run: sample output from a Mac; from a `swoosh serve` that was running when the file changed -->
```
warning: service web changed in serve.toml
  It applies to the next bare start, or one with --with or --without.
```

`swoosh serve` is running and the file changed: the relay, the resolver or a service. A running `serve` keeps
what it started with. Stop it and start it again to use the change.

```
error: <path> was changed outside swoosh: refusing to use it
```

The file is not one swoosh wrote: it is not valid TOML, a field has the wrong type or a key is unknown. Nothing
is served from it. Undo your edit, or remove the file and save your services again with
`swoosh service add`. Removing it also forgets which services you turned off, so they serve again, and the relay
and resolver you saved: set them again with `--relay` and `--resolver` on `swoosh serve`, and turn off again
what you had off with `swoosh service off <name>`. A running `serve` that can no longer read the file refuses
new connections to the services it started until it can read it again.

```
error: <word> is reserved; no service can have that name
  It is in:
    <path>
  Remove it there.
```

A service saved in `serve.toml` has a name swoosh keeps for itself (`me`, `root`, `anyone`, `control`, `lookup`).
Remove it from the file.

```
error: the relay in <path> is not a usable relay, and swoosh will not fall back to the default one
```

The relay or resolver saved in `serve.toml` is not a URL swoosh can use. swoosh does not switch to the default
one without telling you. Fix the URL in the file.

## Next

- [Troubleshooting](troubleshooting.md) the other entries.
- [`swoosh serve`](reference/commands/serve.md) its flags and what it prints.
- [Transports](transports.md) `--local`, `--relay` and `--resolver`.
