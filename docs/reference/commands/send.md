Back to [Commands index](../commands.md).

# <a id="send"></a>`swoosh send`

Push a file or directory to a machine.

<!-- generated: usage from `swoosh send -h`; option lines curated -->
```
Usage: swoosh send [OPTIONS] <path>... <machine>
  <path>...           The files or directories to push
  <machine>           me/<name>, <person>/<name>, a person, key or link
```

**Example.** `send` prints one `Sent` line per file, on stderr:

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh send app.tar me/nas
Sent app.tar (200.0 KiB) to me/nas.
```

A directory sends every file under it, each named from the directory's own name.
While a connection takes over a second to open, `send` shows `Reaching me/nas…` on stderr at a terminal, and
erases it when the connection opens or fails.

**Things to know.** The receiver stays online with `swoosh serve recv:/srv/releases` (saving into that
directory).
Each file is hashed with BLAKE3 and checked again as it arrives, so a file corrupted or changed while it was
sent does not land.
A name the receiver already holds with other content is refused, never replaced; the same file again counts as sent.
Stdout stays empty. A path that does not exist or cannot be read ends `send` before it dials anything, with
`error: no such path: <path>` or `error: could not read <path>: <reason>`.

A file that is not sent prints `warning: did not send <file>: <reason>` and the run goes on with the others. The reason
is swoosh's, such as `could not open it: permission denied`, `could not read it: <kind>` or
`could not read directory <dir>: <kind>`, or what broke the transfer, such as `peer rejected the transfer` for a name
the receiver holds. A reason that does not fit beside the name goes on its own row, `  reason   <text>`. Then `send` ends with `error: 1 item could not be sent` (or `error: <n> items could not be sent`), with
`The others were sent.` under it when some landed, and exits non-zero.

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh send notes.txt old.txt me/nas
Sent notes.txt (12 B) to me/nas.
warning: did not send old.txt: peer rejected the transfer
error: 1 item could not be sent
  The others were sent.
```

If the machine refuses or cannot be reached, or the same failure would hit every file, `send` stops with one `error:` line instead.
If `swoosh serve` here has stopped answering, `send` stops with `error: swoosh serve did not answer here`.
If `swoosh serve` here stops during a `send`, `send` ends with `error: swoosh serve stopped here and ended the connection to <machine>`.
Run it again without the files already marked `sent`; if every file was marked `sent`, there is nothing to send.
If the receiver does not answer a file within 10 minutes of its last byte, `send` prints a `warning: did not send` line saying so, and the file may have arrived.

See also [Commands index](../commands.md) and [Common options](../commands.md#common-options).
