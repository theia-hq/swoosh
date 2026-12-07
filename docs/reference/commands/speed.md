Back to [Commands index](../commands.md).

# <a id="speed"></a>`swoosh speed`

Measure throughput to a machine.

<!-- generated: usage from `swoosh speed -h`; option lines curated -->
```
Usage: swoosh speed [OPTIONS] <machine>
  <machine>            me/<name>, <person>/<name>, a person, key or link
  --up                 Measure the upload direction (this machine sends)
  --down               Measure the download direction (this machine receives)
  --bidir              Measure upload and download at once
  -t, --secs <s>       How long to run, in seconds (5 unless -n is given)
  -n, --bytes <bytes>  Transfer this many bytes, not a fixed time
```

**Example.** `swoosh speed me/desk -t 3` measures download for 3 seconds.
It prints a title, `<machine>, download`, `<machine>, upload` or `<machine>, upload and download`, then a row per second with the rate over that second.
A blank and the result follow: a `path` row, then a row per direction with its rate, the bytes moved and the time.
The rates and times here are samples:

<!-- pending live-run: R2 -->
```console
$ swoosh speed me/desk -t 3
me/desk, download

  1 s    18.7 MiB/s
  2 s    18.7 MiB/s
  3 s    18.7 MiB/s

path       direct
download   18.7 MiB/s   56.1 MiB in 3.0 s
```

**Things to know.** Without `--up`, `--down` or `--bidir`, `speed` measures download. Those three exclude each
other, and so do `-t` and `-n`. With `--bidir` the result has an `upload` row and a `download` row.
The rows are on stdout. While a connection takes over a second to open, `speed` shows `Reaching me/desk…` on
stderr at a terminal, and erases it when the connection opens or fails.

The rate depends on the path: `direct`, or `relayed through <host>` when a relay carries the connection. A relay
sees who connects to whom ([Keys](../../keys.md#you-are-your-key)). The `path` row comes from a reading taken
after the run. When the path changed during the run, it reads `path       now direct` or `path       now relayed through <host>`.
If the reading fails, there is no `path` row, stderr says `warning: could not read the path of this run`, and the
exit code is unchanged.

A machine that refuses or breaks ends the run with an `error:` line on stderr:

- `me/desk refused speed`, with a reason under it where swoosh has one. The machine did not admit this machine to `speed`.
  One of your devices that does not serve it reads `me/desk does not serve speed`, with the command to add it under it.
- ``me/desk does not serve `speed`: <detail>``, `me/desk is rate limited: <detail>` or `me/desk is busy: <detail>`.
- `me/desk: reached, but refused: <detail>`.

`speed` reads the same with `swoosh serve` running.
A `speed` service open to anyone (`--public`) allows one transfer at a time, up to 64 MiB per direction and 15 seconds per stream, so a run may stop before `-t`, and `-n` above 64 MiB is refused as `rate limited`.

See also [Commands index](../commands.md) and [Common options](../commands.md#common-options).
