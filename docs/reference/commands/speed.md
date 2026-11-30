Back to [Commands index](../commands.md).

# <a id="speed"></a>`swoosh speed`

Measure throughput to a machine, like `iperf` but addressed by key.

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

**Example.** `swoosh speed me/desk --bidir -t 5` measures upload and download at once.
It prints a title, `<machine>, download`, `<machine>, upload` or `<machine>, upload and download`, then a row per second with the rate over that second.
A blank and the result follow: a `path` row, then a row per direction with its rate, the bytes moved and the time.
The result of a download looks like this, with sample numbers:

<!-- manual: sample numbers, not a measurement -->
```
path       direct
download   18.7 MiB/s   93.6 MiB in 5.0 s
```

**Things to know.** Numbers depend on the live path (direct vs relayed).
The `path` row comes from a reading taken after the run.
If that fails, there is no `path` row and `speed` warns on stderr that it could not read the path.
The exit code is unchanged.
It reads the same with `swoosh serve` running.
A `--public` speed route binds the metered engine: one transfer at a time, a 64 MiB per-direction and 15-second per-stream cap.

See also [Commands index](../commands.md) and [Common options](../commands.md#common-options).
