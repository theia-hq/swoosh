Back to [Commands index](../commands.md).

# <a id="ping"></a>`swoosh ping`

Measure the round-trip time to a machine, like `ping(8)` but addressed by key.

<!-- generated: usage from `swoosh ping -h`; option lines curated -->
```
Usage: swoosh ping [OPTIONS] <machine>
  <machine>         me/<name>, <person>/<name>, a person, key or link
  -c, --count <n>   How many probes to send [default: 4]
  -i, --interval <s>   Seconds between probes [default: 1]
```

**Example.** `swoosh ping me/nas -c 4` prints a title and a blank, a row per probe as it lands, a blank, then a summary.
The title is `<machine>, direct` or `<machine>, relayed through <relay>`; `unknown` stands where the path cannot be told.
Each row is one round-trip time in ms, right-aligned.
A probe with no reply prints ` no answer`.
A relay carrying the connection sees who connects to whom ([Keys](../../keys.md#you-are-your-key)).
If the path changes during the run, a row `<machine>, now <path>` appears between the probe rows, such as `now direct` once a relayed connection finds a direct path.
The summary is `<answered> of <sent> answered` with the min, avg and max of the answered probes.
[Why a path changes](../../transports.md).

<!-- pending live-run: R2 -->
```console
$ swoosh ping me/nas -c 4
me/nas, relayed through relay.example

    1.0 ms
    2.0 ms
me/nas, now direct
    3.0 ms
    4.0 ms

4 of 4 answered   min 1.0 ms   avg 2.5 ms   max 4.0 ms
```

**Things to know.** The rows are on stdout. While a connection takes over a second to open, `ping` shows
`Reaching me/nas…` on stderr at a terminal, and erases it when the connection opens or fails.

If no probe is answered, the summary is `0 of 4 answered` and `ping` exits 1. If some are, it exits 0.

A probe that fails prints its words in one `error:` line on stderr and no report line on stdout, and `ping` exits 1.
The line is one of these:

- `could not reach me/nas`. A run that set `--local` or `--resolver` gets lines under it on what to check.
- `me/nas refused ping`, with a reason under it where swoosh has one. The machine did not admit this machine to `ping`.
  One of your devices that does not serve it reads `me/nas does not serve ping`, with the command to add it under it.
- `me/nas: reached, but refused (<its reason>)`. The machine answered and said no.
- `me/nas: reached, but the probe failed (<cause>)`. The machine answered, then the exchange broke.

<!-- pending live-run: R6 -->
```console
$ swoosh ping me/nas
error: me/nas: reached, but refused (unavailable: busy)
```

`ping` works the same through `swoosh serve`.
If the path cannot be read after the run, a move to a new path after the last probe is not shown, stderr says
`warning: could not read the path of this run`, and the exit code is unchanged.

See also [Commands index](../commands.md) and [Common options](../commands.md#common-options).
