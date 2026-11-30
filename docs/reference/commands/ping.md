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

**Example.** `swoosh ping me/desk -c 4` prints a title and a blank, a row per probe as it lands, a blank, then a summary.
The title is `<machine>, direct` or `<machine>, relayed through <relay>`.
Each row is one round-trip time in ms, right-aligned.
A probe with no reply prints ` no answer`.
If the path changes mid-run, a row `<machine>, now <path>` appears between the probe rows.
A session that starts relayed prints `now direct` when a hole punch lands.
The summary is `<answered> of <sent> answered` with the min, avg and max of the answered probes.
[Why a path changes](../../transports.md#iroh).

<!-- manual: sample numbers, not a measurement -->
```
me/nas, relayed through relay.example

    1.0 ms
    2.0 ms
me/nas, now direct
    3.0 ms
    4.0 ms

4 of 4 answered   min 1.0 ms   avg 2.5 ms   max 4.0 ms
```

**Things to know.** If no probe is answered, the summary is `0 of 4 answered` and `ping` exits 1.
If the peer refuses the service or never admitted you, `ping` says so and exits non-zero.
`ping` works the same through `swoosh serve`.
If the path cannot be read after the run, a move to a new path after the last probe is not shown, and stderr says
`warning: could not read the path of this run`, and the exit code is unchanged.

See also [Commands index](../commands.md) and [Common options](../commands.md#common-options).
