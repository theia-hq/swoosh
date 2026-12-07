Back to [Commands index](../commands.md).

# <a id="sync"></a>`swoosh sync`

Exchange your list of devices with your other devices.

<!-- generated: usage from `swoosh sync -h`; option lines curated -->
```
Usage: swoosh sync [OPTIONS]
```

**Example.** `swoosh sync` asks every device of yours, one at a time. It takes the newest list of your
devices from any device that holds a newer one, and gives it to any device that lacks it, asking again any
device it asked before it took a newer list. It prints one report on stdout:

<!-- pending live-run: R9 -->
```console
$ swoosh sync
took the newest list of your devices from me/nas; gave it to me/desk (me/tv did not answer).
```

**Things to know.** Each device has 5 seconds to answer, and `sync` spends 20 seconds at most, longer
when it first picks up this machine's renewal. The report names each device that did not answer; if no device answered, it says
`no device answered; your devices get it at their next sync.` It runs only on one of your devices, or where your root is kept; anywhere else it refuses with
`this machine is not one of your devices yet`. Your devices also do this on their own: every `swoosh serve`
asks as it starts, then once an hour, and a command that reaches one of your devices asks it when this
machine has not heard from any device for an hour.

A device that holds a different list at the same number is named under
`This device holds a different list of your devices:`, and `sync` keeps every revoked key from both. A device
that sends a list signed by a key that is not your root is named, and its list is not taken:

<!-- pending live-run: R9 -->
```console
This device sent a list of your devices signed by a key that is not your root:
  me/nas
```

When your devices refuse this machine because its date has ended or was revoked here, `sync` takes its
renewal from one of them, as `took your renewal from me/nas: this machine is me/laptop until 5 Mar 2027.`
If none has one, it says `None of your devices had a renewal for this machine.` and names the
`swoosh invite <name>` to run where your root is kept.

If `swoosh serve` is running here, `sync` runs through it; if `serve` stops, `sync` ends with
`error: swoosh serve stopped here and ended the connection to me/nas`.

See also [Commands index](../commands.md) and [Common options](../commands.md#common-options).
