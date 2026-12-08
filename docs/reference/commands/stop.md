Back to [Commands index](../commands.md).

# <a id="stop"></a>`swoosh stop`

Stop swoosh serve on this machine, or on one of your own devices.

<!-- generated: usage from `swoosh stop -h`; option lines curated -->
```
Usage: swoosh stop [OPTIONS] [me/<name>]
  [me/<name>]  One of your own devices; leave it out to stop this machine
```

**Example.** End a CI runner's hold early, from your laptop:

<!-- live-run: sample output from a Mac; the key differs on every run -->
```console
$ swoosh stop me/ci-runner
Stopped me/ci-runner (ed01vzbtwxts…).
It serves again when swoosh serve next runs on ci-runner.
```

Bare `swoosh stop` stops swoosh serve on this machine: `Stopped swoosh serve here (pid 4121).`

**Things to know.** It stops swoosh serve, not the machine. A machine that
[runs swoosh serve at login](../../use-cases/run-at-login.md#the-limit) starts it again on its own. `stop` takes
only your own devices, by name. A contact's machine, a key or a link is refused, because only
[your devices can stop a machine](../services.md#control-serve). The stopped machine prints which device
stopped it: `Stopped by me/laptop (ed01h9v2d8t3…).`

Just after swoosh serve starts, a machine does not take a stop from another device until it has
[synced with your devices](sync.md). Each refusal puts one sentence on a line:

<!-- live-run: sample output from a Mac; the three errors come from three runs, and the first also prints the usage -->
```console
$ swoosh stop ci-runner
error: swoosh stop takes one of your machines: swoosh stop me/ci-runner
$ swoosh stop me/ci-runner
error: me/ci-runner has just started; it cannot be stopped from here yet
  ci-runner is still syncing with your devices.
  Try again in a minute.
$ swoosh stop me/ci-runner
error: could not reach me/ci-runner: it is offline or not running swoosh serve
  Nothing was stopped.
```

<!-- pending live-run: stop with serve.lock held and no socket -->
```
error: swoosh serve is running for this home, but this command cannot reach it
  Nothing answers at /var/folders/nx/6whq7tfd2x7_zlsnj1q8w8g00000gn/T/swoosh-501/2f002fcdd7f89d20/control.sock.
  If swoosh serve has just started, run this command again.
  Nothing was stopped.
  To stop it anyway:
    kill 55902
```

If `swoosh serve` runs for this machine and `stop` cannot reach it, it prints the
[block `swoosh ping` prints](../../troubleshooting-serve.md#swoosh-serve-is-running-for-this-home-but-this-command-cannot-reach-it),
then `Nothing was stopped.` It gives `kill <pid>` only for a swoosh process of yours that holds this home;
otherwise it says to end the `swoosh serve` process where it runs. It exits 1.

If `swoosh stop` cannot confirm that the device stopped, it ends with
`error: could not confirm that me/nas stopped; it may still be serving`. Run `swoosh status me/<name>` or the
stop again.

See also [Commands index](../commands.md) and [Common options](../commands.md#common-options).
