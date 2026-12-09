# CI runner

A CI job needs to reach one of your machines: ship a build artifact to a deploy box, or let you ssh into
the runner itself to poke at a failure. You want the runner to hold a credential you can revoke, not a
long-lived SSH key copied into a secret store forever.

Make the runner one of your devices. It reaches your machines like any other of your devices, and you cut it
off by revoking that one device.

## Add the runner

A runner has no console to run `swoosh join` at, so the invite carries the runner's key, and whoever holds the
invite is the runner's whole device until its date. From the machine that keeps your root, create it:

<!-- live-run: sample output from a Mac; the invite is cut, and keys and dates differ on every run -->
```console
$ swoosh invite ci-runner --new-key
Root passphrase:
me/ci-runner will be one of your own devices.
It reaches everything your devices serve.
invite:syryn2el3nxd…
me/ci-runner runs 90d from now, until 8 Mar 2027.
Change it with --expires, from 1h to 365d.
anyone holding this invite becomes me/ci-runner until 8 Mar 2027: send it privately.
it ends on 8 Mar 2027 and is not renewed on its own
```

Sample output; the invite is one long line, cut here with `…`. Store it as a CI secret named `SWOOSH_INVITE`.
Piped, the command hands `gh` the invite alone:

<!-- manual: sets a GitHub secret -->
```console
$ swoosh invite ci-runner --new-key | gh secret set SWOOSH_INVITE --repo <owner>/<repo>
```

In the job, install swoosh and join with the invite. The invite holds a secret key, so pass it on stdin;
`swoosh join` refuses it as an argument. The swoosh GitHub Action does not use these commands yet, so run
the steps below in your workflow.

<!-- manual: runs in a CI job -->
```yaml
- run: curl -fsSL https://raw.githubusercontent.com/theia-hq/swoosh/main/scripts/install.sh | sh
- run: printf '%s' "$SWOOSH_INVITE" | swoosh join
  env:
    SWOOSH_INVITE: ${{ secrets.SWOOSH_INVITE }}
```

`swoosh join` prints the root it joined. An invite does not prove who sent it, so check that the root matches
the `key` row under `your root` in `swoosh status` where your root is kept:

<!-- pending live-run: R4 -->
```console
$ printf '%s' "$SWOOSH_INVITE" | swoosh join
This machine is now me/ci-runner, a device of this root, until 8 Mar 2027:
  root:ed01q4yf4w4ya6mbn3zdswlqpvbh7xsllkavdiuh6nmuh7ceie2eot2a

An invite alone does not prove who sent it.
This machine's key came in that invite.
Whoever made the invite may hold the key too.
On the machine that keeps your root, check that swoosh status shows that root.
If it does not, leave this root and set this machine's key aside:
  swoosh leave

This machine's key has no lock.
To lock it with a passphrase:
  swoosh lock passphrase
```

## Ssh into the runner

To reach the runner interactively (poke at a live failure, say), serve a shell from the job for a set time:

<!-- manual: runs in a CI job -->
```yaml
- run: swoosh serve ssh --expires 15m
```

The step runs until `--expires` ends it, so later steps wait. From your own machine:

<!-- manual: opens an interactive ssh session -->
```console
$ swoosh ssh me/ci-runner
```

The hold ends when `--expires` elapses, or early, from your machine:

<!-- live-run: sample output from a Mac; the key differs on every run -->
```console
$ swoosh stop me/ci-runner
Stopped me/ci-runner (ed01vzbtwxts…).
It serves again when swoosh serve next runs on ci-runner.
```

## Push an artifact out from the runner

On the deploy box, receive pushed files into a directory:

<!-- manual: long-running serve on the deploy box -->
```console
$ swoosh serve recv:/srv/releases
```

When the runner joins, it asks the machine that made the invite for your list of devices once. Run
`swoosh serve` on that machine before the job runs `swoosh join`. If that machine does not answer, the runner
has no list until it runs [`swoosh sync`](../reference/commands/sync.md). A device you added after the join
is unknown to the runner until it runs `swoosh sync` in the job, before `send`.

From the runner, push the artifact to the deploy box by name. The runner is one of your devices, so the box
admits it:

<!-- live-run: sample output from a Mac; the size differs with the file -->
```console
$ swoosh send app.tar me/deploybox
Sent app.tar (200.0 KiB) to me/deploybox.
```

To ssh into the deploy box instead, serve `ssh` there and run `swoosh ssh me/deploybox -- <command>` from
the job.

## Cut the runner off

Run this where your root is kept. It blocks the runner on this machine, asks for the root's passphrase, then
tells your other devices:

<!-- manual: asks for the root's passphrase -->
```console
$ swoosh revoke me/ci-runner
```

A running `swoosh serve` here refuses the runner without a restart, and the runner's key can never be added
as a device again. To rotate the key instead, run `swoosh invite ci-runner --new-key` again and set the new
invite as the secret. A job still running on the old secret keeps working until the date that command
prints, but it is no longer `me/ci-runner`: `ssh me/ci-runner` and `stop me/ci-runner` do not reach it. To end
the old secret now, revoke the runner and invite it again.

## The limit

The runner is a whole device: it can reach every service your other devices serve, a shell included where one is served. Anyone
who can read the `SWOOSH_INVITE` secret becomes one of your devices until its date, even after you rotate the
key, so scope the secret to the job
that needs it and give the invite a short `--expires`. If the secret leaks, revoke the runner as above. A device
that has not learned of the revoke keeps admitting the runner until its date. See [Who gets in](../keys.md#who-gets-in).

## Next

- [Keys](../keys.md) what a device is.
- [Contractor access](contractor-access.md) a timed link for a person, not a machine.
- [Commands](../reference/commands.md#send) send, ssh, invite and join.
