# CI runner

A CI job needs to reach one of your machines: ship a build artifact to a deploy box, or let you ssh into
the runner itself to poke at a failure. You want the runner to hold a credential you can revoke, not a
long-lived SSH key copied into a secret store forever.

Make the runner one of your devices. It reaches your machines like any other of your devices, and you cut it
off by revoking that one device.

## Enroll the runner

A runner has no console to run `swoosh join` at, so the invite carries the runner's key. From the machine that
keeps your root, create it:

<!-- live-run: the key, the root and the dates differ per run; the invite is cut to its first characters -->
```console
$ swoosh invite ci-runner --new-key
Root passphrase:
me/ci-runner will be one of your own devices: it reaches everything your devices serve.
invite:lqeihikog3a2…
me/ci-runner runs 90d from now, until 2027-02-28 (the default; --expires sets 1h to 365d).
anyone holding this invite becomes me/ci-runner until 2027-02-28: send it privately.
it ends on 2027-02-28 and is not renewed on its own
```

Sample output; the invite is one long line, cut here with `…`. Store the whole line as a CI secret named
`THEIA_INVITE`.

On GitHub Actions, the swoosh action installs swoosh, joins with the invite and serves the runner's default
services (a keyless shell plus `ping` and `speed`), all for your devices only:

<!-- manual: runs in a CI job -->
```yaml
# in your CI job
- uses: theia-hq/swoosh-action@v2
  with:
    invite: ${{ secrets.THEIA_INVITE }}
```

After this step, the runner is `me/ci-runner`.

Not on GitHub Actions? Install swoosh and join by hand. The invite holds a secret key, so pass it on stdin;
`swoosh join` refuses it as an argument:

<!-- manual: runs in a CI job -->
```yaml
- run: curl -fsSL https://raw.githubusercontent.com/theia-hq/swoosh/main/scripts/install.sh | sh
- run: printf '%s' "$THEIA_INVITE" | swoosh join
  env:
    THEIA_INVITE: ${{ secrets.THEIA_INVITE }}
```

`swoosh join` prints the root it joined. Check that it matches the `key` row under `your root` in
`swoosh status` where your root is kept; an invite alone does not prove who sent it.

<!-- live-run: the key, the root and the date differ per run; lines about locking the key are cut -->
```console
$ printf '%s' "$THEIA_INVITE" | swoosh join
This machine is now me/ci-runner, a device of this root, until 2027-02-28:
  root:ed01q4yf4w4ya6mbn3zdswlqpvbh7xsllkavdiuh6nmuh7ceie2eot2a

An invite alone does not prove who sent it.
On the machine that keeps your root, check that swoosh status shows that key.
If it does not, leave this root:
  swoosh leave
```

## Ssh into the runner

To reach the runner interactively (poke at a live failure, say), hold it open with `expires`:

<!-- manual: runs in a CI job -->
```yaml
- uses: theia-hq/swoosh-action@v2
  with:
    invite: ${{ secrets.THEIA_INVITE }}
    expires: 15m
```

The step stays open until the node ends, so later steps do not run. From your own machine:

<!-- manual: opens an interactive ssh session -->
```console
$ swoosh ssh me/ci-runner
```

The hold ends when `expires` elapses, or early, from your machine:

<!-- manual: sample output; the lines the stop reference pins, needs a live runner -->
```console
$ swoosh stop me/ci-runner
Stopped me/ci-runner (ed01q7m2xk4p…).
It serves again when swoosh serve next runs on ci-runner.
```

## Push an artifact out from the runner

On the deploy box, receive pushed files into a directory:

<!-- manual: long-running serve on the deploy host -->
```console
$ swoosh serve recv:/srv/releases
```

Omit `expires` on the runner's step: the step returns once the node is up, the job advances, and the node
keeps serving in the background until the job ends. Push the artifact to the deploy box by name; the runner
is one of your devices, so the box admits it:

<!-- live-run: sent from one of your devices to another; the machine name here is me/laptop -->
```console
$ swoosh send app.tar me/laptop
Sent app.tar (200.0 KiB) to me/laptop.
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

A running `swoosh serve` picks the block up without a restart. The runner's key can never be one of your
devices again. To rotate instead, create a new invite, update the CI secret, and revoke the old device.

## The limit

Anyone who can read the `THEIA_INVITE` secret becomes `me/ci-runner`, so scope the secret to the job that
needs it and rotate it like any credential. A revoke is passed to your other devices when you run it, and a
device that never syncs keeps admitting the runner until its date. See [revocation](../keys.md#revocation).

## Next

- [Keys](../keys.md) what a device is.
- [Contractor access](contractor-access.md) a timed link for a person, not a machine.
- [Commands](../reference/commands.md#send) send, ssh, invite and join.
