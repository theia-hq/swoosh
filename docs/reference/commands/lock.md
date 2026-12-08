Back to [Commands index](../commands.md).

# <a id="lock"></a>`swoosh lock`

Show or change how this machine's key is locked. [`swoosh root lock`](root.md#root-lock) does the same for
your root.

<!-- generated: usage from `swoosh lock -h`; option lines curated -->
```
Usage: swoosh lock [OPTIONS] [method]
  [method]  A method; omit to show them [values: passphrase]
  --remove  Take this lock off
```

On macOS, `touch-id` is a second value.

**Example.** A bare `swoosh lock` reads the key and changes nothing. It never asks for a passphrase or a touch:

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh lock
This machine's key opens with a passphrase.

locks
  touch-id     off   a touch on this Mac's sensor; opens on this Mac only
  passphrase   on    typed at each use; a copy opens on any machine

To add Touch ID beside the passphrase:
  swoosh lock touch-id
```

Without macOS the `touch-id` row is left out, and the step reads `To change the passphrase:`.

**Methods.** A method is added beside the locks the key has, and any one of them opens the key.

- `passphrase`: typed at each use. `swoosh lock passphrase` on a new home makes the key with this lock, and
  on a key that has one changes it. A copy of the key file made earlier still opens with the old one.
- `touch-id`: a touch on this Mac's sensor, on macOS only. It opens the key on the Mac that set it only, so
  a copy of the key file taken to another machine opens with the passphrase. Every fingerprint in Touch ID
  & Password opens it. A fingerprint added to the Mac later stops Touch ID opening the key until that
  fingerprint is removed; a passphrase beside it still opens the key.

`--remove` takes one lock off, and does not change a copy made earlier. Taking off the last lock warns that
anyone with a copy of the key file could then act as this machine. Where your root is kept on this machine,
the key's passphrase stays beside Touch ID.

`swoosh status` shows the same state on its `lock` row. `swoosh lock` runs beside a `serve`, which keeps
the key in memory. A home restored from a backup that left out its key refuses `swoosh lock` and
`swoosh key`, and prints the steps to start over.

**Adding a passphrase.** On a new home:

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh lock passphrase
This machine has no key yet.
This makes one that opens with a passphrase.

Choose a passphrase of at least 15 characters, or press Enter for one.
Passphrase:

Type it again:

Made this machine's key, locked with a passphrase:
  ed01dx5dzsy56vlfump6nrin7ebosqpxskh2qc4h5rhhgkz4i5ee5vgq
```

**The Touch ID dialog.** The Touch ID dialog says which swoosh command asked, such as `swoosh serve`. It is a
label, not a check: any program running as you can show a dialog with any words, so touch the sensor only for
a command you just ran. `swoosh ssh` shows `swoosh forward`, the command it runs.

See also [`swoosh root`](root.md), [Backing up your root](../../root-backup.md), [Commands index](../commands.md)
and [Common options](../commands.md#common-options).
