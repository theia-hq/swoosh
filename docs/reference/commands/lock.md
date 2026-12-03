Back to [Commands index](../commands.md).

# <a id="lock"></a>`swoosh lock`

Show or change how this machine's key is locked. `swoosh root lock` does the same for your root.

<!-- generated: usage from `swoosh lock -h`; option lines curated -->
```
Usage: swoosh lock [OPTIONS] [method]
  [method]  The lock; omit to show them [possible values: passphrase, touch-id]
  --remove  Take this lock off
```

<!-- generated: usage from `swoosh root lock -h`; option lines curated -->
```
Usage: swoosh root lock [OPTIONS] [method] [dir]
  [method]  How your root opens: passphrase, or touch-id beside it; or a copy's own directory
  [dir]     The copy to change; without it, your root here
  --remove  Take this lock off
```

**Example.** A bare `swoosh lock` reads the key and changes nothing. It never asks for a passphrase or a touch:

<!-- live-run: the key on this machine decides which rows and steps print; `touch-id` is offered on macOS only -->
```console
$ swoosh lock
This machine's key opens with a passphrase.

locks
  touch-id     off   a touch on this Mac's sensor; opens on this Mac only
  passphrase   on    typed at each use; a copy opens on any machine

To add Touch ID beside the passphrase:
  swoosh lock touch-id
```

**Methods.**

- `passphrase`: typed at each use. `swoosh lock passphrase` on a new home makes the key with this lock, and
  on a key that has one changes it. A copy of the key file made earlier still opens with the old one.
- `touch-id`: a touch on this Mac's sensor, on macOS only. It is added beside the passphrase, and either
  opens the key. It opens on the Mac that set it, so a copy of the key file taken to another machine opens
  with the passphrase. On a copied file, this lock rests on the P-256 curve; the passphrase lock (Argon2id)
  uses none. With both, whichever is broken first opens the file.

`--remove` takes one lock off. The last lock comes off only after a warning and the passphrase. Where
your root is kept on this machine, the key's passphrase stays beside Touch ID.

`swoosh status` shows the same state on its `lock` row. `swoosh lock` runs beside a `serve`, which keeps
the key in memory. A home restored from a backup that left out its key refuses `swoosh lock` and
`swoosh key`, and prints the steps to start over.

**Adding a passphrase.** Output captured from a new home:

<!-- live-run: the key and the passphrase typed vary; the key is elided -->
```console
$ swoosh lock passphrase
This machine has no key yet.
This makes one that opens with a passphrase.

Choose a passphrase of at least 15 characters, or press Enter for one.
Passphrase:
Type it again:
Made this machine's key, locked with a passphrase:
  ed01…
```

**Your root.** `swoosh root lock passphrase` changes your root's passphrase, and asks for the current one
first. Other copies of the root keep the old one. `swoosh root lock touch-id` adds Touch ID beside it, and
`--remove` takes it off. The root's passphrase never comes off: it is how every copy opens on another
machine. Name a copy's directory to change that copy: `swoosh root lock passphrase <dir>`. There is no
bare read for the root; `swoosh status` shows its `lock` row. `swoosh root backup` copies `root.key` with
every lock it has, and taking one off later does not change a copy already made.

<!-- live-run: the passphrase typed varies -->
```console
$ swoosh root lock passphrase
Root passphrase:
Choose a passphrase of at least 15 characters, or press Enter for one.
Passphrase:
Type it again:
changed your root's passphrase on this machine. Other copies keep the old one.
```

**The Touch ID dialog.** The Touch ID dialog says which swoosh command asked, such as `swoosh serve`. It is a
label, not a check: any program running as you can show a dialog with any words, so touch the sensor only for
a command you just ran. `swoosh ssh` shows `swoosh forward`, the command it runs.

See also [Backing up your signet](../../signet-backup.md), [Commands index](../commands.md) and
[Common options](../commands.md#common-options).
