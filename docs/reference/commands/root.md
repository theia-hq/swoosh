Back to [Commands index](../commands.md).

# <a id="root"></a>`swoosh root`

Copy, restore or forget your root, or change its locks. Your [root](../../keys.md#root) is the key that signs
your devices. For why it needs a copy and how to keep one, see [backing up your root](../../root-backup.md).

<!-- generated: usage from `swoosh root -h`; option lines curated -->
```
Usage: swoosh root [OPTIONS] <COMMAND>
  backup <dir>         Copy your root to a new directory
  forget <dir>         Remove your root from this machine, after checking the copy in <dir>
  restore <dir>        Put your root on this machine from a copy
  lock [method] [dir]  Show or change your root's locks, here or in <dir>
```

Every `<dir>` is a copy's own directory, which holds `root.key` and `devices`. Ending a root for good is
[`swoosh revoke root:<key>`](revoke.md), not a `root` command.

## <a id="root-backup"></a>`swoosh root backup <dir>`

Copy your root to a new directory. It asks for nothing: the copy keeps the locks your root has, and nothing
is unlocked. Your root stays on this machine.

<!-- generated: usage from `swoosh root backup -h`; option lines curated -->
```
Usage: swoosh root backup [OPTIONS] <dir>
  <dir>  The directory to copy your root into
```

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh root backup /Volumes/backup/swoosh-root
Copied your root.
  copy  /Volumes/backup/swoosh-root
Your root is still on this machine.
To take it off:
  swoosh root forget /Volumes/backup/swoosh-root
```

Whoever holds the copy and its passphrase holds your root. A later `root lock` change does not reach a copy
already made. A copy in that directory locked differently from your root is replaced by the next backup
into it, which says `warning: the copy was locked differently or damaged, so it was replaced`.

It refuses on a machine that holds no root (`this machine holds no root, so there is nothing to back up`),
on a device (`your root is not on this machine`), and into a directory that holds anything but a copy of
your root (`that directory is not empty`, with a new name to use).

## <a id="root-forget"></a>`swoosh root forget <dir>`

Remove your root from this machine, after checking the copy in `<dir>`.

<!-- generated: usage from `swoosh root forget -h`; option lines curated -->
```
Usage: swoosh root forget [OPTIONS] <dir>
  <dir>  The copy's own directory, which root backup made
```

<!-- live-run: sample output from a Mac; the passphrase is typed hidden -->
```console
$ swoosh root forget /Volumes/backup/swoosh-root
Passphrase for the copy in:
  /Volumes/backup/swoosh-root
Passphrase:
Removed your root from this machine.
Your root is now kept in:
  /Volumes/backup/swoosh-root
Keep it away from this machine, and use it with --root.
System backups made before now still hold it, locked with its passphrase.
```

It needs a terminal, and it removes nothing unless every check passes: this machine keeps your root, `<dir>`
holds a copy, the copy is not on this machine's disk, in memory or under `/tmp`, the passphrase you type
opens it and it is this root, and its list of your devices is at least as new as this machine's. A copy that
is behind gets this machine's list written into it first. Afterwards you use the root from the copy, with
`--root <dir>`.

## <a id="root-restore"></a>`swoosh root restore <dir>`

Put your root on this machine from a copy.

<!-- generated: usage from `swoosh root restore -h`; option lines curated -->
```
Usage: swoosh root restore [OPTIONS] <dir>
  <dir>  The copy's own directory, which root backup made
```

<!-- live-run: sample output from a Mac; keys differ on every run, and the passphrase is typed hidden -->
```console
$ swoosh root restore /Volumes/backup/swoosh-root
Passphrase for the copy in:
  /Volumes/backup/swoosh-root
Passphrase:
Restored root:ed014i3lccsd… on this machine.
No device answered.
Your other devices learn of this machine the next time you use your root.
A copy of your root, locked with its passphrase, is wherever the lost copy is.
A strong passphrase holds; a weak or seen one does not.
To read how to replace your root:
  swoosh revoke --help
```

With a device answering, the second line is `It was brought up to date from me/nas.`. A machine with no key of its own
gets one first, and says so. The last four lines print where this machine was not already one of your
devices. If the lost copy may have been stolen, see [backing up your root](../../root-backup.md).

It refuses when `<dir>` holds no copy (`no copy of your root`) or a key with no list of your devices beside
it, when your root is already here (`your root is already on this machine.`), and when this machine keeps
another root or is a device of one. Those last two name the step first: `swoosh root forget --help`, or
`swoosh leave`.

## <a id="root-lock"></a>`swoosh root lock`

Show or change your root's locks, here or in a copy.

<!-- generated: usage from `swoosh root lock -h`; option lines curated -->
```
Usage: swoosh root lock [OPTIONS] [method] [dir]
  [method]  Passphrase to change; a copy's directory to show
  [dir]     The copy to show or change; without it, your root here
  --remove  Take this lock off
```

On macOS, `touch-id` is a second method. A bare `swoosh root lock` shows the locks and changes nothing. It
asks for no passphrase and no touch:

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh root lock
Your root opens with a passphrase.

locks
  touch-id     off   a touch on this Mac's sensor; opens on this Mac only
  passphrase   on    typed at each use; a copy opens on any machine

To add Touch ID beside the passphrase:
  swoosh root lock touch-id

To change the passphrase:
  swoosh root lock passphrase
```

`swoosh root lock <dir>` shows what the copy's key file says, and does not open it. A word that is neither
a method nor a directory (a directory has a `/`) is refused with `not a lock method`.

`swoosh root lock passphrase` asks for the current passphrase, then a new one. Other copies keep the old
one. Name a copy to change that copy instead: `swoosh root lock passphrase <dir>`.

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh root lock passphrase
Root passphrase:

Choose a passphrase of at least 15 characters, or press Enter for one.
Passphrase:

Type it again:

Changed your root's passphrase on this machine.
Other copies keep the old one.
```

`swoosh root lock touch-id` adds Touch ID beside the passphrase, and `--remove` takes it off. Touch ID opens
your root on the Mac that set it only, so a copy on another machine opens with the passphrase. A fingerprint
added to the Mac later stops Touch ID opening the root; the passphrase still does. The passphrase never comes
off, because it is how every copy opens on another machine: `swoosh root lock passphrase --remove` is
refused with `your root always keeps its passphrase`.

On a device, `swoosh root lock` refuses with `your root is not on this machine`; on a machine with no root,
with `this machine holds no root`.

See also [`swoosh lock`](lock.md), [`swoosh revoke`](revoke.md), [Commands index](../commands.md) and
[Common options](../commands.md#common-options).
