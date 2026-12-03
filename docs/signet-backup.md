# Backing up your signet

Your [signet](keys.md#signet) is the key that means "me": it signs every device you enrol and roots every
grant your gates admit. Nothing else holds a copy, and there is nobody to issue you another. Back it up
somewhere that outlives the machine it is on.

## It is locked from the start

Your first `swoosh invite` makes the signet and asks for its passphrase, 15 characters or more, or Enter for
one made for you. You type it whenever you add, renew or revoke a device. `swoosh root lock passphrase`
changes it later, and copies made earlier keep the old one. See [`swoosh lock`](reference/commands/lock.md).

## Back it up

`swoosh root backup <dir>` copies the signet to a new directory:

<!-- live-run: the directory is a path only the operator knows; the passphrase is typed at the terminal -->
```console
$ swoosh root backup /Volumes/backup/signet
Root passphrase:
Copied your root.
  copy   /Volumes/backup/signet
Your root is still on this machine.
To take it off:
  swoosh root forget /Volumes/backup/signet
```

The directory holds `root.key` and `devices`. `root.key` opens with the signet's passphrase. The file and
its passphrase together are you, so keep them apart: the directory on a stick or in an archive, the
passphrase in your head or your password manager.

If your root also has Touch ID, the copy has that lock too. It opens nothing on another machine, but a copy
with it opens if either its P-256 lock or the passphrase is broken
([`swoosh lock`](reference/commands/lock.md)). To back up without it, take it off the root first; the
passphrase stays: `swoosh root lock touch-id --remove`. Taking it off the copy alone does not last: the next
`swoosh root backup` to that directory puts it back.

Run `swoosh root backup` on the machine that holds the signet. A device you adopted holds no signet and does
not need a backup: its owner can enrol it again.

## Restore it

On a new machine, restore from the directory:

<!-- live-run: the directory is a path only the operator knows; the key is elided and the passphrase is typed at the terminal -->
```console
$ swoosh root restore /Volumes/backup/signet
Passphrase for the copy in /Volumes/backup/signet:
restored root:ed01gp5qknxy…, your root, on this machine. No device answered: your other devices learn of this machine the next time you use your root.
```

Your devices already trust the signet's key, so they admit you again with nothing to re-run on them.

A restore is for a lost signet. If it may have been stolen, restoring it gives you back the key the thief
also holds; end that root with `swoosh revoke root:<key>`, make a new signet and enrol your devices again.

## If you lose it

Your fleet does not fall over. Each device already holds what it needs.

**Still works.** A device you adopted holds its own key, your signet's public half, and a membership
badge your signet already signed. It keeps serving, keeps admitting your other devices, and keeps
reaching your gated services. Grants you handed out keep working until they expire. `swoosh revoke` still blocks a device or link on that machine, and signs nothing.

**Stops.** You cannot enrol another machine. Only the signet can sign a badge your gates admit, and
`swoosh invite` refuses to sign anywhere else:

<!-- manual: sample output; the text is pinned by src/bin/swoosh/commands/invite_tests.rs, run on a device that does not hold the root -->
```
error: your root is not on this machine: run this where it is, or add --root <dir>.
```

You cannot renew a badge either. A membership badge lasts 90 days unless the invite set another window,
and only the signet can sign the next one. So a fleet that loses its signet keeps running and then ages
out, one device at a time, as each badge expires.

## Next

- [Keys](keys.md) the model your signet sits at the root of.
- [`swoosh lock`](reference/commands/lock.md) how the signet and this machine's key are locked; `swoosh root backup` and `swoosh root restore` copy the signet and put it back.
- [`swoosh invite`](reference/commands.md#invite) enrolling a device.
