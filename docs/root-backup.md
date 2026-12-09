# Backing up your root

Your [root](keys.md#root) is the key that stands for you: it signs every device you add. Nothing else holds a
copy, and there is nobody to issue you another. Back it up somewhere that outlives the machine it is on.

## It is locked from the start

Your first `swoosh invite` makes the root and asks for its passphrase, 15 characters or more, or Enter for
one made for you. A made one is five random words; a chosen one is held to the 15 characters only. A command
that signs with your root asks for the passphrase, such as adding or revoking a device.
`swoosh root lock passphrase` changes it later, and copies made earlier keep the old one. See
[`swoosh lock`](reference/commands/lock.md).

## Back it up

`swoosh root backup <dir>` copies your root to a new directory. It asks for nothing:

<!-- live-run: sample output from a Mac; keys and dates differ on every run, and the passphrase is typed hidden -->
```console
$ swoosh root backup /Volumes/backup/swoosh-root
Copied your root.
  copy  /Volumes/backup/swoosh-root
Your root is still on this machine.
To take it off:
  swoosh root forget /Volumes/backup/swoosh-root
```

The directory holds `root.key` and `devices`. `root.key` opens with the root's passphrase. Whoever holds the
file and its passphrase holds your root, so keep them apart: the directory on a stick or in an archive, the
passphrase in your head or your password manager.

`swoosh root forget <dir>` removes the root from this machine once it has checked that the copy opens with
the passphrase you type. [Its page](reference/commands/root.md#root-forget) shows what it prints.

If your root also has Touch ID, the copy keeps that lock. Touch ID opens only on the Mac that set it, so on
another machine the copy opens with the passphrase ([`swoosh lock`](reference/commands/lock.md)). Adding a
fingerprint to this Mac stops Touch ID opening the root; the passphrase still does. To back up
without it, take it off the root first; the passphrase stays: `swoosh root lock touch-id --remove`. A copy
locked differently from your root is replaced by the next `swoosh root backup` into that directory, which
says so.

Run `swoosh root backup` on the machine that keeps your root. A device holds no root and needs no backup: a
lost device is replaced by inviting a new one. Also revoke the lost one with `swoosh revoke me/<name>`: until
you do, it is still admitted.

## Restore it

On a machine that keeps no root, or is a device of this one, restore from the directory. It asks for the
copy's passphrase, puts your root on this machine, and asks your other devices for their newest list. A
machine with no key of its own gets one first.

<!-- pending live-run: copy-prompt -->
```console
$ swoosh root restore /Volumes/backup/swoosh-root
Passphrase for the copy in:
  /Volumes/backup/swoosh-root
Passphrase:
Made this machine's key, with no lock.
To lock it with Touch ID:
  swoosh lock touch-id

Restored root:ed01sm4c3hob… on this machine.
No device answered.
Your other devices learn of this machine the next time you use your root.
A copy of your root, locked with its passphrase, is wherever the lost copy is.
A strong passphrase holds; a weak or seen one does not.
To read how to replace your root:
  swoosh revoke --help
```

The lock hint names Touch ID on a Mac not reached over ssh, and the passphrase anywhere else.

A restored root's devices still admit it, with nothing to re-run on them. A machine that was not already one
of your devices is admitted by your other devices after the next time you use your root.

A restore is for a lost root. If the lost copy may have been stolen, restoring gives you back the key the
thief may also hold, behind the same passphrase. A stolen root keeps working on every machine
that has not revoked it. Run `swoosh revoke root:<key>` on each of your machines, make a new root, invite
your devices again and tell your contacts to save your new root; `swoosh revoke --help` lists the order.

## If you lose it

Your devices keep working for a while. Each holds its own key, your root's public key, and a date your root
signed.

**Still works.** A device keeps serving, and admits each of your other devices until that device's own date.
Others stop admitting a device when its own date passes. Links you made keep working until they end. `swoosh revoke` still blocks a device or link on that machine, and signs
nothing.

**Stops.** You cannot add another device. Only the root signs one, and `swoosh invite` refuses anywhere else:

<!-- live-run: sample output from a Mac; keys and dates differ on every run, and the passphrase is typed hidden -->
```console
$ swoosh invite tv ed0137rfucihibjwsdw5nfjkzhx6m5azcpy5ebmhsjmlpytntbl7rodq
error: your root is not on this machine
  Run this where it is kept, or give a copy with --root <dir>.
```

You cannot renew a device either. A device runs 90 days unless its invite set another span, and only the
root signs the next date. So devices stop being yours one at a time, as each date passes.

## Next

- [Keys](keys.md) the model your root sits at the centre of.
- [`swoosh lock`](reference/commands/lock.md) how the root and this machine's key are locked; `swoosh root backup` and `swoosh root restore` copy the root and put it back.
- [`swoosh invite`](reference/commands.md#invite) adding a device.
