# Troubleshooting: your root

Back to [troubleshooting](troubleshooting.md). These are the refusals of `invite`, `revoke` and the `root`
commands, and what to do about each. Your [root](keys.md#root) signs every device you add, so these commands run
where your root is kept, or with a copy of it (`--root <dir>`). `<name>`, `<key>` and `<dir>` stand for what
swoosh printed there. See [backing up your root](root-backup.md).

## your root is not on this machine

```
error: your root is not on this machine
  Run this where it is kept, or give a copy with --root <dir>.
```

This machine is a device of your root and does not keep it. Run the command on the machine that keeps your root,
or name a copy of it, which asks for its passphrase.

```
error: this machine is not a device of your root
  Nothing it signs reaches your devices.
  Run this on one of your devices, or make this one a device:
    swoosh root restore <dir>
```

`swoosh root restore <dir>` puts a copy of your root on this machine. It makes a second copy of your root: if
the machine that kept your root still exists, run the command there instead. Two copies in use fork your list
of devices ([a forked list](troubleshooting-devices.md#this-device-holds-a-different-list-of-your-devices)).
Restore only on a machine you trust with your root, and only for a root you lost.

```
error: this machine holds no root
  Your first invite makes one:
    swoosh invite <name> <key>
```

No root exists on this machine yet, and it is no root's device. `swoosh invite` makes it and asks for its
passphrase.

```
error: your root is on this machine, so drop --root
```

Leave out `--root <dir>`: the root is here.

```
error: your root is not on this machine
  To change the passphrase in a copy:
    swoosh root lock passphrase <dir>
```

`swoosh root lock` shows your root's locks and changes none. `swoosh root lock passphrase <dir>` changes the
passphrase of a copy; copies made earlier keep the old one.

## this root is root:<key>, and this machine trusts root:<key>

```
error: this root is root:ed01…, and this machine trusts root:ed01…
```

The copy you named with `--root <dir>` is a different root from the one this machine trusts. It can be the wrong
directory, or a copy that is not yours. Check the directory, and compare the first key with the `key` row under
`your root` in `swoosh status`.

## this root key is not locked with a passphrase

```
error: this root key is not locked with a passphrase
  It was changed outside swoosh.
  Use another copy.
```

swoosh always locks a root with a passphrase, so this file was replaced or edited by someone who could write it.
A root key with no lock is open to anyone who can read the file.

If the file is a copy you named with `--root <dir>`, use another copy you made yourself:

```
swoosh invite <name> <key> --root <dir>
```

If the file is your root kept on this machine, `--root` is refused here (`your root is on this machine, so drop
--root`), so no command on this machine can use another copy. Run the command on one of your other devices, with
a copy you made yourself. With no such copy, replace your root: every device is invited again and every contact
saves your new root. `swoosh revoke --help` lists the steps.

## this root opens with method <n>, which this build does not support

```
error: this root opens with method <n>, which this build does not support
  Open it with a swoosh that supports method <n>.
```

A newer swoosh locked this root in a way this build does not read. Use the newer swoosh that locked it.

## the list of your devices was changed outside swoosh

<!-- live-run: sample output from a Mac; the path differs on every run -->
```
error: the list of your devices was changed outside swoosh
  Nothing was signed.
  file   <path>
  Use another copy.
```

The `devices` file beside your root's key is not one your root signed. It can be a mistake (an edit, a copy
from elsewhere) or someone changing which devices your root lists. Nothing was signed. Use a copy of your root
you made yourself, and compare it with `swoosh status` on a device. Where your root is kept on this machine,
`--root` is refused: run the command on another of your devices with that copy.

```
error: the root's records are malformed
```

The records your root would write do not form a valid list. Run it again with the log filter from
[the top of the troubleshooting page](troubleshooting.md#an-error-shows-its-reason-and-hides-its-causes).

## this copy of your root cannot be written

<!-- pending live-run: R10 -->
```
error: this copy of your root cannot be written
  The copy is in:
  <dir>
  Using your root records what it signs there.
```

A command that signs with your root records the signature beside its key. The copy named by `--root <dir>` is
read-only. Make the directory writable, or use the machine that keeps your root.

## <a id="me-name-is-taken-by-key"></a>me/<name> is taken by <key>

```
error: me/laptop is taken by ed01…
  To replace it:
    swoosh revoke me/laptop
  Then invite the new key.
```

A live device already has that name under another key. Pick another name, or replace the device: `swoosh revoke
me/laptop` blocks the old key for good, and your other devices stop admitting it. Then run `swoosh invite
laptop <key>` with the new key. Revoke only a device you lost or retired. Compare `ed01…` in the line with the
key of that device in `swoosh status` first: a name that came from an invite does not prove whose it is.

<!-- live-run: sample output from a Mac; the key and date differ on every run -->
```
error: ed01tzpa53sm… is already your device me/laptop
  It runs until 8 Mar 2027.
  To renew it:
    swoosh invite laptop
  A machine has one name.
```

```
error: <key> was me/laptop's key and is revoked
  A revoked key is not admitted again.
  Give that machine a new key and invite that one.
  On that machine, run:
    swoosh leave --new-key
```

`swoosh leave --new-key` sets that machine's key aside, so it is no longer one of your devices until you invite
its new key. It refuses while `swoosh serve` runs there. A machine you reach only through swoosh needs its
console afterwards, unless it first issued you a link (`swoosh share ssh <your key>`, run on that machine).

```
error: that is this machine's key; it is already your device me/<name>
```

## me/<name> is listed under another key now

```
error: me/laptop is listed under another key now
  Your root did not revoke it.
  To see what is listed:
    swoosh status
```

While the command ran, the device got a new key, or its name passed to another device. Nothing was revoked. Read
`swoosh status`, then revoke the key you mean. Check that the change is one you made: a device's name moving to a
key you did not invite can be a mistake, or a sign that your root was used somewhere else.

## you have no device <name>

```
error: you have no device laptop
  For a machine with no console:
    swoosh invite laptop --new-key
  Otherwise:
    swoosh invite laptop <its key>
```

A renewal named a device your root does not list. Look at the name first: a typo is the common cause, and
`swoosh status` lists your devices. A name that came from an invite does not prove it. Invite only a machine you
mean to add. The first command makes a new device with a key inside the invite, which is a secret: send it only
to that machine.

```
error: me/laptop is not one of your devices (`swoosh status`)
```

## me/<name> keeps its own key, so --new-key does not apply

```
error: me/laptop keeps its own key, so --new-key does not apply
  Renew it without --new-key.
  For a new key, run this on it:
    swoosh leave --new-key
  Then run this here:
    swoosh revoke me/laptop
  Then invite the new key:
    swoosh invite laptop <key>
```

A device that made its own key cannot have a new one made for it from here. Renew it with
`swoosh invite laptop`. To change its key, run the steps in order. `swoosh revoke me/laptop` blocks the old key
for good, and `swoosh leave --new-key` sets that machine's key aside, so it is no longer one of your devices
until you invite its new key. A machine you reach only through swoosh needs its console afterwards.

## <name> is this machine's name

```
error: laptop is this machine's name
  Pick another name for the new device:
    swoosh invite <other-name> <key>
```

A machine has one name. On a first invite the line also says where this machine's name comes from: its
hostname, or `this` where the hostname leaves none.

## your root is at a limit

```
error: your root lists <n> devices, the most one root can publish
  Revoke some first:
    swoosh revoke me/<name>
```

<!-- pending live-run: R10 -->
```
error: your root has revoked <n> links and devices that have not ended
  That is the most it can publish at once.
  The oldest ends on 25 Feb 2027.
  To read how to replace your root:
    swoosh revoke --help
```

```
error: your root has revoked <n> device keys, the most it can publish at once
  A revoked key never ends.
  To read how to replace your root:
    swoosh revoke --help
```

```
error: this root can sign no more lists of your devices
  To read how to replace it:
    swoosh revoke --help
```

One root can publish a fixed number of devices, revoked links and revoked keys. For a full list of devices,
revoke a device you no longer use; that blocks its key for good. For the others, wait until the oldest revoked
link ends, or replace your root with the steps in `swoosh revoke --help`. Replacing is the costly choice: every
device is invited again and every contact saves your new root.

<!-- live-run: sample output from a Mac; the date differs on every run -->
```
error: me/ci-runner has 4 renewals in force
  The earliest ends on 8 Mar 2027.
  To hand it a new key now:
    swoosh revoke me/ci-runner
  Then invite a new key:
    swoosh invite ci-runner --new-key
```

`swoosh invite <name> --new-key` prints this for a device whose key came in its invite. Each such invite holds
a renewal until its date, and a device holds four at most. Wait for the earliest to end, or revoke the device
and invite a new key.

## the list of your devices changed while this ran

```
error: the list of your devices changed while this ran
  Run it again.
```

Another command or a sync changed your list while this one ran, so what it meant to do no longer holds. Nothing
was offered. Run it again.

## making your root needs a terminal

```
error: making your root needs a terminal once, to choose its passphrase
  Run it at a terminal.
error: using your root asks for its passphrase, which needs a terminal
  Run it at a terminal.
```

swoosh asks for your root's passphrase and needs a terminal to ask at. Run the command at a terminal. Over `swoosh ssh`, add `-t` after `--`.

## no copy of your root

<!-- live-run: sample output from a Mac; the path differs on every run -->
```
error: no copy of your root
  copy  <dir>
  Make one first:
    swoosh root backup <dir>
```

`<dir>` holds no `root.key`. `root backup` makes a copy, and `root restore`, `root forget` and `root lock` read
one. Name the directory that holds it.

## that directory is not empty

<!-- live-run: sample output from a Mac; the path differs on every run -->
```
error: that directory is not empty
  dir  <dir>
  Name a new directory:
    swoosh root backup <dir>/swoosh-root
```

`swoosh root backup` writes only into a directory that is new or empty, so it never overwrites something else.

```
error: the copy in <dir> does not read back as your root
  Do not rely on it.
  Your root is still on this machine.
```

The copy was written and does not match your root. Do not use it. Back up again, to another disk if you can.

```
error: this machine holds no root, so there is nothing to back up
  A lost device is replaced, not restored.
  Invite a new one.
```

A device holds no root, so it has nothing to back up. If the device was lost or stolen, also revoke it where your
root is kept with `swoosh revoke me/<name>`: until you do, your devices still admit it up to its date.

## root restore refuses

```
error: your root is already on this machine.
error: the copy in <dir> has no list of your devices beside its key, so it is not a whole copy of your root; use another copy.
error: the copy changed while it was read
  copy   <dir>
  Nothing was restored.
  Run it again:
    swoosh root restore <dir>
```

The copy is not whole, or it changed while it was read. Use another copy, or run it again.

```
error: this machine keeps root:ed01…, and the copy in <dir> is root:ed01…; to restore the copy here, first remove root:ed01… from this machine: swoosh root forget --help
error: the copy in <dir> is root:ed01…, and this machine is a device of root:ed01…; to restore the copy here, first leave root:ed01…: swoosh leave
error: this machine's key was revoked; to restore here, first give this machine a new key: swoosh leave --new-key
```

The copy is a different root from the one this machine keeps or trusts. Check that you named the copy you meant:
a restore replaces what this machine trusts. `swoosh leave` makes this machine stop being a device of the other
root. `swoosh root forget` removes your root from this machine ([root forget refuses](#root-forget-refuses)).

## root forget refuses

`swoosh root forget <dir>` removes your root from this machine, so it checks that the copy in `<dir>` will
outlive it. Each refusal left your root where it is, and all but the last one below wrote nothing. Nobody can
issue you another copy of a lost root, so make a copy that passes, then run it again.

```
error: this removes your root from this machine, so it needs a terminal: over swoosh ssh, add -t after --
error: your root is not on this machine.
```

```
error: the copy is on the same disk as this machine's home
  copy   <dir>
  If this disk is lost, your root is lost with it.
  Copy your root to another disk first.
  If the copy is in iCloud Drive or a synced folder, choose Remove Download.
  Then run:
    swoosh root forget <dir>
```

```
error: <dir> is kept in memory and is emptied when this machine restarts; copy your root to another disk first.
error: <dir> is under /tmp or /var/tmp, which are for temporary files; copy your root to a directory outside them first.
```

```
error: that passphrase does not open the copy in <dir>; your root is still on this machine.
error: the copy in <dir> is root:ed01…, and yours is root:ed01…; your root is still on this machine.
```

The passphrase you typed does not open the copy, or the copy is another root. Check which directory you named.

<!-- pending live-run: R10 -->
```
error: the copy changed during the checks
  copy   <dir>
  Your root is still on this machine.
  Run it again:
    swoosh root forget <dir>
```

<!-- pending live-run: R10 -->
```
error: brought the copy up to date
  copy   <dir>
  Your root is still on this machine.
  The copy is in a synced folder.
  Once the update reaches the cloud, choose Remove Download on it.
  Then run it again:
    swoosh root forget <dir>
```

The copy was out of date, so `forget` wrote this machine's list into it and stopped, with your root still here.
Run the same command once the folder has synced.

## Next

- [Devices and invites](troubleshooting-devices.md) `join`, expiry and `sync`.
- [Backing up your root](root-backup.md) back up, restore and what a lost root means.
- [Commands](reference/commands.md) every verb and flag.
