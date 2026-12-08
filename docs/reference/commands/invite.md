Back to [Commands index](../commands.md).

# <a id="invite"></a>`swoosh invite`

Add one of your devices, or renew it; bare invite lists what is due.

Run it where your root is kept, or add `--root <dir>` to use a copy of your root from a device. On a device
that does not keep your root it refuses with `your root is not on this machine`. A named form asks for your
root's passphrase once, then prints the invite on stdout for the device to join. Bare `invite` never asks, and
neither does a renewal of a device that needs none when nothing else needs signing.

<!-- generated: usage from `swoosh invite -h`; option lines curated -->
```
Usage: swoosh invite [OPTIONS] [name] [key]
  [name]          The device, as it is named among your devices (me/<name>)
  [key]           The key the device made (swoosh key on it prints it)
  --new-key       Make a new key: inside the invite, or for this machine
  --expires <d>   How long: `2h`, `90d`
  --root <dir>    Use the copy of your root in <dir>
```

**The forms.**

- `swoosh invite <name> <key>` adds the device that made `<key>` as `me/<name>`. The invite carries no
  secret. If `me/<name>` is already that key, this renews it. A root's key (`root:ed01…`) is refused: an
  invite is for one machine.
- `swoosh invite <name> --new-key` adds a machine with no console: the invite carries a new key, so
  anyone holding it becomes `me/<name>`. Send it privately. For a device whose key came in its invite, it
  makes a new key and moves `me/<name>` to it at once. A machine still on the old key is no longer reached by
  name, and stays one of your devices until the date the command prints. Use it for a machine that starts
  from its invite each time. To renew a machine that keeps running, run `swoosh invite <name>`. If the invite
  leaked, run `swoosh revoke me/<name>`, then `swoosh invite <name> --new-key`.
- `swoosh invite <name>` renews that device, whatever its date, one whose date has passed included.
- `swoosh invite` lists each device due to renew as a `swoosh invite <name>` line. It never asks for the
  passphrase and writes nothing.

**Example.** A device that has no console, such as a CI runner, with a short life:

<!-- live-run: sample output; the passphrase is typed hidden, the invite, one long line, is cut, and dates differ on every run -->
```console
$ swoosh invite runner --new-key --expires 30d
Root passphrase:

warning: could not check this root against your devices
  last sync   never
  If another copy of it has been used since, a device will report two copies.
me/runner will be one of your own devices.
It reaches everything your devices serve.
invite:poazuapas4r2…
me/runner runs 30d from now, until 7 Jan 2027.
anyone holding this invite becomes me/runner until 7 Jan 2027: send it privately.
it ends on 7 Jan 2027 and is not renewed on its own
```

The invite is the one line on stdout. Everything else goes to stderr, so piping the command to
`gh secret set SWOOSH_INVITE` stores only the invite. The `warning:` block prints until one of your devices
has synced with this root.

**Things to know.** An invite made with `--new-key` is a whole device for whoever holds it, until its date.
A later `--new-key` does not end it; a revoke does. Send it privately and set a short `--expires`. An invite does not prove who sent it; the machine that joins
checks the root it prints, see [`swoosh join`](join.md).

The first `swoosh invite <name> <key>` or `swoosh invite <name> --new-key` on a machine with no root makes
your root here, says so before it asks for the passphrase, and lists this machine as a device named from its
hostname; `<name>` must differ from it, or the invite is refused with `<name> is this machine's name`.

`--expires` sets how long a device runs, 1h to 365d. A new device runs 90 days by default and a renewal keeps
the device's own length. Left out, `--expires` adds `Change it with --expires, from 1h to 365d.` to the
result.

Each time your root is used, it also renews every device in the last half of its time, except one whose key
came in its invite or one that runs under 30 days: those end on their date. It lists them under
`Renewing 2 devices:`, a name a line, then `Revoke any you no longer have.` A device renewed under a day ago, one whose date a
renewal would not move later, or one already holding four renewals in force, is not signed again: `invite` prints the invite it already has, and
`me/<name> needs no renewal`.

A name that is a contact's, or this machine's own, is refused before the passphrase is asked for. So is anything
the list of devices held here already refuses: a key that is already a device, a revoked key, a name that is
taken, or too many devices. The list is checked again after the passphrase. If this machine's list is behind,
run `swoosh sync`, then invite again. A device is removed with `swoosh revoke me/<name>`.

See also [`swoosh join`](join.md), [`swoosh revoke`](revoke.md), [Commands index](../commands.md) and
[Common options](../commands.md#common-options).
