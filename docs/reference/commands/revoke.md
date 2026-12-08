Back to [Commands index](../commands.md).

# <a id="revoke"></a>`swoosh revoke`

Take back a link, one of your devices, or everything you shared with a contact; or end a root for good.

<!-- generated: usage from `swoosh revoke -h`; option lines curated -->
```
Usage: swoosh revoke [OPTIONS] <what>
  <what>        What to take back
  --root <dir>  Use the copy of your root in <dir>
```

**The forms.** `<what>` is one of:

- `<link>`: that link, and the shorter copies made from it.
- `<path>` or `-`: the link held in that file, or on stdin.
- `me/<name>`: one of your devices: its key, and the links this machine gave it.
- `<person>`: every link this machine gave any of that contact's devices, or made for their root.
- `<person>/<name>`: every link this machine gave that device's key.
- `<key>`: every link this machine gave that key.
- `root:<key>`: that root, for good, on this machine.

**Example.** `swoosh revoke me/laptop` where your root is kept blocks the laptop here, asks for your root's
passphrase, and says which of your devices took the revoke:

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh revoke me/laptop
Root passphrase:

Revoked me/laptop.
  this machine    blocks it now
  has it          me/nas
  did not answer  me/runner

A device that did not answer gets it on its next sync.
A device that never syncs admits it until 8 Mar 2027.
Anyone who shared with your root admits your devices until each one's date.
Tell them.
me/laptop can never rejoin your devices with its current key.
To add laptop again, first run this at its console:
  swoosh leave --new-key
```

`swoosh revoke swoosh:ed01…` takes back one link this machine gave out.

**Things to know.** A revoke acts where it is run. Every form but `root:<key>` blocks on this machine first,
and a running `swoosh serve` picks the block up without a restart. A link this machine made, and a link it
gave a key, were only ever admitted here, so that block is the whole revoke. A service this machine serves with `--public` answers anyone, so a revoke does not close it.

A device is admitted by all your devices. Where your root is kept (or with `--root <dir>`), the revoke asks
for the root's passphrase after the block is written, then offers it to your other devices. The rows name the devices that have it, did not answer, or refused it;
one that refused it may still admit the revoked one. A device that has not learned of it keeps admitting the
revoked one, up to its date, and people who shared with your root keep admitting your devices until each
one's date: tell them. Until then the revoked device still reaches everything that device serves, a shell
included where one is served, and can stop its `swoosh serve`. From a device without your root, the revoke blocks the device on
this machine only:

<!-- live-run: sample output from a Mac; the date differs on every run -->
```console
$ swoosh revoke me/laptop
Revoked me/laptop.
  this machine   blocks it now
  your devices   not told; your root is not here

Your other devices admit it until 8 Mar 2027.
To block it everywhere, run this where your root is kept:
  swoosh revoke me/laptop
Or, with a copy of your root:
  swoosh revoke me/laptop --root <dir>
```

If your root cannot be used, a revoke from where it is kept prints the device as blocked on this machine only,
says why your devices were not told, names how to finish, and exits 1. A revoked device's key can never be
your device again: that machine runs `swoosh leave --new-key` at its console to be invited back.

When `swoosh serve` here has a service open to anyone (`--public`), the revoke says so, because that
service still answers whoever you revoked:

```console
Whoever you revoked can still use ping, speed: swoosh serve here admits anyone.
To close it, restart swoosh serve without opening it to anyone.
```

**Ending a root.** `swoosh revoke root:<key>` cannot be undone, so it runs only at a terminal. It acts on
this machine only: run it on each machine that trusts the root. It says what this machine is to that root,
then asks you to type the 8 characters after the key's `ed01`. Then:

- where the root is kept, it asks for the root's passphrase, then deletes the root from this machine;
  your next `swoosh invite` makes a new one, and it tells you to have your contacts save the new root;
- on one of that root's devices, the machine leaves it for good;
- for a contact's root, or a root this machine does not know, this machine never trusts it.

<!-- live-run: sample output from a Mac; the keys and the name differ on every run -->
```console
$ swoosh revoke root:ed01qoi6hnvbngko76gw7bcy2rih3ooods4qaf4bx75zl3amjcvvkzaq
this machine is me/box, a device of root:ed01qoi6hnvb…; it leaves that root and can never join it again.
Type qoi6hnvb to revoke this root for good: qoi6hnvb
left root:ed01qoi6hnvb… for good.
to join a new root:
  swoosh join
Sessions from devices of root:ed01qoi6hnvb… end now,
yours too if you reached this machine as one.
Sessions through links this machine made stay open.
```

The last three lines print only when `swoosh serve` runs on this machine and this machine trusted that root
until now. They say that sessions from that root's
devices end now, yours too if you reached this machine as one, and that sessions through links stay open.

Given the key of a device this machine knows, yours or a contact's, and no root it knows, it refuses and
names the command to use instead.
If it stops partway, run it again to finish.
`swoosh revoke --help` lists the steps to replace your root.

See also [`swoosh leave`](leave.md), [`swoosh share`](share.md), [Commands index](../commands.md) and
[Common options](../commands.md#common-options).
