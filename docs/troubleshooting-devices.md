# Troubleshooting: devices and invites

Back to [troubleshooting](troubleshooting.md). These are the lines `join`, `leave`, `sync` and the expiry of a
device print, and what to do about each. An invite is made where your root is kept; `join` runs on the machine
that is joining ([keys](keys.md#device)). `<key>` stands for what swoosh printed there; `<name>` is the device's
name, which you fill in.

## this machine stopped being one of your devices

<!-- live-run: sample output from a Mac; the span differs on every run -->
```
error: this machine stopped being one of your devices 2m ago
  A machine that admits only your devices will refuse this connection.
  Renew it where your root is kept:
    swoosh invite <name>
  This machine picks it up the next time it reaches one of your devices.
  To pick it up now:
    swoosh sync
```

Your root signs each device for a time, and that time ended on this machine. A machine that admits only your
devices now refuses it. The span after the head is how long ago it ended (`6d`, `3h`). Run the first command on
the machine that keeps your root, with this machine's name, then the second here.

Before it ends, commands warn:

<!-- live-run: sample output from a Mac; the span differs on every run -->
```
warning: this machine stops being one of your devices in 59m
  Renew it where your root is kept:
    swoosh invite <name>
  This machine picks it up the next time it reaches one of your devices.
  To pick it up now:
    swoosh sync
```

When `swoosh serve` could not renew it either, the head has no span and the same lines follow.

## this invite ended on <date>

<!-- live-run: sample output from a Mac; the date differs on every run -->
```
error: this invite ended on 8 Dec 2026
  With your root, run:
    swoosh invite <name>
  For a device that starts from its invite each time, run:
    swoosh invite <name> --new-key
  Then join what it prints.
```

An invite works until its date. swoosh prints this line before it checks which root made the invite, so an old
invite from any root prints it. The commands print `<name>` because the invite's name is not proved. Before you
run either command, check that the invite came from your root and that `<name>` is one of your devices:
`swoosh status`, where your root is kept, lists them.

The first command renews the device under the key it has, whether it made that key or got it in an invite. The
second is for a machine that starts from its invite each time. For a new name it adds a device; for a name
already in your list it moves that name to a new key, so a machine still running on the old key is no longer
reached by name. The invite carries that key, so it is a secret: send it only to the machine you mean it for,
and only once you know which machine that is.

## root:<key> was revoked on this machine

```
error: root:ed01… was revoked on this machine
  Recovery is a new root.
```

This machine ended that root with `swoosh revoke root:<key>` and never trusts it again, so no invite from it
can be joined here. Use an invite from a new root.

## this invite is for another machine's key

```
error: this invite is for another machine's key
  This machine is ed01….
  To invite this machine:
    swoosh invite <name> <key>
```

The invite names a different key from this machine's. The key in the second line is this machine's own, and
`swoosh key` prints the same one. Where your root is kept, run the command with a name you choose for this
machine. A name that already belongs to another of your devices is refused
([taken by](troubleshooting-root.md#me-name-is-taken-by-key)).

## this invite is from a different root

```
error: this invite is from a different root
  This machine trusts:
    root:ed01…
  This invite is from:
    root:ed01…
  To move this machine to the invite's root:
    swoosh join --switch
```

This machine is already a device of one root, and the invite was made by another. That can be a mistake, or
someone sending you an invite for their own root: an invite does not prove who sent it. Compare the second key
with the `key` row under `your root` in `swoosh status`, on the machine that keeps the root you mean to join.
Only if they match:

```
swoosh join --switch
```

`--switch` makes this machine a device of the new root and stops it trusting the old one. A `swoosh serve` here
ends the sessions it admitted under the old root.

## this invite was revoked on this machine

<!-- live-run: sample output from a Mac -->
```
error: this invite was revoked on this machine
  Ask whoever holds the root for a new invite.
```

This machine's own revocations, or the list it holds from the invite's root, revoke this invite or the key it is
for. `swoosh leave` keeps this machine's own revocations, so it does not clear a refusal that comes from them.
Ask whoever holds the root for a new invite.

## this invite ends sooner than this machine's current one

<!-- pending live-run: R10 -->
```
error: this invite ends sooner than this machine's current one
  This invite ends 25 Feb 2027.
  This machine's current one ends 25 May 2027.
  It changes nothing here.
  To end this device sooner, run this with your root:
    swoosh revoke me/<name>
  Then run this here:
    swoosh leave --new-key
  Then invite the new key.
```

`join` never shortens a device's time. Nothing was changed. Only follow the steps if you want this device to
end sooner.

The command prints this machine's name from your root's list when this machine holds one, and `<name>` when it
does not. A revoke is for good: before you run it, check that `<name>` is this machine's own in `swoosh status`
where your root is kept.

`swoosh leave --new-key` sets this machine's key aside, so this machine is no longer one of your devices until
you invite its new key. It refuses while `swoosh serve` runs. A machine you reach only through swoosh needs its
console afterwards, unless it first issued you a link (`swoosh share ssh <your key>`, run on that machine).

## this machine's key came in an invite, and works only with that root

```
error: this machine's key came in an invite, and works only with that root
  To set it aside:
    swoosh leave
  Then:
    swoosh join
```

An invite made with `--new-key` carries this machine's key, so whoever made it may hold the key too. That key
joins no other root. `swoosh leave` sets the key aside, and `swoosh join` then makes a key of this machine's own.
Where the invite's root has signed the key, the refusal also gives `swoosh revoke me/<name>` to run where that
root is kept. That ends the old key for good there. Fill in `<name>` from `swoosh status` where that root is
kept, and check it is the device you meant.

```
error: this machine's key came in an invite from a root it does not trust
  To set the key aside:
    swoosh leave
```

## this machine already has a key from this root's invite

```
error: this machine already has a key from this root's invite
  This invite carries another key from the same root.
  A machine keeps one key until it leaves.
  Whoever made or saw an invite holds its key.
  Use this one only if it was made for this machine.
  To set this machine's key aside:
    swoosh leave
  Then run this again, and paste the invite:
    swoosh join
  Then start swoosh serve:
    swoosh serve
  Skip the revoke that swoosh leave prints: it would end this invite's key.
```

This machine's key came in an invite from your root, and this invite carries another key from the same root. A
machine keeps one key until it leaves. Whoever made or saw an invite holds its key, so run the steps only if it
was made for this machine. `swoosh stop` applies only while `swoosh serve` runs here. Do not run the
`swoosh revoke me/<name>` line that `swoosh leave` prints: your root's `me/<name>` already names the new key, so
it would end the invite you are about to join.

## this invite carries its own key, and this machine already has one

```
error: this invite carries its own key, and this machine already has one
  Use the invite on a fresh machine, with an empty --home <dir>.
  Or invite this machine's key:
    swoosh invite <name> <key>
```

An invite made with `--new-key` brings its own key, and this machine has one. Use the invite on a fresh
machine, or ask for an invite for this machine's key. Use a name you choose for this machine in place of
`<name>`.

## this invite is for a key this machine does not have yet

```
error: this invite is for a key this machine does not have yet
  Ask for an invite with its key inside:
    swoosh invite <name> --new-key
```

The invite was made for a key that is not here, and carries none. Ask for one made with `--new-key`, or run
`swoosh join` bare to see this machine's key and the `swoosh invite` line for it. Use a name you choose in place
of `<name>`, and send a keyed invite only to the machine you mean it for.

## this is not a swoosh invite

```
error: this is not a swoosh invite
```

The text is not a whole invite: it was cut off, or changed on the way. Copy it again.

## this invite contains a private key; pass it on stdin

```
error: this invite contains a private key; pass it on stdin: swoosh join
```

An invite with a key inside is a secret, and a command line can be read by other processes, so `join` refuses
it as an argument. Run `swoosh join` and paste the invite at its prompt, or `swoosh join < laptop.invite`.

## this machine's key has a passphrase

```
error: this machine's key has a passphrase: run this with -t after --, and paste the invite at the prompt
```

`join` must ask for the passphrase and there is no terminal. Over `swoosh ssh`, add `-t` after `--`.

## a device sent a list signed by a key that is not your root

<!-- pending live-run: R10 -->
```
This device sent a list of your devices signed by a key that is not your root:
  desk
```

`swoosh sync` got a list of your devices from `desk` that your root did not sign, and took nothing from it. This
is a warning sign, not a fault. Stop, and check that device before you trust it or renew it.

This can be a device set up under another root by mistake, or a device that is not yours any more. What `desk`
shows for itself proves nothing: a device that is not yours can show any root. Compare two readings that `desk`
does not control. Run `swoosh status` here and on the machine that keeps your root (its `your root` block reads
`on this machine`), and compare the `key` row under `your root`:

```
swoosh status
```

- The keys match: this machine trusts your root, and `desk` is the odd one. Where your root is kept, run
  `swoosh revoke me/desk`, unless you can account for `desk`. It blocks that device for good: your devices stop
  admitting it, and it needs `swoosh leave --new-key` at its console and a new invite to come back
  ([keys](keys.md#who-gets-in)). `leave --new-key` sets its key aside, so a machine reached only through swoosh
  needs its console.
- The keys differ: this machine trusts another root. `swoosh leave` here makes this machine stop trusting any
  root; join again with an invite you trust.

This line does not print for every list this machine refuses, so its absence clears no device.

The `desk` here is the name your home gives that device, not one the refused list claims. With several devices
the head reads `These devices sent …` and each is named on a line.

## This device holds a different list of your devices

<!-- pending live-run: R10 -->
```
This device holds a different list of your devices:
  desk
Kept every revoked key from both.
Your next invite or revoke settles it.
```

Two copies of your root each signed a change, so `desk` holds another list at the same number. Nothing is lost:
every revoked key of both is kept.

Most often this is innocent: a backup restored with `swoosh root restore`, or a copy named with `--root <dir>`,
was used on a second machine while the original was also used. Keep one copy. The next time you use it, with
`swoosh invite` or `swoosh revoke`, it settles this.

If you did not make a second copy, someone else may hold a copy of your root. A copy is locked with its
passphrase, so a strong one makes this less likely, not impossible. Account for your copies first. Replacing your
root is the last step: every device is invited again and every contact saves your new root. The steps are in
`swoosh revoke --help`.

## no device answered

```
no device answered; your devices get it at their next sync.
```

`swoosh sync` asked each of your devices and none answered in time: they are off, offline, or not running
`swoosh serve`. Your devices ask each other on their own every hour. Nothing is wrong with your list.

## this machine is not one of your devices yet

```
error: this machine is not one of your devices yet
  There is nothing to sync.
  To join yours:
    swoosh join
```

`swoosh sync` runs only on one of your devices. Join first.

## Next

- [Your root](troubleshooting-root.md) the refusals of `invite`, `revoke` and the root commands.
- [Keys](keys.md#device) how a device joins a root.
- [Commands](reference/commands.md) every verb and flag.
