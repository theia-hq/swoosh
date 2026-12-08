# Troubleshooting

What a line swoosh printed means, and what to do. Each heading is the head of a line as swoosh prints it, so a
search for the line finds its entry. A refusal prints as `error: ` and its head, then detail lines indented
two, then each command alone on its line. `<name>` and `<path>` stand for what swoosh printed there.

More entries, by what you were doing:

- [Devices and invites](troubleshooting-devices.md): `join`, an invite that ended, a device that expired, `sync`.
- [Your root](troubleshooting-root.md): `invite`, `revoke`, `root backup`, `root restore`, `root forget`, `root lock`.
- [swoosh serve](troubleshooting-serve.md): it is already running, a command cannot reach it, its socket,
  `serve.toml`.

## Something was lost or leaked

Start here when a device, your root, an invite or a link may be in other hands.

- A lost or stolen device: [`swoosh revoke`](reference/commands/revoke.md). Run `swoosh revoke me/<name>` on the
  machine that keeps your root.
- A lost root: [backing up your root](root-backup.md#if-you-lose-it). Your devices keep working until their
  dates; a restore from a copy is for a root you lost.
- A root that may be stolen: [backing up your root](root-backup.md#restore-it). A restore gives a thief the same
  key; replace the root with `swoosh revoke --help`.
- A leaked invite or link: [keys](keys.md#the-one-trade) and [`swoosh revoke`](reference/commands/revoke.md). A link
  is revoked on the machine that made it, with `swoosh revoke <link>`; an invite with a key inside is a device, so
  revoke `me/<name>`.
- A changed ssh key: [`swoosh ssh`](reference/commands/ssh.md) remembers a machine's ssh key from the first
  connection. That page gives no step for a changed key. Do not delete the remembered key to get past it; check the
  machine first.

## An error shows its reason and hides its causes

An error is one head. Where the system gave a reason, it follows the head:

```
error: could not read <path>: permission denied
```

The reasons are `not found`, `permission denied`, `not a directory`, `is a directory`, `already exists`,
`the disk is full`, `the disk is read-only`, `already in use` and `timed out`. For any other, the head stands
alone. To see every cause behind an error, run the command again with a log filter:

```
RUST_LOG=swoosh::cause=debug swoosh ping me/nas
```

## A swoosh file's permissions are too open

```
error: <path> can be read by others: chmod 600 <path>
error: <path> gives others access: chmod 600 <path>
error: <path> can be written by others: chmod 600 <path>
```

swoosh will not load a key file or a file that decides who is admitted while other users on this machine can
read or write it. This command makes the file readable and writable by you alone:

```
chmod 600 <path>
```

It does not undo what already happened: another account may already have read the file. On a machine with one
user, that is all. Where others have accounts, find out who could reach the file, then act by what it is:

- This machine's key (`machine/key`): treat it as copied, because whoever has it is this device. Where your
  root is kept, run `swoosh revoke me/<name>`. Here, run `swoosh leave --new-key`, which refuses while
  `swoosh serve` runs, then invite the new key with `swoosh invite <name> <key>`. A machine you reach only
  through swoosh needs its console after `leave --new-key`.
- Your root's key (`root.key`): the file is locked with its passphrase, so a copy is locked too. If the
  passphrase is strong, nothing more is needed. If it was weak or seen, replace your root: `swoosh revoke --help`
  lists the steps. `swoosh root lock passphrase` changes the passphrase here; a copy already taken keeps the old one.
- A file that decides who is admitted (`root.pub`, `links`, `contacts`, `revoked`, `revoked.written`,
  `serve.toml`, `known_hosts`, `machine/key.invite`): another user may have written to it. Read it before you rely on
  it, and remove what you did not add. `swoosh status` lists your contacts and links, and `swoosh service` what
  you serve.

```
error: <path> is owned by <user>, and swoosh is running as <user>; it will not load another user's file
```

No command is printed: whether to take the file back or run swoosh as its owner is for you to decide. Run swoosh
as the user that owns the home. If another user put the file there, do not use it.

## <path> is not a regular file

A directory, a pipe or a device stands where swoosh expects a file. Look at what is there before you move it.

```
ls -ld <path>
```

## could not lock <path>

```
error: could not lock <home>/home.lock: <reason>
error: could not lock <home>/serve.lock: <reason>
```

swoosh locks a file in its home while it changes the home or serves from it. The reason after `<path>:` says why
it could not:

- A reason from the top of this page, such as `permission denied`, `the disk is read-only` or `the disk is full`:
  swoosh cannot write in that directory.
- `not a regular file`, `it is owned by another user` or `it is a symlink`: something else stands where a lock
  file should be, and swoosh never follows or takes over such a file. This can be a mistake or another user
  placing a file in your home. Check who owns it and where it points.

```
ls -ld <home>/home.lock
```

Remove it only when no swoosh runs on this home (`swoosh stop` first): swoosh never removes a lock file, so
every swoosh locks the same file, and a new file under a running swoosh lets a second one start. swoosh makes a
new file the next time it needs one.

## this machine's key is not in this home

```
error: this machine's key is not in this home
  System backups leave it out.
  To start over:
    swoosh leave
```

This home was most likely restored from a system backup, which leaves out the machine's key while the home's
records still name it. The same line prints when the key file was removed. `swoosh key` and `swoosh lock` make
no new key here. `swoosh leave` makes this machine stop being one of your devices so it can start again. It does not revoke
the old key: your root still lists that device, and admits the old key, until you run `swoosh revoke me/<name>`
where your root is kept, which blocks that key for good.

Where your root is kept on this machine, it stays, and the refusal adds the last step:

```
error: this machine's key is not in this home
  System backups leave it out.
  A root kept on this machine stays.
  To start over:
    swoosh leave
  Then:
    swoosh invite <name> <key>
```

## this machine's records disagree (<what>)

```
error: this machine's records disagree (this machine keeps root:ed01…, and trusts root:ed01…)
  This machine cannot tell which root to trust.
  A root kept on this machine stays.
  To start over:
    swoosh leave
```

The files in this home that say which root this machine trusts do not agree. The text in brackets says how. An
interrupted command, or files copied in from another machine, can cause this. So can someone changing which root
this machine trusts. Before you start over, check that you did not copy or edit files in the home, and look at
what `swoosh status` shows.

`swoosh leave` makes this machine stop being one of your devices and clears what it trusts. A root kept here
stays. You can join again with an invite.

A command that stopped partway says how to finish it instead:

```
joining did not finish; to finish it: swoosh join
leaving did not finish; to finish it: swoosh leave
making your root did not finish; to finish it: swoosh invite <name> <key>
```

## this machine's records changed while this ran

```
error: this machine's records changed while this ran
  Run it again.
```

Another command (`join`, `leave` or a first `invite`) changed what this machine trusts while this one ran.
Nothing was written. Run the command again.

## could not reach

```
error: could not reach alice/nas
```

swoosh found no way to connect. Usually the machine is off or offline, or its `swoosh serve` is not running. On
that machine:

```
swoosh status
```

If you run your own resolver, a line under the error names it, as `resolver asked: <url>`. Check that it is up
and that the machine publishes to the same one. `swoosh ping` and `swoosh status <machine>` print only this line
for a machine that did not answer; no line of its own goes to stdout.

## could not reach with --local

```
error: could not reach ed01rzdqulw7…
  With --local or SWOOSH_LOCAL, swoosh looks for it on this network,
  or at an address you give.
  On that machine, swoosh status lists its addresses under reach.
  Add one of those addresses to your command:
    --peer ed01rzdqulw7kniowxuhygtv5rr5pqdfgawckxap2mgyoegfbo3xzwoa=<address>
```

On the machine named, run `swoosh status` while its `swoosh serve` runs, and add one address from `reach` to your
command as `--peer <key>=<address>` ([transports](transports.md#peer)). Or leave out `--local` and unset
`SWOOSH_LOCAL`.

## refused ssh

```
error: me/nas refused ssh
```

A machine answered and would not take the service. The reply does not say why, so swoosh asks one of your own
devices, and the detail line under the head says what it found. `ssh` stands for whatever service you asked for.
Under `swoosh ssh`, OpenSSH adds its own last line, `Connection closed by UNKNOWN port 65535`, and the exit code
is 255.

```
error: me/nas does not serve ssh
  Only nas can add it; on nas, run:
    swoosh service add ssh
Connection closed by UNKNOWN port 65535
```

`nas` does not list the service. Run that command on `nas`.

<!-- live-run: sample output from a Mac; `nas` stands in for the machine's name, and keys differ on every run -->
```
First connection to me/nas; its key:
  ed012f2dq3gxepxgdep2ecnfxwhszspski47kdkrw2agxo2qrzh6ysja
error: me/nas refused ssh
  ssh was turned off or removed on nas, or nas is too busy to take it now.
  On nas, run this to see which:
    swoosh status
Connection closed by UNKNOWN port 65535
```

```
First connection to me/nas; its key:
  ed012f2dq3gxepxgdep2ecnfxwhszspski47kdkrw2agxo2qrzh6ysja
error: me/nas refused ssh
  nas does not count this machine as one of your devices.
Connection closed by UNKNOWN port 65535
```

`nas` does not trust this machine's key as one of your devices. This can be a mistake (this machine was never
invited, or its device date ended: see [a device that expired](troubleshooting-devices.md#this-machine-stopped-being-one-of-your-devices)).
It can also mean your root revoked this machine's key: `swoosh status` here then prints `This machine is no
longer one of your devices: your root revoked it.` Or `nas` trusts another root. Compare the `key` row under
`your root` in `swoosh status` on this machine with the one on the machine that keeps your root. What `nas`
shows for itself proves nothing if `nas` is not yours.

For a machine that is not yours, the head is all swoosh knows:

```
First connection to bob/nas; its key:
  ed01mxd3jevlegp2trp56eoaw3h4gvxbzytynyw6pkh66pledepiz5la
error: bob/nas refused ssh
  It does not serve ssh, or its owner has not shared ssh with you.
Connection closed by UNKNOWN port 65535
```

Ask its owner. For a link, the second line reads `It does not serve ssh, or it does not accept this link.`

## reached, but refused

<!-- pending live-run: R10 -->
```
error: me/nas: reached, but refused (unavailable: busy)
error: bob/nas: reached, but refused
  It does not answer ping for you.
error: me/nas: reached, but refused
  nas does not count this machine as one of your devices.
```

`swoosh status <machine>` prints these lines when it reached the machine and the machine refused the probe. The
text in parentheses is the machine's own reason. `It does not answer ping for you.` means the machine does not
serve `ping` or does not admit you to it, and the reply does not say which: ask its owner to share `ping` with
you.

`swoosh ping` prints `refused ping` instead, with the same second line:

<!-- live-run: sample output from a Mac; `deploybox` stands in for the machine's name -->
```
error: me/deploybox refused ping
  deploybox does not count this machine as one of your devices.
```

For your own device, see [refused ssh](#refused-ssh).

## reached, but the probe failed

<!-- pending live-run: R10 -->
```
error: me/nas: reached, but the probe failed
  It sent an unknown reply to the list request.
```

```
error: me/nas: reached, but the probe failed (<cause>)
error: me/nas: reached, but the probe went unanswered (1 sent, 0 back)
```

The machine answered the connection and then did not finish the exchange. The first line means the machine
answered the list of its services with something swoosh does not know. `<cause>` names what broke. `went
unanswered` means the probe went out and nothing came back. Either way the machine is up and a service on it is
not working. Nothing was measured, so no round-trip time prints, and the exit is 1. On that machine:

```
swoosh status
```

If it lists the service and the probe still fails, stop `swoosh serve` there and start it again.

## warning: a connection to me/nas failed

<!-- live-run: sample output from a Mac; `nas` stands in for the machine's name -->
```
warning: a connection to me/nas failed: unreachable
  Still listening for new connections.
```

One connection through `forward <port>` or `proxy` could not open; the others are not affected. The text after
the colon is the cause:

- `reached, but refused (unavailable: <why>)` or `(bad request: <why>)`: the machine answered and said no.
- `unreachable`: no path to the machine, or it did not answer in time.
- `interrupted`, or `interrupted (<why>)`: the stream broke as it opened.
- `too many connections here`: wait for one to close.

The name is the machine's, or `that machine` or `the link's machine` if it has none. The line prints once, and
again only after a later connection works. A connection that opened never warns, whatever ends it. At a
terminal, `forward` and `proxy` print `Press ctrl-c to stop.`; press it to stop.

## could not open a network port

```
error: could not open a network port
```

The system refused to let swoosh open the port it reaches machines through. The reason after the line, when
there is one, says why. Run the command again with the log filter from the top of this page to see the cause.

## ssh is not on your PATH

```
error: ssh is not on your PATH
```

`swoosh ssh` runs the ssh program your system has, and it found none. Install an ssh client, or add the
directory that holds `ssh` to `PATH`. When ssh exists but could not start, the head is `could not run ssh`, with
the reason where swoosh has words for it.

## warning: did not send <file>

```
Sent notes.txt (12 B) to me/nas.
warning: did not send old.txt: peer rejected the transfer
error: 1 item could not be sent
  The others were sent.
```

`swoosh send` skipped a file and sent the rest: one inside a folder you named that it could not read, or one
the receiver refused, as above. The reason is `peer rejected the transfer` or one of `could not open it: <reason>`,
`could not read it: <reason>` or, for a folder, `could not read directory <dir>: <reason>`, with the reasons
listed at the top of this page. A reason too long for the line goes on its own `reason` row. The run exits 1
when anything was skipped. A path you named that is not there, or cannot be read, stops the run before it connects:

```
error: no such path: <path>
```

Fix the file or its permissions, then send it again.

## <service> cannot be shared with anyone

```
error: ssh cannot be shared with anyone
  It opens a shell on this machine.
  Share it with a person instead:
    swoosh share ssh <person>
```

A link for `anyone` works for whoever holds it, so `swoosh share` refuses it for a service that is never open to
everyone: `ssh`, `ping`, `speed` and file receiving. The second line says why: `It opens a shell on this
machine.` or `Whoever holds the link could use it any number of times.` A link for a person, a machine or a key
works only from there ([keys](keys.md#link)).

## <path> exists already; --save writes only a new file

```
error: <path> exists already; --save writes only a new file
```

`swoosh share --save <file>` will not write over a file. Name a new file.

## a value is required for '--public <service>'

```
error: a value is required for '--public <service>' but none was supplied
```

Bare `--public` names nothing to open. List the services you want public:

```
swoosh serve --public ping,speed
```

## A revoke did not take effect

A revoke blocks on the machine you run it on, from the next connection, with no restart, and ends sessions
already open under it ([who gets in](keys.md#who-gets-in)).

- A link is admitted only by the machine that made it: revoke it there.
- A device is admitted by all your devices. Where your root is kept, `swoosh revoke me/<name>` tells them and says
  which took it. The others learn at their next sync, and until then each keeps admitting that device up to its
  date. On a device that missed it, `swoosh sync` brings it in now.
- The service is opened with `--public`. It answers anyone, so a revoke does not close it. Restart `serve` without
  `--public` for that service.

## Next

- [Devices and invites](troubleshooting-devices.md), [your root](troubleshooting-root.md) and
  [swoosh serve](troubleshooting-serve.md): more entries.
- [Keys](keys.md) the model: key, device, root, link and contact.
- [Transports](transports.md) how swoosh reaches a machine, and `--peer`.
- [Commands](reference/commands.md) every verb and flag.
