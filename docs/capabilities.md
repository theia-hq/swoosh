# Share one service: a link that ends on its own and can be revoked

Give one machine access to exactly one service on yours with a link (a `swoosh:` link). The link ends at
a time you pick, and you can revoke it sooner. No account for them, no password to rotate, nothing to
clean up after.

The loop below uses `ping`, the one service that needs no setup. Any service works the same way;
[contractor access](use-cases/contractor-access.md) runs it for ssh. You need two machines. Machine A runs
`swoosh serve` ([getting started](getting-started.md)) and makes the link. Machine B uses it.

## 1. Get machine B's key

A link made for a key works only on the machine with that key. On machine B:

<!-- pending live-run: R3 -->
```console
$ swoosh key
ed01kywx6j7snb3tvq4mrd2eflg5pha7uzocxw6iy3jkn5dq2vlt7ebs
```

A new machine says it made its key first, on stderr. Copy the key to machine A.

## 2. Make the link

On machine A, which serves `ping`, name the service and the key:

<!-- pending live-run: R3 -->
```console
$ swoosh share ping ed01kywx6j7snb3tvq4mrd2eflg5pha7uzocxw6iy3jkn5dq2vlt7ebs
The machine with this key can use ping on this machine until 14:19 (1h):
  ed01kywx6j7snb3tvq4mrd2eflg5pha7uzocxw6iy3jkn5dq2vlt7ebs
The link works while this machine serves ping.

swoosh:ed01jchm2w6v…

To stop sharing with that machine:
  swoosh revoke ed01kywx6j7snb3tvq4mrd2eflg5pha7uzocxw6iy3jkn5dq2vlt7ebs
That ends every link given to it, not only this one.
```

Only the link goes to stdout. Send it to machine B over any channel (chat, a QR code). It names machine A,
the one service it gives, and who may use it. `--expires` sets how long it lasts, from 1h to 365d (default
1h). An end within a day prints as a clock time, a later one as a date such as `5 Jan 2027`.

## 3. Use it

On machine B, give the link where you would give a machine:

<!-- pending live-run: R3 -->
```console
$ swoosh ping swoosh:ed01jchm2w6v…
ed01jchm2w6v…, direct

    0.5 ms
    0.8 ms
    0.7 ms
    0.8 ms

4 of 4 answered   min 0.5 ms   avg 0.7 ms   max 0.8 ms
```

Machine A checks the link against its own key, offline, and checks that it was made for the key that
presents it. Machine B gets that one service and nothing else.

## 4. It ends, or you revoke it

The link stops working when it ends. `swoosh status` on machine A lists it under `links you shared`. To
stop it sooner, revoke it on machine A. This ends every link given to that key:

<!-- pending live-run: R3 -->
```console
$ swoosh revoke ed01kywx6j7snb3tvq4mrd2eflg5pha7uzocxw6iy3jkn5dq2vlt7ebs
Revoked ed01kywx6j7s….
  this machine   blocks it now
  your devices   none ever admitted it
```

Either way the next use is refused, with no restart, and a session already open under the link ends:

<!-- pending live-run: R3 -->
```console
$ swoosh ping swoosh:ed01jchm2w6v…
error: the link's machine refused ping
  It does not serve ping, or it does not accept this link.
```

## A link to anyone

`swoosh share <service> anyone` makes a link that works for whoever holds it, until it ends or you revoke
it. Some services refuse it, ssh and `ping` among them, though `serve --public` can open `ping`:

<!-- pending live-run: R3 -->
```console
$ swoosh share ping anyone
error: ping cannot be shared with anyone
  Whoever holds the link could use it any number of times.
  Share it with a person instead:
    swoosh share ping <person>
```

A link for a person, a machine or a key is safer in any case: a copy of it is no use to
anyone else. For a link to `anyone`, keep the end short and send it privately. `swoosh share <link>` makes
a copy that ends sooner. See [Keys](keys.md).

## Next

- [Keys](keys.md) what a key, a device, a root and a link are.
- [Contractor access](use-cases/contractor-access.md) the same loop for ssh, for a person.
- [Commands](reference/commands.md#share) `share` makes a link and shorter copies; [revoke](reference/commands.md#revoke) takes it back.
