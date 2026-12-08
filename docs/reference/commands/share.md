Back to [Commands index](../commands.md).

# <a id="share"></a>`swoosh share`

Make a link to one service for a person, one of their machines, a key, or anyone; or a shorter copy of a
link.

<!-- generated: usage from `swoosh share -h`; option lines curated -->
```
Usage: swoosh share [OPTIONS] <service> [who]
  <service>       The service, or a link to copy (swoosh:…, a path or -)
  [who]           Who it is for: person, person/name, key, root key or anyone
  --expires <d>   How long: `2h`, `90d`
  --save <file>   Save the link to a new private file; print only its path
```

`[who]` takes one of these:

- `person`: every machine of the root you saved for them
- `person/name`: that one machine
- `key`: the machine with that key
- `root:<key>`: every machine that root vouches for
- `anyone`: whoever holds the link

`swoosh share <link>`, with a typed link, a path or `-` for stdin, makes a shorter copy of a link to `anyone`
and takes no `[who]`. A link lasts one hour unless `--expires` says otherwise, from 1h to 365d (`2h`, `90d`,
`1h30m`). A copy takes any span up to its link's end, and ends with it by default.

**Example.**

<!-- live-run: sample output; the link is cut, and keys, times and dates differ on every run -->
```console
$ swoosh share ssh bob/laptop
bob/laptop can open a shell on this machine until 04:24 (1h).
The link works while this machine serves ssh.
That shell can reach your other devices.

swoosh:ed01d5vj42hu…

To stop sharing with bob/laptop:
  swoosh revoke bob/laptop
That ends every link given to it, not only this one.
```

Sample output; the end time and the link differ per run. An end within a day prints as a clock time, a later
one as a date such as `5 Jan 2027`. Every share ends by saying how to take it back. For a person (`bob`) it is
`To stop sharing with bob:` and `  swoosh revoke bob`. For a machine, as above, it adds the last line, because
revoking a machine ends every link given to it. A link to `anyone` has no name to revoke, so it says
`To revoke only this link, save it to a file and run swoosh revoke <file>.` and
`Or pipe it to swoosh revoke -.`; with `--save` it says `To revoke only this link:` and
`  swoosh revoke <path>`.

**Things to know.** Only the link goes to stdout, so `swoosh share ssh bob > ssh.link` captures it alone.
`--save <file>` writes the link to a new file only you can read, and prints just the path. It refuses a path that
exists: `error: ssh.link exists already; --save writes only a new file`.

- **Who can use it.** A link for a person, a machine or a key works only there and cannot be copied. A link
  for a person names their root, so every machine of that root can use it, including ones added later. A
  link for `anyone` works for whoever holds it, so send it privately.
- **Who admits it.** Only the machine that made a link admits it, and only while it serves that service. A
  service this machine neither serves nor has saved is refused. With no `serve` running, the result adds
  `This link is for the next bare swoosh serve.` and says whether the saved list marks the service off. Your own
  devices need no link, and `me` as `[who]` is refused: your devices already reach it.
- **Taking it back.** [`swoosh revoke`](revoke.md) acts on the machine it is run on, and on the links that
  machine made. That machine refuses the revoked link or device from its next connection, and ends sessions already
  open under it. A service served with `--public` still answers anyone.
- **What `anyone` refuses.** A link to `anyone` is refused by what the service is: the shell, `ping`, `speed`
  and file receiving. A forward to a local port (`tcp:` or `unix:`) is not refused, so that link reaches the
  port for whoever holds it.

<!-- live-run: sample output; the link is cut, and keys, times and dates differ on every run -->
```console
$ swoosh share ssh anyone
error: ssh cannot be shared with anyone
  It opens a shell on this machine.
  Share it with a person instead:
    swoosh share ssh <person>
```

For `ping`, `speed` and a receive service, the second line reads
`Whoever holds the link could use it any number of times.` `swoosh share ssh bob` needs bob's root saved
first: `swoosh contact add bob root:<key>`.

A copy ends with its link, never after. Its result is on stderr and starts `The copy works until 15:04 (30m).`
when `--expires` made it shorter, or `The copy works until 15:04, when its link ends.` when it did not. A link
for a person, a machine or a key is refused as a source:
`error: this link cannot be copied: ask whoever made it for another`. For a first share from start to finish,
see [Share one service](../../capabilities.md).

See also [`swoosh contact`](contact.md), [Keys](../../keys.md#link), [Commands index](../commands.md) and
[Common options](../commands.md#common-options).
