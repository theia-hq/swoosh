Back to [Commands index](../commands.md).

# <a id="key"></a>`swoosh key`

Show this machine's key, making it first if there is none.

<!-- generated: usage from `swoosh key -h`; option lines curated -->
```
Usage: swoosh key [OPTIONS]
```

**Example.** On a home with no key, `swoosh key` makes one, says so, and prints it:

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh key
Made this machine's key, with no lock.
To lock it with Touch ID:
  swoosh lock touch-id

ed01l6e3ts2r5i3or44dmkytvefzrcqmyaoivdnfa6u23s7ipufjfnhq
```

The lock step names Touch ID on a Mac not reached over ssh, and the passphrase anywhere else.

**Things to know.** The key alone goes to stdout and what was made goes to stderr, so `KEY=$(swoosh key)`
works on a new home. It never asks for a passphrase or a touch, whatever the key is locked with. A key that
came in an invite says so on stderr under the key, since whoever made the invite may hold it too.
`swoosh status` shows the same key on its `key` row and makes none.

Each `--home` is its own machine, so a mistyped `--home` gets a key of its own, and stderr says it was made.
A home restored from a backup that left out its key gets none: `swoosh key` refuses and prints the steps to
start over ([the error](../../troubleshooting.md#this-machines-key-is-not-in-this-home)). If the key store
reports a failure after the key is written, a `warning:` block follows the made lines, and the key may not
survive a power cut.

See also [`swoosh lock`](lock.md), [`swoosh status`](status.md), [Commands index](../commands.md) and
[Common options](../commands.md#common-options).
