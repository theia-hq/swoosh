Back to [Commands index](../commands.md).

# <a id="key"></a>`swoosh key`

Show this machine's key, making it first if there is none.

<!-- generated: usage from `swoosh key -h`; option lines curated -->
```
Usage: swoosh key [OPTIONS]
```

**Example.** On a home with no key, `swoosh key` makes one, says so, and prints it:

<!-- live-run: the key differs per run; the lock step names Touch ID on macOS only -->
```console
$ swoosh key
Made this machine's key, with no lock.
To lock it with a passphrase:
  swoosh lock passphrase

ed01w5exaalx3vluasmzukqiau3bzrvxovdjqj6js46cg337q5ujmlwq
```

**Things to know.** The key alone goes to stdout and what was made goes to stderr, so `KEY=$(swoosh key)`
works on a new home. It never asks for a passphrase or a touch, whatever the key is locked with. Each
`--home` is its own machine, so `swoosh key` under a mistyped `--home` makes a key there, and the first lines
say so. `swoosh status` shows the same key on its `key` row and makes none.

See also [`swoosh lock`](lock.md), [`swoosh status`](status.md), [Commands index](../commands.md) and
[Common options](../commands.md#common-options).
