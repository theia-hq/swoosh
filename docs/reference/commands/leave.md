Back to [Commands index](../commands.md).

# <a id="leave"></a>`swoosh leave`

Stop being one of your devices. `--new-key` also gives this machine a new key.

<!-- generated: usage from `swoosh leave -h`; option lines curated -->
```
Usage: swoosh leave [OPTIONS]
  --new-key  Also give this machine a new key
```

**Example.** `swoosh leave` on a machine you no longer use as a device prints the root it left, whole, and
how to remove it from your root:

<!-- live-run: sample output from a Mac; `laptop` stands in for this computer's name, and the key and date differ on every run -->
```console
$ swoosh leave
This machine no longer trusts this root:
  root:ed01qoi6hnvbngko76gw7bcy2rih3ooods4qaf4bx75zl3amjcvvkzaq

Your root still lists this machine as me/laptop until 8 Mar 2027.
To revoke it, run this where your root is kept:
  swoosh revoke me/laptop
```

To use a revoked machine again, run `swoosh leave --new-key` on it. It prints the new key on stdout, and
`swoosh invite <name> <key>` takes that key where your root is kept.

**Things to know.** `leave` makes this machine stop trusting your root and drops its copy of your list of
devices, and keeps the revokes it learned. Your root still lists the machine until you revoke it there with
`swoosh revoke me/<name>`. On a machine that is not one of your devices, plain `leave` refuses
(`this machine is not one of your devices`). On the machine that keeps your root it refuses too: back the
root up and `swoosh root forget` it first.

A key that came in an invite may be held by whoever made the invite, so `leave` also sets it aside and
says where it is kept. The key is renamed `machine/key.replaced-<YYYY-MM-DD>`, not deleted. This machine has
no key until `swoosh key` or `swoosh join` makes one, and the links it made under that key stop working.

`--new-key` replaces the key and keeps the old key in `machine/`, and its links file in the home, each dated;
the links this machine made under the old key stop working. The new key is locked with a passphrase you
choose, whatever locked the old one. It refuses while `swoosh serve` runs, and where
there is no key to replace (`this machine has no key to replace`: `swoosh key` makes one). A server you reach
only through swoosh needs its console after `leave --new-key`, unless it first issued you a link.

See also [`swoosh join`](join.md), [`swoosh key`](key.md), [Commands index](../commands.md) and
[Common options](../commands.md#common-options).
