Back to [Commands index](../commands.md).

# <a id="join"></a>`swoosh join`

Make this machine one of your devices, from an invite.

<!-- generated: usage from `swoosh join -h`; option lines curated -->
```
Usage: swoosh join [OPTIONS] [invite]
  [invite]   The invite, or `-` to read it from stdin (the default)
  --switch   Join a different root than the one this machine is on
```

**Example.** `swoosh join < laptop.invite` reads the invite from a file. It prints the root this machine now
trusts, once and whole:

<!-- live-run: sample output from a Mac; keys, times, ports and addresses differ on every run -->
```console
$ swoosh join < laptop.invite
This machine is now me/laptop, a device of this root, until 8 Mar 2027:
  root:ed01sm4c3hobultxwwkplaetwvux7rqvc5q5uad7mtwcynhneuulxxca

An invite alone does not prove who sent it.
On the machine that keeps your root, check that swoosh status shows that root.
If it does not, leave this root:
  swoosh leave

This machine's key has no lock.
To lock it with Touch ID:
  swoosh lock touch-id
To lock it with a passphrase:
  swoosh lock passphrase
```

The lock lines show only where the key has no lock yet, and offer Touch ID on a Mac only.

At a terminal, `swoosh join` alone makes this machine's key if it has none, prints the `swoosh invite <name>
<key>` command to run where your root is kept, and waits at `Invite:` for you to paste what that prints.

**Things to know.** An invite made with `invite <name> --new-key` carries a key, so it is a secret: given as
an argument it is refused before anything in it is read (`this invite contains a private key; pass it on
stdin: swoosh join`), because other processes can read a command line. An invite made with
`invite <name> <key>` carries no secret, and joins only the machine that made that key. A key that came in
an invite works only with that invite's root; `swoosh leave` sets it aside.

`join` checks the invite, then this machine, and writes nothing until both pass. It then asks the machine
that made the invite for your list of devices once. An invite does not prove who sent it, so anyone who can
swap the message can name their own root. Compare the root `join` prints with the `key` row under `your root`
in `swoosh status` where your root is kept; if they differ, run `swoosh leave`. Until you compare, this
machine admits every device of the root in the invite, so compare before you run `swoosh serve`.

A machine that already trusts a root moves to another only with `--switch`, and a machine that keeps your
root is its own device and joins no other. An invite that has ended is refused, with the `swoosh invite`
command that renews it. An invite that this machine's revocations, or the list it holds from that root,
revoke is refused too. `swoosh leave` keeps this machine's own revocations.

See also [`swoosh leave`](leave.md), [`swoosh invite`](invite.md), [Commands index](../commands.md) and
[Common options](../commands.md#common-options).
