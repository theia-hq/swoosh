Back to [Commands index](../commands.md).

# <a id="ssh"></a>`swoosh ssh`

Reach a machine's sshd; runs the system ssh.

<!-- generated: usage from `swoosh ssh -h`; option lines curated -->
```
Usage: swoosh ssh [OPTIONS] <machine> [-- <ssh args>...]
  <machine>       me/<name>, <person>/<name>, a person, key or link
  [ssh args]...   Args forwarded verbatim to the system ssh, after `--`
```

**Example.** `swoosh ssh me/desk -- ls` runs a one-off command; `swoosh ssh me/desk -- -p 2222` passes ssh
flags through. Everything after `--` goes to ssh as it is.

The first time this home connects to a machine, `ssh` prints on stderr the machine's key, whole, on the line
after its name, then runs ssh:

<!-- pending live-run: R9 -->
```console
$ swoosh ssh me/desk -- ls
First connection to me/desk; its key:
  ed01slc6uxmtglqlm77rtvyq6mkcwkd5nhumkipcpkgoemdmxchhoa6a
```

A machine you gave as a key or a link reads `that machine`. The line records the key. It does not say the key was
checked, and it asks nothing.

**Things to know.** The built-in shell (`swoosh serve ssh`) needs no key setup. Point at an existing sshd
(`serve ssh=tcp:127.0.0.1:22`) to use your normal ssh keys.

`swoosh ssh` keeps its own `known_hosts` file in your swoosh home, apart from `~/.ssh/known_hosts`. On the first
connection ssh records the machine's ssh key there, filed under its swoosh key so a rename does not matter; a different
ssh key on a later connection is refused.

If the system has no `ssh`, `swoosh ssh` stops with `error: ssh is not on your PATH`. Any other failure to start it prints
`error: could not run ssh`, with the reason when swoosh has words for it.

See also [Commands index](../commands.md) and [Common options](../commands.md#common-options).
