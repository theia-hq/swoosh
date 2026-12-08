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

<!-- live-run: sample output; the first connection to a machine; the command's own output follows the stderr lines; keys differ on every run -->
```console
$ swoosh ssh me/nas -- echo hello-from-nas
First connection to me/nas; its key:
  ed012f2dq3gxepxgdep2ecnfxwhszspski47kdkrw2agxo2qrzh6ysja
Warning: Permanently added 'ed012f2dq3gxepxgdep2ecnfxwhszspski47kdkrw2agxo2qrzh6ysja' (ED25519) to the list of known hosts.
hello-from-nas
```

A machine you gave as a key or a link reads `that machine`. The line records the key. It does not say the key was
checked, and it asks nothing.

**Things to know.** The built-in shell (`swoosh serve ssh`) needs no key setup. Point at an existing sshd
(`serve ssh=tcp:127.0.0.1:22`) to use your normal ssh keys.

`swoosh ssh` keeps its own `known_hosts` file in your swoosh home, apart from `~/.ssh/known_hosts`. On the first
connection ssh records the machine's ssh key there, filed under its swoosh key so a rename does not matter; a different
ssh key on a later connection is refused.

If the system has no `ssh`, `swoosh ssh` stops with `error: ssh is not on your PATH`. Any other failure to start it prints
`error: could not run ssh`, with the reason when swoosh has words for it. When swoosh refuses the connection, ssh
adds its own last line, `Connection closed by UNKNOWN port 65535`, and the exit code is 255.

See also [Commands index](../commands.md) and [Common options](../commands.md#common-options).
