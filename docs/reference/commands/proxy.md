Back to [Commands index](../commands.md).

# <a id="proxy"></a>`swoosh proxy`

Reach a website through a machine you name: `proxy` prints a local URL whose requests leave from that machine.

<!-- generated: usage from `swoosh proxy -h`; option lines curated -->
```
Usage: swoosh proxy [OPTIONS] <machine> <url>
  <machine>      me/<name>, <person>/<name>, a person, key or link
  <url>          The website's URL; request path and query go after it
  --port <n>     The local port to listen on (default: any free port)
```

**Example.** On `nas`: `swoosh serve proxy:https://example.com`. Then, here:

<!-- pending live-run: R12 -->
```console
$ swoosh proxy me/nas https://example.com/big.iso
http://127.0.0.1:<port>/<token>/
Proxying https://example.com/big.iso through me/nas.
Press ctrl-c to stop.
```

The local URL is the only thing on stdout; the other lines are on stderr, and the last prints at a terminal only.
Point curl or a browser at the URL: the request leaves from `nas`, and `Range` passes through, so a stopped
download resumes. A machine that refuses `proxy` refuses at the start, with one line and no URL.

If `swoosh serve` is running here, `proxy` runs through it.

**Things to know.** The machine must serve a proxy for that site (`swoosh serve proxy:<url>` there). A website
the machine could not get gets a `502` whose body is `website error: <message>`.

The listener answers only the URL it printed. A request addressed to anything but the listener's own address gets a `400`, one
that would leave the website you named gets a `400`, and one without the token in its path gets a `404`.

What else a request can get, and what `proxy` does next:

- A request that failed gets a `502` whose body is one line, `proxy failed: <what went wrong>`, and `proxy` keeps listening.
- If the machine refuses a request for its own reason, such as being busy, the `502` body is `proxy service refused: <its reason>`.
- When the connection to the machine could not open, `proxy` prints a warning on stderr,
  `warning: a connection to me/nas failed: <why>`, with `Still listening for new connections.` under it, and no more
  until a request works again. A connection cut after it opened gets its own `502`, and one cut mid-body resets the client.
- If the machine refuses you after you started, the request gets a `403` and `proxy` ends with the refusal.
- If `swoosh serve` stops, `proxy` ends, and the request in flight gets a `502` whose body is
  `proxy failed: swoosh serve stopped here and ended the connection to me/nas`.

A listener stays up across a dropped connection. It ends with an error when the machine refuses a new connection
(the service was turned off there, or it no longer admits you) or when `swoosh serve` stops. See
[troubleshooting](../../troubleshooting.md#warning-a-connection-to-menas-failed).

The port is open to every account on this computer. Without your URL's token another account cannot use it, but the token is in the URL, so anyone who sees the URL (in a process list or shell history) can. On a shared machine an account can also fill the connections `proxy` allows, so your own requests wait or fail until they close.

See also [Commands index](../commands.md) and [Common options](../commands.md#common-options).
