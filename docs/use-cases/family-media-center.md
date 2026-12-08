# Family media center

You have a media box the whole family should reach: a shell to manage it, a media UI to watch. It
belongs to no one person. One person sets it up and shares it with everyone else; nobody's phone becomes
"the owner."

One person is the box's **custodian**: they run it and make the links. Everyone else in the family reaches
the box with a link, and needs nothing on their end beyond swoosh.

## On the box (the custodian runs this)

List the services the box serves, then serve them:

<!-- live-run: sample output from a Mac; keys, ports and addresses differ on every run -->
```console
$ swoosh service add ssh tv=tcp:127.0.0.1:8096
Added ssh to the saved list.
Added tv to the saved list.

$ swoosh serve
swoosh is serving

  this machine   me/box
  key            ed01d5vj42hujwxoit7id6qkxw4rxzu7s3phqfxfrozuxyhwb737qenq

reach
  relays         on
  this network   192.168.0.126:57378

serving
  selection  saved services
  ping       your devices  ping:
  speed      your devices  speed:
  ssh        your devices  sshd:
  tv         your devices  tcp:127.0.0.1:8096
```

Sample output: `me/box` stands in for the machine's own name. At a terminal the banner ends with `Press
ctrl-c to stop.` Leave `serve` running and use a second terminal for the rest.

Then, for each person, save their [root](../keys.md#root) and share the service they need. A person's
root covers every device they own, now or later, so mum's new phone works with no new link. Mum reads her
root once from the `key` row under `your root` in `swoosh status` on her own machine and sends it to you.
`swoosh contact add` saves any key it is given, and the link then goes to whoever holds that key. Check the
key with her by another channel, not the message it came in, before you save it:

<!-- live-run: sample output; the link is cut, and keys, times and dates differ on every run -->
```console
$ swoosh contact add mum root:ed01ks3falbutbzycnigcha26hwq6ai463m47efibk2oevp6peauee6q
Saved root:ed01ks3falbu… as mum's root.

$ swoosh share tv mum --expires 30d
All of mum's machines can reach tv (127.0.0.1:8096 on this machine) until 7 Jan 2027 (30d).
The link works while this machine serves tv.

swoosh:ed01d5vj42hujwxoit7id6qkxw4rxzu7s3phqfxfrozuxyhwb737qenq.clvqecx6aefa6ylvorug64tjor4v6ytpovxgicrymvsdamllomzwmylm…

To stop sharing with mum:
  swoosh revoke mum
```

The `swoosh:` line is the [link](../keys.md#link), one long line, cut here with `…`. A link lasts 1h unless
you pass `--expires` (1h to 365d). Hand it to mum over any channel (chat, AirDrop, a QR code). Repeat the
two commands per person. A person with one machine and no root can send its key instead (`swoosh key`):
save it as `mum/phone` and share to that name.

## On mum's end

Her device presents the link when it reaches the box:

<!-- pending live-run: R9 -->
```console
$ swoosh forward swoosh:<the whole link> tv 9096
Forwarding tv on ed01d5vj42hujwxoit7id6qkxw4rxzu7s3phqfxfrozuxyhwb737qenq to 127.0.0.1:9096.
```

Then she opens `http://127.0.0.1:9096` and watches. Any device her root vouches for can present that link,
so her laptop and her phone both work. `tv` is a plain forward to the port, so once she is connected the
app's own sign-in is all that stands between her and it.

## What the box checks

When a device presents a link, the box checks the signature, that the box itself made the link and has not
revoked it, that the link has not ended, and that the device is vouched for by the root the link names,
with its date not passed. No server is asked. The box cannot see that mum has revoked a device on her side:
it keeps admitting a lost phone until its date, or the link's end, unless you revoke mum here.
`swoosh status` lists the links the box made under `links you shared`.

Take mum off in one step. This ends every link this box gave her, on all her machines. A link another
machine of yours gave her ends only when you revoke there too. It ends the connection, not anything she
copied:

<!-- live-run: sample output; the link is cut, and keys, times and dates differ on every run -->
```console
$ swoosh revoke mum
Revoked mum.
  this machine   blocks it now
  your devices   none ever admitted it
```

## The limits

- **No group of people yet.** You share with each person one by one. A named group that holds people
  (share once, everyone in it is covered) is [planned](../roadmap.md).
- **Revoking mum cuts all her machines.** To be able to cut one of her devices and keep the rest, share
  with each device (`swoosh share tv mum/phone`) instead of with mum. `swoosh revoke mum/phone` then ends
  that device's links only.
- **A revoke needs no restart.** A running `swoosh serve` refuses the revoked link from its next
  connection and ends the sessions open under it. A service you serve with `--public` is open to anyone, so a revoke
  does not close it. See [who gets in](../keys.md#who-gets-in).

## Next

- [Keys](../keys.md) what a link and a device are.
- [Contractor access](contractor-access.md) the same idea, one person, timed.
- [`share`](../reference/commands/share.md) makes a link and shorter copies; [`revoke`](../reference/commands/revoke.md) takes them back.
