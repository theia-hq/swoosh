# Family media center

You have a media box the whole household should reach: a shell to manage it, a media UI to watch. It
belongs to no one person. One person sets it up and shares it with everyone else; nobody's phone becomes
"the owner."

One person is the box's **custodian**: they run it and make the links. Every family member reaches the box
with a link, and runs nothing on their end beyond installing swoosh.

## On the box (the custodian runs this)

List the services the box serves, then serve them:

<!-- live-run: the key and the network address differ per run -->
```console
$ swoosh service add ssh tv=tcp:127.0.0.1:8096
Added ssh to the saved list.
Added tv to the saved list.

$ swoosh serve
swoosh is serving

  this machine   me/box
  key            ed016uhcii7rrh32jb76cdssftkzbdrlkfc7nad3veish26j5jtw54ua

reach
  internet       on
  this network   172.20.10.3:55626

serving
  selection  saved services
  ping       your devices  ping:
  speed      your devices  speed:
  ssh        your devices  sshd:
  tv         your devices  tcp:127.0.0.1:8096
```

Sample output: `me/box` stands in for the machine's own name. At a terminal the banner ends with `Press
ctrl-c to stop.`

Then, per family member, save their root and share the service they need. A person's root covers every
device they own, now or later, so mum's new phone works with no new link. Mum reads her root once from the
`key` row under `your root` in `swoosh status` on her own machine and sends it to you:

<!-- live-run: the root key, the end time and the link differ per run; the link is one long line, cut here with … -->
```console
$ swoosh contact add mum root:ed01zibx54izhzvodbuvdr73lm5ni5wogaogvwldra55m6r3m3dqomca
Saved root:ed01zibx54iz… as mum's root.

$ swoosh share tv mum
All of mum's machines can reach tv (127.0.0.1:8096 on this machine) until 23:13 (1h).
the link dials this machine: it works while this machine serves tv.
This link is for the next bare swoosh serve.
Saved policy does not mark tv off.

swoosh:ed016uhcii7rrh32jb76cdssftkzbdrlkfc7nad3veish26j5jtw54ua.clvqecx6aefa6ylvorug64tjor4v6ytpovxgicrymvsdaml2nfrhqnju…

To stop sharing with mum:
  swoosh revoke mum
```

A link lasts 1h unless you pass `--expires` (up to 365d). Hand the `swoosh:` line to mum over any channel
(chat, AirDrop, a QR code). Repeat the two commands per member. A member with one machine and no root can
send its key instead (`swoosh status --key`): save it as `mum/phone` and share to that name.

## On mum's end

Her device presents the link when it reaches the box:

<!-- live-run: the link is cut with …; the box's key and the local port differ per run -->
```console
$ swoosh forward swoosh:<the whole link> tv 9096
Forwarding tv on ed016uhcii7rrh32jb76cdssftkzbdrlkfc7nad3veish26j5jtw54ua to 127.0.0.1:9096.
```

Then she opens `http://127.0.0.1:9096` and watches. Any device her root vouches for can present that link,
so her laptop and her phone both work.

## No allowlist

The box keeps no list of who is allowed. When a device dials, the gate checks the signature on the
presented link, offline, against the box's own key, and admits on a valid signature. The only list it
keeps is the list of revocations.

Take mum's household off in one step:

<!-- live-run: the contact's name here is mum -->
```console
$ swoosh revoke mum
Revoked mum.
  this machine   blocks it now
  your devices   none ever admitted it
```

## The limits

- **No family group yet.** You share with each member one by one. A named group that holds people (share
  once, everyone in it is covered) is [planned](../roadmap.md).
- **Revoking mum drops her whole household.** To cut one of her devices and keep the rest, share to that
  device (`swoosh share tv mum/phone`) and revoke it (`swoosh revoke mum/phone`).
- **A revoke needs no restart.** A running `swoosh serve` picks it up and ends the sessions open under the
  revoked links. See [revocation](../keys.md#revocation).

## Next

- [Keys](../keys.md) what a link and a device are.
- [Contractor access](contractor-access.md) the same idea, one person, timed.
- [Commands](../reference/commands.md#share) `share` makes a link and shorter copies; [revoke](../reference/commands.md#revoke) takes them back.
