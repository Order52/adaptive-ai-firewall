# Opening the lab's pages from your own computer

There are two ways in. Both use the same port numbers, and the dashboard's own links (*System health →
Open the lab's pages*, or any device's panel) follow whichever one you used.

| Page | Direct, over Tailscale | Through the SSH tunnel | Login |
|---|---|---|---|
| **Dashboard** | `https://100.103.204.8:18080/` | `https://localhost:18080/` | **API token**: paste a viewer token |
| **GNS3 topology** (the real network map) | `http://100.103.204.8:13080/` | `http://localhost:13080/` | the GNS3 user and password |
| **USR01 desktop** | `http://100.103.204.8:16901/vnc.html` | `http://localhost:16901/vnc.html` | none |
| **DESK01 desktop** | `http://100.103.204.8:16902/vnc.html` | `http://localhost:16902/vnc.html` | the VM password, when locked |
| **Protected rental site** | `https://100.103.204.8:18444/` | `https://localhost:18444/` | `user1` to `user50` |
| **OPNsense firewall** | `https://100.103.204.8:18443/` (one setting first, see below) | `https://localhost:18443/` | your OPNsense account |

The `https` pages show a certificate warning, because the lab has its own certificate authority. The `http` pages
are still encrypted on the way: Tailscale encrypts everything between the two computers.

**Do not use the rental site or browse in the USR01 desktop during an attack run or a capture.** Your clicks are
recorded as USR01's normal traffic.

**In GNS3, leave the play, pause and stop buttons at the top alone.** They act on every machine at once: *stop* cuts
the power to the whole lab. Bring it back with `uv run afw lab start`.

## Direct access

Nothing to start and nothing to install on your computer except Tailscale. On the lab host, name the computers that
may connect by their Tailscale address (`tailscale status` lists them):

```bash
sudo bash lab/host/remote-access/install.sh --allow 100.x.y.z,100.x.y.w
```

The list is replaced each time, so give every computer that should keep access. `--remove` takes it all away; the
SSH tunnel keeps working.

What protects it:

- Each port listens on the Tailscale interface only, never on the local network or the internet.
- The kernel drops packets from every address that was not named, before any page sees them. Other computers on the
  same Tailscale network get no answer.
- The installer refuses a network range, `0.0.0.0` and any address outside Tailscale's own range.
- Each page keeps its own login. USR01's desktop has none, so the address list is its only protection.

- The desktop pages answer only their own page. Without this, any website open in the browser of a named computer
  could have connected to the desktop, because the address list sees the computer and not the website.

**OPNsense needs one setting, once.** It refuses a login that comes from an address it does not know (its HTTP referer
check). The firewall's owner adds the lab host's address, and nothing else changes: the check stays on for every other
address.

1. Open OPNsense in a way that already works: the tunnel, or Firefox on the DESK01 desktop at `https://10.77.50.1/`.
2. *System → Settings → Administration → Alternate Hostnames*: add `100.103.204.8`, then *Save* at the bottom.

`uv run afw lab provision-web-name 100.103.204.8` does the same over the serial console when the stored FW01 root
password is the current one; `--remove` takes it away. If nobody has the current password,
`uv run afw lab reset-fw-password` sets a new one. Do **not** tick *Disable HTTP_REFERER enforcement check*: that
turns the protection off for every address.

## SSH tunnel

Works for anyone with an account on the host. See `TEAM_HANDOFF.md` §11.1 for the one command.

## If a page does not open

| What you see | Likely cause | Check on the host |
|---|---|---|
| Nothing, then a time-out | your computer is not named, or its Tailscale is off | `systemctl show afw-remote-dashboard.socket -p IPAddressAllow` |
| Connection refused | the listener is not running | `systemctl status 'afw-remote-*.socket'` |
| A desktop page says it cannot connect | that VM is off, or GNS3 gave it a new port | `systemctl restart afw-novnc-usr01` (or `-desk01`) |
