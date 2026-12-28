<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/logo-dark.svg">
    <img alt="netpulse" src="docs/img/logo-light.svg" width="520">
  </picture>
</h1>

What is on my network, which program is using it, and is the internet up? A live
dashboard for your Linux machine, in one Rust binary.

![Usage per program, with the hosts each one talks to](docs/img/traffic.png)

| | |
|---|---|
| ![The network map](docs/img/network-real.png) **Network**: every device, closer means faster | ![Alarms](docs/img/alarms.png) **Alarms**: somebody poses as the router, two devices use one address |
| ![One device up close](docs/img/device.png) **One device**: what it is and which ports are open | ![Uptime and the speed test](docs/img/uptime.png) **Uptime**: every outage, where the way was broken, and a speed test |
| ![During an outage](docs/img/outage.png) **An outage**, while it happens | ![On a phone](docs/img/phone.png) **On a phone** |

<sub>Network: a real home network, with names and addresses replaced. The other pictures: pretend networks, with made-up history and traffic.</sub>

## Install

### Arch, CachyOS

    sudo pacman -S --needed rust make
    make
    sudo make install
    sudo systemctl enable --now netpulse

Then open http://127.0.0.1:8080/. To update: `make`, `sudo make install`,
`sudo systemctl restart netpulse`.

### Docker

    docker compose up -d

Then open http://127.0.0.1:8080/. To update: `docker compose up -d --build`.

To open it to other machines, put `NETPULSE_BIND=0.0.0.0:8080` and
`NETPULSE_PASSWORD=...` into a file named `.env`. The service and the container both
want port 8080: run one of them, or change `NETPULSE_BIND`.

### Only try it

    make
    sudo setcap cap_net_raw+ep target/release/netpulse
    ./target/release/netpulse --open

`netpulse scan` sweeps the network once and prints a table.

## Network

It finds devices with ARP on every interface with real hardware behind it, and keeps
watching. Name others, such as container bridges, with `--iface`. Only scan networks you
are responsible for.

| What | How often | Traffic |
|---|---|---|
| Full sweep | at start, every 5 minutes (`--scan-interval`), on request | up to 300 packets a second, about 3 seconds for a /24 |
| Known devices | every 30 seconds | one packet each |
| Listening | always | none |

- A device is offline after 3 minutes of silence.
- **Up close:** click a device. `identify` asks what it is, over mDNS, UPnP, NetBIOS, SNMP,
  HTTP, TLS and SSH. `check ports` tries about 200 common TCP ports in a few seconds,
  `all ports` every one in about half a minute, or 5 minutes if a firewall stays silent.
  Nothing is asked until you click.
- **IPv6:** `--ipv6` also shows the IPv6 addresses. Some devices, such as Windows, appear only
  after this machine has had contact with them.
- It raises an alarm when two devices use one address and when somebody poses as the
  router. A second DHCP server goes unnoticed.
- In networks larger than a /20, sweeps cover the /24 around this machine, the gateway and
  every device seen before.
- For a network where this machine has no gateway, such as a VLAN you only watch, name its
  router with `--gateway IP`, so that somebody posing as it raises an alert.
- Without the right to send ARP (`make install` grants it) the kernel does the asking:
  slower, and without reply times.

## Programs

Every program with what it has received and sent, added up over today, 7 days, 30 days and
all time, and the hosts it talks to. Hosts are kept for 90 days, totals for good.

- It keeps sizes, addresses and host names, never what is inside a packet.
- **Owner and country** come from a public list of networks (iptoasn.com, about once a
  week) that is searched on this machine. The country is where the network is registered,
  not where the server stands. `--no-geo` turns it off.
- For an address without a known name it asks your DNS server.
- Traffic through a VPN counts for the program that sent it. Containers appear under their
  own name.
- Flags need a colour emoji font (`noto-fonts-emoji` on Arch). Without one you see the code.
- Seeing the programs of other users takes far-reaching rights. Only the service and the
  container get them, and use them for connections, program names and the names of Docker
  containers. `netpulse.service` and `compose.yaml` mark the lines to delete if you would
  rather not. `--no-programs` turns it off.

## Uptime

Every second it pings 1.1.1.1 (Cloudflare), 8.8.8.8 (Google), the router and the
provider's first router after it. Choose other addresses with `--ping IP`, which can be
repeated. That splits the way into three stretches, which have the same names everywhere:

| Stretch | What it is |
|---|---|
| this PC → router | the cable or Wi-Fi in the house, and the router |
| router → provider | the modem and the provider's line |
| provider → internet | the rest, up to 1.1.1.1 |

- An outage begins when no address answers three times in a row, and lasts from the
  first missing answer to the next one that arrives. A shorter gap counts as lost
  pings and not as an outage.
- During an outage it tries less often the longer it lasts, up to every 5 seconds. The
  recorded length is right to within about a tenth.
- A late answer still counts: a clogged connection is slow, not down. Over 100 ms is slow.
- The first stretch whose far end does not answer is the broken one. If the provider's
  router is not known, it only says "past the router".
- Time in which netpulse was not running or the machine slept counts neither way.
- A speed test that fills the connection can cost pings, so those alone are no outage. If
  nothing at all moves any more, the test stops and it is one.
- On a network that blocks pings it opens TCP connections to port 443 instead.

**The hops.** netpulse finds the routers on the way as traceroute does: a ping may pass only
so many of them, and the one where that number runs out reports it. It looks at the start,
every 5 minutes, and when the provider falls silent, another router answers or an outage
ends. "show all hops" lists them.

- Routers answer such pings when they have time. A slow or lossy hop means nothing if the
  hops after it are fine, so a stretch counts as slow or lossy only if all later hops show it.
- A hop that never answers is shown as "no answer" and is no fault.
- Through a VPN you see the hops after its far end, and not the provider.
- Names come from your DNS server, and only while you look.

All pings together are 8 small packets and about 330 bytes a second, or 29 MB a day. While
the page is open, every further hop is pinged every 5 seconds: about 20 bytes a second each.

Details of outages are kept for 90 days; older ones stay in the all-time figures.

## Speed test

| Test | What it does | Takes | Data |
|---|---|---|---|
| packet loss | 600 pings and 600 small UDP packets to the internet, 600 pings to the router | 7 s | under 1 MB |
| small files | 20 downloads and 20 uploads of 100 kB, one after the other | up to 10 s | 4 MB |
| speed | download, then upload, as fast as the connection goes, with loss and jitter meanwhile | 18 s | about 1.2 GB on a fast one |
| everything | all of these | 35 s | the same |

The packets to the internet go to the first `--ping` address, as pings and as DNS
questions over UDP. Some networks throttle pings, which looks like loss that
is not there; the page then shows the UDP figures and says so.

Files and speed use Cloudflare's speed test, which answers from the data centre nearest
to you. netpulse contacts it only when you start a test. Another server that offers the
same `/__down?bytes=N` and `/__up` can take its place with `--speedtest-url URL`.

## Opening it to other machines

It listens on this machine only. The safest way in from elsewhere is a tunnel:

    ssh -L 8080:127.0.0.1:8080 user@server

To serve the network directly, give it a password:

    netpulse --bind 0.0.0.0:8080 --password-file /etc/netpulse/password

Without a password file it makes one up and prints it. The connection is plain
HTTP, so the password can be read on the way; put a TLS reverse proxy in front if
that matters, and add its name with `--allow-host NAME`. `netpulse.service` shows how to
set this up for the service.

## Good to know

- ARP does not cross routers, so other subnets and VLANs stay invisible unless this
  machine is attached to them.
- Phones often use a different, made-up MAC address on each network, and some change
  it now and then; they then count as new.
- Rates and reply times are in memory and start over with the program. Everything else is
  kept in `/var/lib/netpulse` (service) or
  `~/.local/state/netpulse`.
- `/healthz` answers `ok` without a password, for uptime checks.

## Development

`make check` runs the formatter, the linter and the tests. The page is in `src/web`,
without a build step. To try it without a real network, use `fakelan`, a pretend LAN with
a pretend internet: start it, then run

    sudo netpulse -i fakelan0 --gateway 10.77.0.1 --ping 198.18.0.1 \
      --speedtest-url http://198.18.0.2 --bind 127.0.0.1:8090 --state-dir /tmp/netpulse-test
