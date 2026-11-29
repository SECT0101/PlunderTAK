# PlunderTAK – TAK for the Hak5 [Plunder Bug](https://hak5.org/products/plunder-bug)

<p align="center"><img src="docs/logo.png" width="260" alt="PlunderTAK: a pirate ladybug in a tactical helmet with night vision, a red bandana, an eye patch and a hook, holding a rugged phone with a TAK map and a Plunder Bug LAN tap, over a chest of loot"></p>

[![Buy Me a Coffee](https://img.shields.io/badge/Buy_me_a_coffee-support-FFDD00?logo=buymeacoffee&logoColor=black)](https://www.buymeacoffee.com/sect0101)

Connects the **Hak5 Plunder Bug** smart LAN tap to the **TAK** ecosystem (ATAK, WinTAK, iTAK, WebTAK, CloudTAK) over Cursor-on-Target. The Plunder Bug has no CPU, so PlunderTAK runs on the computer it is plugged into (Linux or Raspberry Pi, Windows, macOS, or a rooted Android phone), and works with Android and iPhone as the screen. It mutes the bug the way Hak5's scripts do, listens to the tapped wire, and raises TAK alerts for new devices, rogue DHCP servers, ARP spoofing, a moved switch port and a pulled cable.

**PlunderTAK is written in Python (standard library only) and runs on the host computer. It is community software and is not supported or guaranteed by Hak5.** See [Legal](#legal).

Also see [CoconutTAK](https://github.com/SECT0101/CoconutTAK) for the WiFi Coconut, [BunnyTAK](https://github.com/SECT0101/BunnyTAK) for the Bash Bunny, [SquirrelTAK](https://github.com/SECT0101/SquirrelTAK) for the Packet Squirrel, [TurtleTAK](https://github.com/SECT0101/TurtleTAK) for the LAN Turtle, [SharkTAKDisplay](https://github.com/SECT0101/SharkTAKDisplay) for the Shark Jack Display, [PineappleTAK](https://github.com/SECT0101/PineappleTAK-MK7) for the WiFi Pineapple and [PagerTAK](https://github.com/SECT0101/PagerTAK) for the WiFi Pineapple Pager. All projects: [tak5.org](https://tak5.org).

---

## On the TAK map

<p align="center"><img src="docs/atak-plunder.jpg" width="49%" alt="ATAK: PLUNDER-1 with gateway-MAC and new-device alert markers, and the alerts in GeoChat (demo data)"> <img src="docs/wintak-plunder.jpg" width="49%" alt="WinTAK: the same alert markers and the alerts in chat (demo data)"></p>

ATAK (left) and WinTAK (right): the gateway MAC change, new device and switch port alerts as markers and in GeoChat. Real ATAK and WinTAK with demo data.

## Web console

<p align="center"><img src="docs/web-status.jpg" width="49%" alt="PlunderTAK web console Status tab: the Plunder Bug muted, TAK connected, the tapped network and the switch port (demo data)"> <img src="docs/web-network.jpg" width="49%" alt="PlunderTAK web console Network tab: devices heard on the tap with DHCP host names, the switch port and a new device (demo data)"></p>

## Programs

| Program | Device | Version | Description |
|---|---|---|---|
| [PlunderTAK](PlunderTAK/) | Hak5 Plunder Bug on Linux / Raspberry Pi, Windows, macOS or rooted Android | 1.0.1 | Finds and mutes the bug (Hak5's way on each system) and checks it stays quiet; a sensor marker on TAK; passive alerts for new devices with their DHCP host names, rogue DHCP servers, ARP spoofing, the switch and port from LLDP / CDP, the bug unplugged and a quiet tap; watched devices; an optional active scan that unmutes only while it runs; GeoChat with chat commands; a site survey data package; location from this computer's GPS first; TAK setup like ATAK (connection package, certificates with their own passwords, or enrollment) with no openssl needed; and a web console on port 8484. |

## Repository layout

```
PlunderTAK/
├── plundertak.py      # the whole program: bug finder and mute, listener, alerts, TAK link, web console
├── ptcrypto.py        # .p12 reader and enrollment keys in pure Python (no openssl)
├── index.html         # the web console
├── static/            # Leaflet for the web map
├── PlunderTAK.cmd     # Windows: starts it as administrator
├── plundertak.sh      # Linux / Raspberry Pi / macOS / Termux: starts it with sudo
└── README.md          # setup, phones, features, alerts, every setting, files
docs/
├── logo.png           # the PlunderTAK logo
├── atak-plunder.jpg   # ATAK: alert markers and GeoChat (demo data)
├── wintak-plunder.jpg # WinTAK: the same alerts (demo data)
└── web-*.jpg          # web console screenshots: status, network, alerts, chat, settings, setup (demo data)
.github/
├── FUNDING.yml        # Buy Me a Coffee (Sponsor button)
└── workflows/         # shellcheck + Python syntax on every push; PlunderTAK-vX.Y.Z.zip attached to every release
```

Your settings, certificates and baselines live in `PlunderTAK/data/`, created on the first run, so updating PlunderTAK never touches them.

## Requirements

- A Hak5 Plunder Bug
- Python 3.8 or newer on the computer it plugs into
- Windows: [Npcap](https://npcap.com). Linux: `iptables`. macOS: nothing else. Rooted Android: Termux with `tsu`
- Administrator (Windows) or root (Linux / macOS / Android) rights, to mute the bug and listen
- A TAK Server, plus a client certificate for TLS (or enroll with a TAK username)
- Optional: nmap for active scans; a GPS (Windows location, gpsd or a serial NMEA GPS)

## Legal

Use PlunderTAK only on networks you own or are explicitly authorized to monitor. You are responsible for complying with all applicable laws and policies. This project is not affiliated with or endorsed by Hak5 or the TAK Product Center.

## License

[GPL-3.0](LICENSE). Leaflet is bundled under BSD-2-Clause; see [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).
