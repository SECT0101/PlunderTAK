# PlunderTAK

<p align="center"><img src="../docs/logo.png" width="260" alt="PlunderTAK: a pirate ladybug in a tactical helmet with night vision, a red bandana, an eye patch and a hook, holding a rugged phone with a TAK map and a Plunder Bug LAN tap, over a chest of loot"></p>

The Hak5 Plunder Bug on TAK. The Plunder Bug is a pocket LAN tap with no CPU of its own, so PlunderTAK runs on the computer it is plugged into (Linux or Raspberry Pi, Windows, macOS). It finds the bug, mutes it the way Hak5's own scripts do, listens to the tapped wire and reports what it hears to your TAK Server.

Use it only on networks you own or are authorized to monitor. Community software, not supported by Hak5.

## What it does

| Feature | How |
|---|---|
| Finds the bug | The network adapter whose MAC starts `00:13:37` (the Plunder Bug's ASIX AX88772C), checked every 5 seconds. |
| Mutes it (quiet) | Linux: `iptables OUTPUT -o <bug> -j DROP` like Hak5's `plunderbug.sh`, plus NetworkManager / dhcpcd told to leave the adapter alone. Windows: IPv4, IPv6 and the two LLTD protocols unbound from the adapter like Hak5's `plunderbug.ps1`. macOS: `networksetup -setv4off / -setv6off` like `plunderbug.sh`. The bug stays muted after PlunderTAK stops unless `UNMUTE_ON_EXIT` is 1. |
| Checks it stays quiet | Any frame this computer sends through the bug while muted raises **Computer not quiet on the tap**. |
| Sensor on TAK | A marker (sensor `a-f-G-E-S` by default, or facility, team member in a team color, or custom) every `SA_INTERVAL` seconds, with the bug, tap, network, switch port and location in its remarks. |
| New devices | Every MAC heard on the wire. A new network is learned for `BASELINE_LEARN` seconds; after that a device that is not in the baseline raises **New device**, with its IP and DHCP host name. |
| DHCP host names | From DHCP requests (option 12 / 81), with the DHCP vendor class (`MSFT 5.0`, `android-dhcp-14`, `udhcp` ...). |
| Rogue DHCP | The first DHCP server heard (or `DHCP_KNOWN`) is the real one. An offer or ack from any other server is **CRITICAL Rogue DHCP server**. A rogue server never changes the subnet or gateway PlunderTAK uses. |
| ARP spoofing | **CRITICAL Gateway MAC changed**, **CRITICAL Duplicate gateway MAC** (one MAC claiming the gateway and another IP), **IP address conflict**, and **ARP flood**. |
| Switch and port | LLDP and CDP: switch name, port, VLAN, management IP. **Switch port changed** when the bug is moved, even across a restart. |
| Link lost | **Plunder Bug unplugged / back**, and **No traffic on the tap** after `LINK_QUIET` seconds. |
| Watched devices | Tick **Watch** on a device (camera, NVR, door controller) to get **CRITICAL Device missing** when it is silent for `MISSING_AFTER` seconds. |
| Active scan (optional) | Off by default. With `ACTIVE_SCAN` 1: the bug is unmuted, the computer gets an address by DHCP, hosts are found with nmap (or an ARP sweep without nmap, optional open ports with `SCAN_PORTS`), then the bug is muted again. From the web console, the `scan` chat command, or every `SCAN_INTERVAL` minutes. |
| Alerts | A marker near PlunderTAK (yellow warning, red critical), a chat line like `[PLUNDER-1] CRITICAL Rogue DHCP server 192.168.50.99 - ...`, the console window and the web console. Per-type on/off, levels, quiet hours, one callsign instead of everyone. Queued while TAK is down. |
| Privacy | `ID_MAC` show / partial / hide for MAC addresses sent to TAK. Local files keep the full ones. |
| GeoChat | Send and receive in the web console. Others can direct-message PlunderTAK: `status`, `where`, `alerts`, `scan`, `help`. |
| Site survey | Device list, switch port, DHCP servers and alerts as a TAK data package with a survey marker. |
| Location | This computer's GPS first: Windows location (the CF-33's built-in GPS feeds it), Android location on a rooted phone, gpsd, or a serial NMEA GPS. Then your ATAK (`MY_ATAK`), a saved site, manual, or the public IP. |
| Web console | `http://<computer>:8484` on every interface, password protected. Offline map tiles kept in the data folder. |

## Screenshots

Web console, with demo data.

| Status | Network |
|---|---|
| <img src="../docs/web-status.jpg" width="420" alt="Status tab: the Plunder Bug muted, TAK connected, the tapped network and the marker remarks (demo data)"> | <img src="../docs/web-network.jpg" width="420" alt="Network tab: the switch port, DHCP servers and the devices heard on the tap (demo data)"> |
| **Alerts** | **Chat** |
| <img src="../docs/web-alerts.jpg" width="420" alt="Alerts tab: alert settings and a rogue DHCP server, ARP spoofing and a new device (demo data)"> | <img src="../docs/web-chat.jpg" width="420" alt="Chat tab: the same alerts as GeoChat lines (demo data)"> |
| **Settings** | **Setup** |
| <img src="../docs/web-settings.jpg" width="420" alt="Settings tab: the TAK Server and identity settings (demo data)"> | <img src="../docs/web-setup.jpg" width="420" alt="Setup tab: TAK connection, location, web console and marker type (demo data)"> |

## Setup

1. Install Python 3.8 or newer. Windows: also install [Npcap](https://npcap.com) (keep "WinPcap API-compatible Mode" ticked). Linux: `iptables`. macOS: nothing else. Phones: see [With a phone](#with-a-phone).
2. Unzip the release zip (`PlunderTAK-vX.Y.Z.zip`) anywhere and plug the Plunder Bug into this computer, with the network you are tapping on its two RJ45 ports.
3. Start it:
   - Windows: double-click `PlunderTAK.cmd` (it asks for administrator rights).
   - Linux / Raspberry Pi / macOS: `./plundertak.sh` (it uses sudo).
4. The window shows the web console's first password (also in `data/web-password.txt`). Open `http://localhost:8484`, sign in and change it in Setup.
5. Setup > TAK Server connection: a connection package (.zip), the client certificate and truststore with their passwords, or enrollment with your TAK username. No openssl needed.
6. Stop with Ctrl+C. The bug stays muted. `--unmute` gives it its network back until PlunderTAK starts again.

## Command line

```
plundertak.py            run PlunderTAK
plundertak.py --find     show the Plunder Bug adapter and whether it is muted
plundertak.py --mute     mute the bug and exit
plundertak.py --unmute   give the bug its network back (until the next start) and exit
plundertak.py --version
```

## With a phone

The Plunder Bug plugs into a laptop, a Raspberry Pi or a phone. Pick the way that fits:

| Way | Phones | What runs PlunderTAK |
|---|---|---|
| [Phone as the screen](#phone-as-the-screen) | Android and iPhone | a laptop or Pi with the bug plugged in |
| [Pocket Pi](#pocket-pi) | Android and iPhone | a Raspberry Pi Zero 2 W in your pocket, on the phone's hotspot, started over SSH |
| [Rooted Android](#rooted-android-termux) | Android (rooted) | the phone itself, in Termux, with the bug on its USB-C port |

An iPhone cannot run PlunderTAK itself: iOS gives apps no raw network access and no access to USB network adapters. It works as the screen, and iTAK gets every alert through your TAK Server.

### Phone as the screen

1. Run PlunderTAK on a laptop or Pi as in [Setup](#setup).
2. Put the phone on the same network (or the laptop on the phone's hotspot).
3. Open `http://<computer name or IP>:8484` in the phone's browser. The web console fits a phone screen.
4. ATAK or iTAK on the phone shows the PlunderTAK marker, the alert markers and the alert chat lines through your TAK Server.

Windows asks once to allow Python through the firewall: allow it, or the phone cannot reach port 8484.

### Pocket Pi

A Raspberry Pi Zero 2 W, the Plunder Bug and a power bank fit in a pouch. The Pi joins the phone's hotspot, so the phone is both its screen and its internet for TAK.

You need: a Raspberry Pi Zero 2 W, a microSD card, a micro-USB OTG to USB-C adapter (or cable) for the bug, and a power bank. The bug goes on the Pi's **USB** port (the inner one); the power bank on **PWR IN**.

1. Turn on the phone's hotspot and note its name and password.
2. On a computer, write **Raspberry Pi OS Lite** to the microSD card with Raspberry Pi Imager. In its settings: hostname `plundertak`, your user name and password, SSH on, and Wi-Fi = the phone's hotspot.
3. Start the Pi. From the computer (or an SSH app on the phone):

   ```
   ssh <user>@plundertak.local
   ```

   ```
   sudo apt update
   ```

   ```
   sudo apt install -y python3 iptables unzip
   ```

   ```
   wget https://github.com/SECT0101/PlunderTAK/releases/download/v1.0.1/PlunderTAK-v1.0.1.zip
   ```

   ```
   unzip PlunderTAK-v1.0.1.zip
   ```

   ```
   cd PlunderTAK
   ```

   ```
   ./plundertak.sh
   ```

4. Open `http://plundertak.local:8484` on the phone. If the phone does not find that name, use the Pi's IP from the hotspot's list of connected devices.
5. Location: set **My ATAK callsign** in Setup to your phone's callsign, so PlunderTAK uses the phone's position from TAK.

**Keep it running after SSH closes.** Start PlunderTAK inside `tmux`, so it keeps running when the phone's SSH app disconnects:

```
sudo apt install -y tmux
```

```
tmux new -s plundertak
```

```
cd ~/PlunderTAK
```

```
./plundertak.sh
```

Leave it running with Ctrl+B, then D. Later, from a new SSH session, see it again with `tmux attach -t plundertak`, and stop it with Ctrl+C.

### Rooted Android (Termux)

On a **rooted** Android phone (Magisk), PlunderTAK runs in Termux with the Plunder Bug on the phone's USB-C port. Root is needed to listen to the tapped wire and to keep the bug quiet; without root, Android gives apps neither.

1. Install [Termux](https://f-droid.org/packages/com.termux/) from F-Droid (the Play Store version is outdated).
2. In Termux:

   ```
   pkg install -y python tsu wget unzip
   ```

   ```
   wget https://github.com/SECT0101/PlunderTAK/releases/download/v1.0.1/PlunderTAK-v1.0.1.zip
   ```

   ```
   unzip PlunderTAK-v1.0.1.zip
   ```

   ```
   cd PlunderTAK
   ```

   ```
   termux-wake-lock
   ```

   ```
   ./plundertak.sh
   ```

   Magisk asks to give Termux root: allow it. `termux-wake-lock` keeps Android from pausing PlunderTAK when the screen is off.
3. Plug in the Plunder Bug, then open `http://localhost:8484` in the phone's browser.
4. Location: **Android location** (Auto picks it) reads the phone's own position while ATAK or a map app is using the GPS. Or set **My ATAK callsign**.

Good to know on Android:

- Android tries to get an address on any USB network adapter. PlunderTAK blocks everything the phone would send through the bug with a `tc` drop filter as well as iptables. If the phone's kernel has no `tc` drop action, the log says so, and **Computer not quiet on the tap** tells you if Android sent anything.
- An active scan unmutes the bug and lets Android's own DHCP give it an address, then mutes it again.
- Keep Termux running in the background (its notification stays). Battery use goes up while the bug is plugged in.

## Files

Everything PlunderTAK saves is in `data/` next to it, so updating PlunderTAK never touches it.

| File | What |
|---|---|
| `data/plundertak.cfg` | every setting, `KEY: value` (change them in the web console's Settings tab) |
| `data/certs/` | TAK certificates and connection packages (never share) |
| `data/baselines/` | known devices, one file per network |
| `data/devices.json` | device labels and watched devices |
| `data/sites.txt` | saved sites: `name\|lat\|lon` |
| `data/loot/` | site survey packages |
| `data/logs/plundertak.log` | the log (also in the web console) |

## Settings

All of these are in the web console's Settings tab.

**TAK Server**

| Setting | Default | What it does |
|---|---|---|
| `TAK_HOST` | `takserver.example.com` | TAK Server name or IP |
| `TAK_PROTO` | `tls` | tls (8089, client cert) / tcp (8087/8088) / udp (send only) |
| `TAK_PORT` | `8089` |  |
| `TAK_VERIFY_HOST` | `0` | 1 = check the server name against its certificate |
| `CLIENT_PASSWORD` | `atakatak` | client certificate (.p12) password - TAK default atakatak |
| `CA_PASSWORD` | `atakatak` | truststore / CA (.p12) password - can differ from the client one |
| `API_PORT` | `8443` | TAK Server API port (data packages) |
| `ENROLL_PORT` | `8446` | TAK Server enrollment port |
| `CERT_WARN_DAYS` | `30` | warn this many days before the client certificate expires |

**Identity**

| Setting | Default | What it does |
|---|---|---|
| `CALLSIGN` | `PLUNDER-1` | name on the TAK map |
| `UID` | (blank) | blank = made once from this computer |
| `TEAM` | `Cyan` | team color |
| `ROLE` | `Team Member` | team role |
| `COT_TYPE` | `a-f-G-E-S` | a-f-G-E-S sensor / a-f-G-I facility / a-f-G-U-C team member (team color) / custom |
| `SA_INTERVAL` | `30` | seconds between position/status reports |

**Location**

| Setting | Default | What it does |
|---|---|---|
| `LOC_MODE` | `auto` | primary source: auto / gps / atak / site / manual / ip (then the rest, in that order) |
| `GPS_SOURCE` | `auto` | auto / windows (Windows location) / android (rooted phone) / gpsd / serial / off |
| `GPS_DEVICE` | `auto` | serial GPS: auto / COM3 / /dev/ttyACM0 / /dev/cu.usbmodem1101 |
| `GPS_BAUD` | `9600` | serial GPS speed |
| `GPS_MAX_AGE` | `30` | seconds a GPS fix stays usable |
| `MY_ATAK` | (blank) | your ATAK callsign, for "anchor to my ATAK" |
| `ANCHOR_MAX_AGE` | `1800` | seconds your ATAK position stays usable |
| `SITE` | (blank) | saved site name used for the location |
| `MANUAL_LAT` | (blank) | manual latitude |
| `MANUAL_LON` | (blank) | manual longitude |
| `IPGEO` | `1` | 1 = rough location from the public IP as a last resort |
| `IPGEO_URL` | `https://ipinfo.io/json` | IP location service |

**Plunder Bug**

| Setting | Default | What it does |
|---|---|---|
| `BUG_IFACE` | `auto` | auto = the network adapter whose MAC starts with BUG_MAC_PREFIX |
| `BUG_MAC_PREFIX` | `00:13:37` | first half of the Plunder Bug's MAC |
| `MUTE` | `1` | 1 = quiet: this computer never sends on the tapped wire (Hak5 mute) |
| `UNMUTE_ON_EXIT` | `0` | 1 = give the bug its network back when PlunderTAK stops |

**Network watch (the tapped wire)**

| Setting | Default | What it does |
|---|---|---|
| `WATCH` | `1` | 1 = listen to the tapped wire |
| `WATCH_SUBNET` | (blank) | blank = learned from DHCP / ARP, or e.g. 192.168.1.0/24 |
| `GATEWAY` | (blank) | blank = learned from DHCP (router option), or the gateway's IP |
| `AUTO_BASELINE` | `1` | 1 = devices seen in the first BASELINE_LEARN seconds of a new network are its baseline |
| `BASELINE_LEARN` | `300` | seconds a new network is learned before new-device alerts start |
| `NEW_DEVICE_DELAY` | `20` | seconds to wait for an IP / host name before a new-device alert |
| `ARP_WATCH` | `1` | gateway MAC changes, one MAC claiming the gateway and other IPs, ARP floods |
| `ARP_FLOOD` | `50` | ARP replies from one MAC in 10 seconds that count as a flood |
| `DHCP_WATCH` | `1` | rogue DHCP server (offers from a server that is not the known one) |
| `DHCP_KNOWN` | (blank) | comma list of allowed DHCP server IPs (blank = learn the first) |
| `SWITCH_WATCH` | `1` | switch name and port from LLDP / CDP; alert when it changes |
| `LINK_WATCH` | `1` | bug unplugged / back, and no traffic on the tap for LINK_QUIET seconds |
| `LINK_QUIET` | `120` | seconds with no frames on the tap before "No traffic on the tap" |
| `MISSING_AFTER` | `1800` | seconds a watched device can be silent before "Device missing" |
| `UPLINK_WATCH` | `1` | TAK link lost for longer than UPLINK_GRACE |
| `UPLINK_GRACE` | `120` | seconds the TAK link can be down before the alert |

**Active scan (unmutes the bug while it runs)**

| Setting | Default | What it does |
|---|---|---|
| `ACTIVE_SCAN` | `0` | 1 = allow active scans (web console, "scan" chat command, SCAN_INTERVAL) |
| `SCAN_INTERVAL` | `0` | minutes between automatic scans, 0 = only when asked |
| `SCAN_PORTS` | `0` | 0 = find hosts only; a number = nmap top ports per host (e.g. 100) |
| `SCAN_RATE` | `50` | nmap --max-rate |
| `SCAN_WAIT_IP` | `30` | seconds to wait for an address on the bug after unmuting |

**Alerts**

| Setting | Default | What it does |
|---|---|---|
| `ALERTS_ON` | `new_device,missing,arp,dhcp,switch,link,mute,uplink,cert` | alert types that are raised |
| `ALERT_MARKER` | `1` | 1 = alert markers on the map |
| `MARKER_MIN_LEVEL` | `warning` | info / warning / critical - lowest level that gets a map marker |
| `ALERT_CHAT` | `1` | 1 = alert lines in chat |
| `CHAT_MIN_LEVEL` | `info` | lowest level that goes to chat |
| `QUIET_HOURS` | (blank) | e.g. 22-06: no chat lines then (still logged + marked) |
| `QUIET_CRITICAL` | `1` | 1 = critical alerts still go out in quiet hours |
| `ALERT_TO` | (blank) | blank = everyone, or a callsign for a direct chat instead |
| `ALERT_STALE_HOURS` | `12` | hours an alert marker stays on the map |

**Privacy**

| Setting | Default | What it does |
|---|---|---|
| `ID_MAC` | `show` | MAC addresses in TAK chat, markers and survey: show / partial / hide |

**Map**

| Setting | Default | What it does |
|---|---|---|
| `MAP_SOURCE` | `usgs_topo` | usgs_topo / usgs_imagery / usgs_hybrid / osm (osm: live only, never bulk-saved) |
| `TILE_CACHE_MB` | `500` | map tile cache limit |
| `TILE_MAX_DOWNLOAD` | `20000` | most tiles one "Save this area" may fetch |

**Console**

| Setting | Default | What it does |
|---|---|---|
| `CHAT_COMMANDS` | `1` | answer "status", "where", "alerts", "scan", "help" sent to this callsign |
| `CHAT_COMMANDS_FROM` | (blank) | blank = anyone, or a comma list of callsigns allowed to use chat commands |
| `WEB` | `1` | 1 = web console on |
| `WEB_PORT` | `8484` | web console port |
| `WEB_BIND` | `0.0.0.0` | every interface, so it is reachable by hostname or IP |
| `WEB_TLS` | `0` | 1 = https for the web console (needs openssl once to make its certificate) |
| `WEB_PASS_HASH` | (blank) | web console password (set in Setup; never shown) |

## Good to know

- The Plunder Bug mirrors the traffic between its two RJ45 ports. PlunderTAK hears devices on that link and those that broadcast (ARP, DHCP, LLDP, CDP). Tap between a switch and the router or an uplink to hear the most.
- Unmanaged switches send no LLDP or CDP, so the switch port stays empty there.
- Windows: Location must be on in Settings > Privacy & security > Location, with "Let desktop apps access your location" on, for the GPS to be used. Windows Firewall asks once to allow Python for the web console.
- Linux: a DHCP client using raw sockets can still send through a muted bug. PlunderTAK tells NetworkManager and dhcpcd to leave the bug alone and raises **Computer not quiet on the tap** if anything slips through.

## Credits

The bug is muted the same way as Hak5's own Plunder Bug scripts (`plunderbug.sh` and `plunderbug.ps1`). The web map uses [Leaflet](https://leafletjs.com) (BSD-2-Clause), bundled in `static/`. USGS map tiles are from The National Map.
