# Changelog

PlunderTAK versions (the program in `PlunderTAK/`). Newest first.

## 1.0.0
- First release for the Hak5 Plunder Bug, as a Python 3 program (standard library only) for the computer the bug plugs into: Linux / Raspberry Pi, Windows and macOS.
- Finds the bug by its MAC (`00:13:37`) and mutes it the way Hak5's `plunderbug.sh` / `plunderbug.ps1` do (iptables on Linux, adapter bindings on Windows, networksetup on macOS). Raises an alert if this computer sends anything through the bug while it is muted.
- Listens with a raw socket on Linux, libpcap on macOS and Npcap on Windows, without extra Python modules.
- Sensor on TAK: a position and status marker every 30 s, GeoChat send and receive, chat commands `status`, `where`, `alerts`, `scan` and `help`.
- Passive alerts: new device (with IP, DHCP host name and vendor class), rogue DHCP server, gateway MAC changed, duplicate gateway MAC, IP address conflict, ARP flood, switch port changed (LLDP / CDP), Plunder Bug unplugged / back, no traffic on the tap, watched device missing / back.
- Optional active scan: unmutes the bug, gets an address by DHCP, finds hosts with nmap or an ARP sweep (optional open ports), then mutes it again.
- Alerts go to a TAK marker, a chat line (`[CS] CRITICAL|WARNING|INFO title - detail`), the console window and the web console, with per-type settings, levels, quiet hours and one-callsign delivery. Everything is queued while TAK is unreachable.
- `ID_MAC` privacy switch (show / partial / hide) for MAC addresses sent to TAK.
- Location from this computer's GPS first (Windows location, gpsd or a serial NMEA GPS), then your ATAK, a saved site, a manual position or the public IP.
- Connecting to TAK works like ATAK, in three ways: a connection package; the client certificate and truststore, each with its own password; or enrollment with a TAK username and password. No openssl needed. Client certificate expiry shown, with an alert 30 days before.
- Site survey data package with the device list, switch port, DHCP servers and alerts.
- Web console on port 8484 on every interface: status, map with offline tiles, chat, alerts, devices, settings and setup.
