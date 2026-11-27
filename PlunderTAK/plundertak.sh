#!/bin/bash
# PlunderTAK for Linux, Raspberry Pi and macOS.
# Starts plundertak.py as root, which it needs to mute the Plunder Bug and listen to the tapped wire.
# Usage: ./plundertak.sh            run PlunderTAK (web console on port 8484)
#        ./plundertak.sh --find     show the Plunder Bug adapter
#        ./plundertak.sh --unmute   give the bug its network back and exit
cd "$(dirname "$0")" || exit 1
PY=$(command -v python3 || true)
if [ -z "$PY" ]; then
    echo "Python 3 is not installed. Linux: sudo apt install python3   macOS: xcode-select --install"
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    exec sudo "$PY" -u plundertak.py "$@"
fi
exec "$PY" -u plundertak.py "$@"
