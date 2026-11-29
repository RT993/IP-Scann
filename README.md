# IP-Scann

A network scanner for macOS and Linux with a terminal-style window. It finds the
live devices on your network and shows each one's IP, MAC address, vendor,
device type and ping time.

![The scanner window: a scan running, with Scan, Stop and Save CSV buttons](docs/screenshots/window.png)

## What it shows

| Column | What it is |
| --- | --- |
| IP | The device's address |
| MAC | Its hardware address, read from the system ARP table after the ping sweep |
| VENDOR | The maker, looked up from the MAC prefix in the IEEE list (`oui.csv`) |
| TYPE | A rough guess from the vendor, such as "router", "game console" or "Apple device". It can't tell a phone from a laptop from the same maker |
| PING | Round-trip time in milliseconds |

For your own computer, the MAC comes from its network interfaces, because the ARP table doesn't list it.

## Install

### Mac app

Download `IPScann.dmg`, open it, and drag **IPScann** onto **Applications**.
The app isn't code-signed, so the first time right-click it, choose **Open**, and
confirm.

### Run from source

Python 3 with tkinter, the window toolkit. Nothing extra is needed to run it: the
scanner uses only the standard library. It was tested with Python 3.14 on macOS.

```bash
git clone https://github.com/RT993/IP-Scann.git
cd IP-Scann
python3 ipscan_gui.py
```

## Using the window

- The box at the bottom starts on your network (for example `192.168.1.0/24`).
- **[ Scan ]** or Return starts a scan. **[ Stop ]** cancels it. **Esc** closes the window.
- **[ Save CSV ]** writes the last results to a file in your home folder.
- The app opens with a short radar animation. Click it to skip.

Type any of these targets:

| Target | Scans |
| --- | --- |
| `192.168.1.18` | one address |
| `192.168.1.10-19` | 192.168.1.10 to 192.168.1.19 |
| `192.168.1.10-192.168.1.19` | the same range, written in full |
| `192.168.1.0/24` | a network (254 usable hosts) |

Ranges and networks can't be larger than 4096 addresses. A `/20` network is
4094 addresses and takes over a minute.

## Command line

```bash
python3 ipscan.py 192.168.1.0/24
python3 ipscan.py 192.168.1.10-19 --timeout 2 --workers 32
```

Set `NO_COLOR=1` to turn colours off.

## Limits

- **Traffic per device isn't available.** A computer only sees the packets sent to it,
  so it can't measure what another device uses. Per-device traffic needs data from
  the router.
- **Device types and vendors are guesses.** The built-in list is the IEEE vendor file,
  and the type comes from the vendor name.
- **Random MAC addresses** (phones and laptops with privacy addresses) show as
  `private/random MAC`, since their vendor can't be known.
- **Copy and paste:** the output is drawn on a canvas, so text can't be selected.

## Build the Mac app

```bash
python3 -m pip install pyinstaller
python3 -m PyInstaller --noconfirm --windowed --name IPScann --icon icon/IPScann.icns \
  --add-data "oui.csv:." --add-data "terminal_watermark.png:." ipscan_gui.py
```

The app is written to `dist/IPScann.app`. To make the disk image:

```bash
mkdir -p dist/staging && cp -R dist/IPScann.app dist/staging/
ln -s /Applications dist/staging/Applications
hdiutil create -volname IPScann -srcfolder dist/staging -ov -format UDZO dist/IPScann.dmg
rm -rf dist/staging
```

## Tests

```bash
python3 -m pip install pytest
python3 -m pytest
```

## Project files

- `ipscan.py`: scanning, target parsing and the command line
- `ipscan_gui.py`: the terminal-style window
- `netinfo.py`: MAC, vendor, device type and ping details
- `splash.py`: the radar launch animation
- `oui.csv`: the IEEE vendor list
- `terminal_watermark.png`: the faded background of the terminal
- `icon/`: the app icon, built from the radar picture
- `test_ipscan.py`, `test_netinfo.py`: tests

## Changes

- Terminal window with Scan, Stop and Save CSV buttons
- Starts on your network, with a radar launch screen
- Ranges such as `192.168.1.10-19`, in addition to single addresses and networks
- MAC, vendor, device type and ping time for each device
- Full IEEE vendor list
- Light blue and dark blue colour scheme, with the radar as a faint background
- Mac app and `.dmg` with a radar icon
