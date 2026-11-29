# IP-Scann
A simple IP scanner with a terminal-style interface.

## Usage

Window (tkinter, standard library):

```bash
python3 ipscan_gui.py
```

Type a host or network at the prompt, press Return. Esc closes the window.

Command line:

```bash
python3 ipscan.py 192.168.1.0/24
python3 ipscan.py 10.0.0.5 --timeout 2 --workers 32
```

Pings each host in the address or network and prints the ones that reply,
with their reverse-DNS name when one exists. Networks are limited to 4096
hosts. Uses only the Python standard library and the system `ping` command.

Set `NO_COLOR=1` to turn off colour output.

## Tests

```bash
python3 -m pip install pytest
python3 -m pytest
```
