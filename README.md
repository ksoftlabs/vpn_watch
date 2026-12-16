# VPN Watch

Shows a see-through, click-through warning on every screen when your VPN is off.
Works on Windows and macOS.

> **Vibe coded with AI.** This project was written with the help of Claude, an AI
> assistant. Read the code before you rely on it.

This is a personal project, shared as is. Feel free to copy and modify it. I may
not respond to issues or add features.

## Install

Needs Python 3.11 or newer. Run these in the project folder.

Windows (PowerShell):

```powershell
py -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python vpn_watch.py
```

macOS:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python vpn_watch.py
```

## Options

- `--list` shows your network adapters and which one carries your traffic
- `--demo` always shows the warning, to preview it
- Settings are in `config.toml`. Restart the app after changing them.

If the warning shows while your VPN is on, run `--list`. On Windows, add a word
from your VPN adapter's description to `windows_vpn_words`.

## Start at login

**Windows:** press Win+R, enter `shell:startup`, and create a shortcut there to:

```text
"C:\path\to\vpn-watch\.venv\Scripts\pythonw.exe" "C:\path\to\vpn-watch\vpn_watch.py"
```

**macOS:** save this as `~/Library/LaunchAgents/local.vpn-watch.plist`, with your
own paths. Keep the project out of Desktop, Documents and Downloads, because
macOS can block login items from reading those folders.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>local.vpn-watch</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/you/vpn-watch/.venv/bin/python</string>
    <string>/Users/you/vpn-watch/vpn_watch.py</string>
  </array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
```

## Limits

- It warns you. It does not block traffic, so keep your VPN's kill switch on.
- It only checks IPv4.
- It recognises any VPN that carries your internet traffic, not one specific VPN.
- Split tunnelling and proxy-style VPNs may be reported wrongly.

## Disclaimer

This software is provided "as is", without warranty of any kind. Use it at your
own risk.

VPN Watch is a reminder, not a security tool. It can miss a dropped VPN, show the
wrong status or stop running without telling you, and some traffic may leave
unprotected before a warning appears. Do not rely on it for your privacy, safety
or anonymity.

The author is not responsible for any data exposure, loss or damage that results
from using it. See the `LICENSE` file for the full terms.