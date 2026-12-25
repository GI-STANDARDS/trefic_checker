# DocterVPN Window

A Windows desktop firewall app (WinForms, .NET 8) that installs
[Windows Filtering Platform (WFP)](https://learn.microsoft.com/windows/win32/fwp/windows-filtering-platform-start-page)
rules to control which applications and hosts can reach the network —
per-app allow/deny rules, port/protocol rules, panic switch, and an
access log. Compatible with Anjeel/DocterVPN-style filter JSON files.

> **Requires Administrator rights** to install firewall rules. The app
> will prompt for elevation (UAC) when you connect.

## Features

- **Dashboard** — connect/disconnect, panic switch (block ALL traffic),
  interface-profile enforcement, import/export/reset filters
- **Filters** — view and edit the compiled allow/deny rule set
- **Apps** — map Android package names to Windows executables
- **Log** — CSV access log of allowed/blocked connections
- **Filter Test** — simulate a connection (app, protocol, port, remote,
  interface) and see which rule matches
- **Settings** — brand name, default policy, logging, auto-start on logon

## Build

Requires the .NET 8 SDK.

```bash
dotnet build -c Release
```

Output: `bin/Release/net8.0-windows/DocterVPN_Window.exe`

## Data & privacy

All user data lives outside the repo in `%LOCALAPPDATA%`-style app data
(`settings.json`, `user_filters.json`, `access_log.csv`). Nothing is
sent anywhere — the firewall rules are local WFP objects only.

## License

MIT
