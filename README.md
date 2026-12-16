# DodoProtect

DodoProtect is an independent client for GlobalProtect VPN portals, built on the OpenConnect transport library. This repository contains the `gpclient` CLI, broker components, and an experimental Windows UI. The complete macOS/Linux desktop interface is not included.

> **Disclaimer**: DodoProtect is an independent third-party client for GlobalProtect VPN networks. It is not affiliated with or endorsed by Palo Alto Networks, Inc.


> **Inspired by** [gp-saml-gui](https://github.com/dlenski/gp-saml-gui)

## Table of Contents

- [Features](#features)
- [Usage](#usage)
  - [Command-Line Interface](#command-line-interface)
  - [Graphical User Interface](#graphical-user-interface)
- [Installation](#installation)
- [Building from Source](#building-from-source)
- [Experimental Windows Build](docs/windows-build.md)
- [Troubleshooting](#troubleshooting)
- [NetworkManager Integration](#networkmanager-integration)
- [Licensing](#licensing)

## Features

- **Multi-Platform** – macOS (Apple silicon), Linux, FreeBSD, OpenBSD, and an experimental Windows CLI and desktop preview
- **Dual Interfaces** – Fast terminal CLI (`gpclient`) and desktop GUI (**DodoProtect**)
- **Flexible Routing** – Full System VPN tunnel or local SOCKS5 proxy mode on supported platforms
- **Modern Authentication** – SAML / SSO, MFA, FIDO2 (YubiKey), client certificates, and external browser login
- **Automated HIP Reports** – Built-in HIP report generation or custom scripts
- **Multi-Portal & Direct Gateway** – Manage multiple saved portals or connect directly to a gateway
- **Desktop Integration** – Theme-aware system tray icon, auto-connect on launch, and reconnect on wake

## Usage

### Command-Line Interface

The open-source `gpclient` CLI handles authentication, connection lifecycle, and HIP generation:

```bash
# Connect to a portal server
sudo gpclient connect <portal>

# Connect using browser authentication (SSO / SAML)
sudo gpclient connect <portal> --browser

# Connect directly to a gateway server
sudo gpclient connect <gateway> --as-gateway

# Connect with automatic HIP report generation
sudo gpclient connect <portal> --hip

# Headless / remote server authentication (prints auth URL to open in any browser)
sudo gpclient connect <portal> --browser manual

# Disconnect
sudo gpclient disconnect
```

Run `gpclient --help` or `gpclient <command> --help` to view all available commands and options.

#### Saved profiles on Linux and Alpine

The Linux CLI can save multiple portal profiles and reuse each profile's portal cookie cache. The password is not saved. Add and connect profiles using the same user context; on Alpine, use `sudo` consistently because VPN route setup requires elevated privileges:

```bash
# Add a profile; gateway selection prompts after portal sign-in
sudo gpclient profile add work vpn.example.com --username alice

# Connect; choose a saved profile if the name is omitted
sudo gpclient profile connect work
sudo gpclient profile connect

# Use a fixed gateway or portal priority instead of prompting
sudo gpclient profile add work-id vpn.example.com --username alice --gateway gateway.example.com
sudo gpclient profile add work-auto vpn.example.com --username alice --auto-gateway

# List or remove profiles
sudo gpclient profile list
sudo gpclient profile remove work
```

Profile data is stored under the current user's configuration directory with private file permissions. Each profile has a separate cached authentication cookie; it may avoid browser sign-in while the portal session remains valid. The cookie is sensitive session data, not a password. `profile connect` uses manual browser sign-in, suitable for headless Alpine systems. The default gateway setting asks you to choose from the gateways returned by the portal each time; `--gateway` pins a gateway and `--auto-gateway` tries the portal's priority order.

Add `--hip` when creating a profile only if the VPN administrator or portal requires a device posture report.

### Graphical User Interface

The complete macOS/Linux desktop interface is not included in this repository. The experimental Windows UI build and usage instructions are in [the Windows build guide](docs/windows-build.md).

## Installation

This is a fresh DodoProtect repository and does not have published binary releases or distribution package repositories yet. For the experimental Windows UI, follow [the Windows build guide](docs/windows-build.md). For other systems, use the source build instructions below.

## Building from Source

For the experimental Windows CLI and desktop preview and its current limitations, see [Experimental Windows Build](docs/windows-build.md).

### Prerequisites (Linux)

- [Rust](https://www.rust-lang.org/tools/install) 1.91 or later
- Build tools: `make`, `pkg-config`, `autoconf`, `automake`, `libtool`, `gettext`
- Libraries: `gmp`, `gnutls`, `nettle`, `libxml2`, `zlib`, `lz4`, `p11-kit`, `libsecret`, and `webkit2gtk-4.1` (or GTK 4 for Native Shell)
- Polkit (`pkexec`) for privileged tunnel setup

*(For FreeBSD and OpenBSD instructions, see [Building from Source on FreeBSD and OpenBSD](docs/bsd-source-build.md)).*

### Build Steps

```bash
git clone https://github.com/Shobuki/DodoProtect.git
cd DodoProtect
make build
sudo make install
```

**Build Options:**

- `BUILD_WEBVIEW_AUTH=0` – Build `gpauth` without embedded browser authentication (uses external browser or manual mode).
- `BUILD_GUI_HELPER=0` – Skip building the helper UI.

## Troubleshooting

- **Headless / Remote Login**: When running without a desktop display or over SSH, use `--browser manual`. Open the printed URL in any browser and paste the callback URL back into the terminal.
- **Diagnostics**: If you encounter issues, run `gpclient diagnostics` or follow the [diagnostics guide](docs/diagnostics.md) when opening an issue.

## NetworkManager Integration

- [WMP/GlobalProtect-SAML-NetworkManager](https://github.com/WMP/GlobalProtect-SAML-NetworkManager) – NetworkManager VPN plugin with SAML/SSO support for GNOME and KDE Plasma
- [jdpipe/networkmanager-gpclient](https://github.com/jdpipe/networkmanager-gpclient) – NetworkManager VPN plugin that uses `gpclient`

## Licensing

- **CLI (`gpclient`)**: Free and open source (GPL-3.0).
- **Windows desktop preview**: Free and open source under GPL-3.0. The full desktop interface is not included in this repository.

### Open Source Components

| Component | Type | License |
|-----------|------|---------|
| [gpapi](./crates/gpapi) | Crate | [MIT](./crates/gpapi/LICENSE) |
| [openconnect](./crates/openconnect) | Rust wrapper crate | [MIT](./crates/openconnect/LICENSE) |
| [upstream OpenConnect](./crates/openconnect/deps/openconnect) | C library | [LGPL-2.1](./crates/openconnect/deps/openconnect/COPYING.LGPL) |
| [common](./crates/common) | Crate | [MIT](./crates/common/LICENSE) |
| [browser-launcher](./crates/browser-launcher) | Crate | [MIT](./crates/browser-launcher/LICENSE) |
| [auth](./crates/auth) | Crate | [GPL-3.0](./crates/auth/LICENSE) |
| [gpservice](./apps/gpservice) | Application | [GPL-3.0](./apps/gpservice/LICENSE) |
| [gpclient](./apps/gpclient) | Application | [GPL-3.0](./apps/gpclient/LICENSE) |
| [gpauth](./apps/gpauth) | Application | [GPL-3.0](./apps/gpauth/LICENSE) |
| [gpgui-helper](./apps/gpgui-helper) | Application | [GPL-3.0](./apps/gpgui-helper/LICENSE) |
