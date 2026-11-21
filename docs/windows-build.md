# Experimental Windows build

Windows support is under development. The source tree builds `gpauth` and a small Windows desktop preview for MSVC, and the OpenConnect-backed `gpclient` plus broker core for MinGW/UCRT64. This is not yet a complete desktop client release.

## Current scope

Each desktop preview session writes a newline-delimited JSON diagnostic log to %LOCALAPPDATA%\DodoProtect\logs. The UI shows the active log path and has an Open diagnostics folder button. It records UI actions and status changes, authentication and gateway handoff, gpclient/gpservice output, VPN and network-script outcomes, firewall-rule actions, and per-request SOCKS5 destinations, results, and byte counts. It does not capture packet contents or observe arbitrary connections from other Windows applications. Passwords, tokens, callback values, and one-time localhost sign-in URLs are redacted; the file can still contain usernames, device details, IP addresses, and hostnames, so review it before sharing.

- `gpauth.exe` builds for MSVC. The Windows connection preview opens SAML sign-in in the default browser and requires the user to copy the complete `globalprotectcallback://` URL into the callback field. It does not register this URL scheme; the installed GlobalProtect app keeps ownership so DodoProtect cannot override its callback handler. Embedded authentication UI is not implemented.
- `dodoprotect-ui.exe` is a desktop preview. It asks for elevation, starts the sibling `gpservice.exe` broker on demand, then starts `gpclient.exe` to authenticate with the portal and submit the VPN request to the broker. After portal sign-in, the UI either displays the gateways returned by the portal for manual selection or automatically tries them in portal priority order. The manual selection is passed back to `gpclient` without a terminal prompt. It opens the SAML login URL in the default browser, accepts the callback URL, shows connection output, and requests a graceful disconnect. It marks the tunnel ready only after OpenConnect reports the connected callback. If the Windows network script exits with an error, the UI shows `Connected with network setup warning`; inspect the output before relying on internal route or DNS reachability. A separate opt-in checkbox sends a generated HIP report when the gateway requests it. The report includes account/domain and device/network identity, plus Windows Defender and firewall status when available. Other Windows posture categories, including BitLocker and patch-management state, are not collected. It also offers an optional loopback SOCKS5 listener for TCP connections routed by Windows through that VPN session's Wintun adapter. It requires the Microsoft Edge WebView2 Runtime; if it is missing, the preview shows an install link instead of failing silently. Install the Evergreen Runtime from [Microsoft's WebView2 download page](https://developer.microsoft.com/microsoft-edge/webview2/). The full portal-management interface is not included in this preview.
- If `gpclient.exe` exits unexpectedly or the app-managed `gpservice.exe` stops during a tunnel, DodoProtect keeps reconnecting until the user disconnects or closes the app. Retry delays grow from 3 seconds to a 60-second maximum. Windows socket error 10013 does not stop retries, although a Windows network filter can continue blocking every attempt until its rule changes. Browser-based SAML sign-in may need to be completed again. Connection settings and the password remain only in zeroized app memory during the session and retry loop; Disconnect or app exit clears them.
- The Windows preview also has an optional `Route only to an intermediate server` mode. It keeps the existing full portal route/DNS mode as the default. The new mode configures the Wintun interface and adds only a `/32` route for the entered IPv4 host; it leaves Windows DNS and portal-provided routes unchanged. Termius can keep using its existing SSH local forwards through that host. Enter the intermediate server's IPv4 address; `10.37.34.180` is only a placeholder example, not a configured default.
- `gpclient.exe` targets MinGW GNU because the vendored OpenConnect build uses MinGW and Wintun. A normal tunnel requires an elevated terminal and changes Windows tunnel routes and DNS according to the portal configuration. Internal non-tunnel gateway sessions are supported; Windows captures and revalidates the physical interfaces, routes, and resolvers before and during the session.
- The open-source `gpgui-helper` builds for MSVC, but it is only the GUI download dialog. `gpservice --windows-brokered` provides an on-demand local named-pipe credential broker; it requires an elevated process and accepts clients only from the same Windows user SID and logon session. The preview UI manages this broker process, but there is no Service Control Manager installer/host. GUI update, custom HIP scripts, and script-tun remain disabled on Windows. The complete macOS/Linux desktop interface is kept in a separate private repository and is not included in this checkout.
- The desktop preview can expose SOCKS5 at `127.0.0.1:1080` after the VPN connects. It binds only to loopback, accepts TCP CONNECT requests only when the best Windows route uses this session's Wintun interface, and pins outbound sockets to that interface. It rejects destinations that would otherwise leave through another adapter. The listener stops when you disconnect or close the preview. It is an app-configurable access point, not strict process isolation: routes and DNS supplied by the portal still apply to Windows, and another app can use those same system routes.

## Build prerequisites

1. Install Rust 1.91 or newer and Visual Studio Build Tools with the MSVC C++ workload and Windows SDK.
2. Install [MSYS2](https://www.msys2.org/) and open its UCRT64 terminal. Install the compiler/build tools and libraries:

   ```sh
   pacman -S --needed base-devel autoconf automake libtool patch pkgconf curl unzip \
     mingw-w64-ucrt-x86_64-toolchain \
     mingw-w64-ucrt-x86_64-pkgconf \
     mingw-w64-ucrt-x86_64-gnutls \
     mingw-w64-ucrt-x86_64-libxml2 \
     mingw-w64-ucrt-x86_64-lz4 \
     mingw-w64-ucrt-x86_64-zlib \
     mingw-w64-ucrt-x86_64-p11-kit \
     mingw-w64-ucrt-x86_64-nettle \
     mingw-w64-ucrt-x86_64-gmp
   ```

   The MSYS tools `autoconf`, `automake`, `libtool`, `patch`, `make`, `curl`, and `unzip` are used by the vendored OpenConnect build. The Windows network script is based on OpenConnect vpnc-scripts commit `6cdb2fe2d75be324564fe27ff85a5e1bb17a66b0`, with local Windows route-cleanup and DNS-suffix updates, and is packaged with its GPL-2.0-or-later license; builds do not fetch a moving script branch.

3. In PowerShell, run the build script from the repository root:

   ```powershell
   .\scripts\build-windows.ps1
   ```

Use `-Msys2Root` if MSYS2 is installed somewhere other than `C:\msys64`, or `-Configuration debug` for a faster development build.

The script builds `dodoprotect-ui`, `gpauth`, and `gpgui-helper` for `x86_64-pc-windows-msvc`, and `gpclient` plus broker core `gpservice` for `x86_64-pc-windows-gnu`. It stages the preview executables, pinned OpenConnect script/driver assets, transitive UCRT64 runtime DLLs, a Windows run guide, and core license texts in `target\windows-dev`. The downloader helper is build-verified but not included because GUI updates are unavailable on Windows. The script also creates a configuration-specific ZIP at `target\dodoprotect-windows-x86_64-debug.zip` or `target\dodoprotect-windows-x86_64-release.zip`. The package does not install or register `gpservice` with Windows Service Control Manager.

To use the desktop preview, extract the ZIP, double-click `dodoprotect-ui.exe`, and approve the administrator prompt. Enter the portal and username; the preview opens SAML login in the default browser. After sign-in, copy the complete `globalprotectcallback://` URL from the browser address bar and paste it into DodoProtect. If the browser asks to open GlobalProtect, copy the URL first and choose Cancel. The callback link stays assigned to the installed GlobalProtect app. Select the HIP checkbox only if your VPN administrator requires a device report; it sends account/domain and device/network identity plus detected Defender/firewall status when requested by the gateway. The password is passed to `gpclient` only when its output requests it, so SAML-first portals can complete browser sign-in before password-based prompts. After the VPN connects, Start SOCKS5 proxy opens `127.0.0.1:1080`; configure an application that supports SOCKS5 to use that endpoint. The listener accepts only destinations already routed through this VPN's Wintun interface. Hostnames are resolved with the Windows resolver. The CLI remains available for manual terminal use.

## Broker core

The preview starts `gpservice.exe --windows-brokered` after the user presses Connect. It creates the local pipe `\\.\pipe\dodoprotect-gpservice-credential-v1`; `gpclient.exe` receives a length-prefixed `SessionCredential` frame, keeps the pipe open to lease that credential, and submits the VPN connection request to the broker WebSocket. The broker accepts clients only from the same Windows user SID and logon session, rejects remote pipe clients, and exits after one minute idle when no VPN or credential sessions remain. It is launched on demand and is not registered with Windows Service Control Manager. For diagnostics, it can also be started manually from an elevated PowerShell session with `gpservice.exe --windows-brokered`.

The preview connects these broker pieces into its VPN flow. The private `gpgui` source is unavailable in this checkout, so this remains a small preview rather than the full DodoProtect desktop client.

## Network behavior

The current Windows tunnel path is a system tunnel using OpenConnect's Wintun support. It installs the routes and DNS servers supplied by the portal, including IPv6 split-include and split-exclude routes, and sets the portal's connection-specific DNS suffix on the VPN interface. Split-tunnel portals route only their configured networks, while a portal that sends a default route can send general Windows traffic through the VPN. Split-DNS namespace policy is not configured on Windows yet. Internal non-tunnel gateway sessions use the captured physical network and do not configure a Wintun interface. Windows route and resolver inspection uses the built-in PowerShell `NetTCPIP` and `DnsClient` cmdlets, and resolver probes are scoped to the selected physical interface.

The preview's optional SOCKS5 listener lets you configure individual applications to submit TCP connections to `127.0.0.1:1080`. It forwards only when the destination's current best route is this session's Wintun interface, and it binds the outgoing socket to that interface. This avoids proxy fallback over a physical adapter, but does not change the system tunnel into per-process routing: other Windows applications still follow the portal's route and DNS configuration.

If OpenConnect reports that the tunnel connected but the UI shows `Connected with network setup warning`, the VPN transport is up while at least one `route` or `netsh` command from the Windows network script failed. Inspect the script's command output before using internal hosts or relying on VPN DNS. The preview captures the script's stdout and stderr so the failing command is visible. Older OpenConnect builds could also print `Failed to spawn script` after a script had already started and returned an error; the Windows launcher patch reports that text only when process creation actually fails. Redact internal addresses, DNS suffixes, and hostnames before sharing diagnostic output.

DBeaver and Termius can connect to database and SSH hosts reachable through the VPN routes. Use the normal hostname/address and port directly. DBeaver also supports a per-connection SOCKS proxy: configure `127.0.0.1` and port `1080` in that connection's Proxy network handler, with authentication disabled; see [DBeaver proxy configuration](https://dbeaver.com/docs/dbeaver/Proxy-configuration/). Other apps can use the listener if they support SOCKS5. The proxy rejects destinations whose current Windows route is not this VPN's Wintun interface. For example, check a database route with `Get-NetRoute -AddressFamily IPv4` and check port reachability with `Test-NetConnection db.example.com -Port 5432`. Replace the example hostname and port with the values supplied by your network administrator. Press `Ctrl+C` in the elevated terminal to disconnect and let OpenConnect restore the tunnel configuration.

