# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Windows users connecting to an organization’s GlobalProtect VPN who need to reach private hosts from clients such as Termius or DBeaver.

## Product Purpose

DodoProtect provides a Windows interface for signing in to a GlobalProtect portal, connecting to a gateway, and choosing how VPN routes are applied. Success means users can tell whether the VPN is connected and understand which traffic is routed before they connect.

## Positioning

Alongside the portal-provided routes and DNS mode, DodoProtect can route only a chosen intermediate server through the VPN while leaving Windows DNS and other portal routes unchanged.

## Operating Context

Users enter a portal and account details, complete browser-based SAML sign-in, and may choose a gateway returned by the portal. They can use a route-only mode for a selected server, configure an optional local SOCKS5 proxy for compatible applications, and inspect diagnostics when troubleshooting.

## Capabilities and Constraints

- Preserve the current VPN sign-in, gateway selection, routing modes, HIP report option, Windows Firewall access controls, SOCKS5 proxy, and diagnostics behavior during this UI rework.
- The main use case is access from Windows applications such as SSH and database clients; VPN route and DNS behavior must remain explicit.
- Support two simultaneous VPN sessions in separate windows with independent connection state, recovery, and disconnect controls. The second window routes one explicitly selected host and leaves Windows DNS and the first session's routes unchanged.
- Provide an optional control that asks the installed Cloudflare WARP client to disconnect itself; do not delete another product's WFP filters or bypass its managed policy.
- GlobalProtect protocol terms and implementation component names remain where required for compatibility.

## Brand Commitments

- Product name: DodoProtect.
- The user-provided reference image establishes a binding two-color palette: `#2EAAC5` and `#9FDBEB`. Supporting colors may be derived for legibility and state feedback.

## Evidence on Hand

- Existing Windows UI source: `apps/dodoprotect-ui/dist/index.html` and `apps/dodoprotect-ui/src-tauri`.
- User-provided color reference image in the conversation.
- No customer quotes, case studies, or performance claims are provided; do not invent any.

## Product Principles

- Make connection state and recovery steps clear.
- Show the scope of VPN routing before the user connects.
- Keep all existing connection and troubleshooting capabilities available.
- Use diagnostics to explain this app’s activity without implying it monitors unrelated Windows applications.
