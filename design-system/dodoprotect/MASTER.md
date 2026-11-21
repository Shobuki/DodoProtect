# DodoProtect — design system

Source: UI/UX Pro Max search (Minimalism & Swiss Style) refined to the user's binding color reference and the Windows VPN workflow.

## Product-wide rules

- Keep a conventional Windows desktop app shell and recognizable form controls. Use clear labels, explicit state text, keyboard-visible focus, and compact work-ready density.
- Make connection state, next action, route scope, and recovery guidance visible before secondary tools.
- Keep sign-in, gateway selection, portal routes/DNS mode, route-only-host mode, HIP, firewall controls, SOCKS5, and diagnostics accessible.
- Describe exactly what each routing mode changes. Do not imply that SOCKS5 isolates Windows traffic or that host routing represents an invented network topology.
- Use restrained Swiss-style alignment and hierarchy as a craft reference. The user's chosen visual direction supplies the final world-specific type, density, and signature treatment.

## Color tokens

The first two colors are pinned to the user-provided reference. Keep them present across the shell and interaction states, not only as a tiny accent.

| Role | Value | Use |
|---|---|---|
| Primary cyan | `#2EAAC5` | Active navigation, selected route, key emphasis |
| Light cyan | `#9FDBEB` | Tinted shell regions, selected surfaces, focus backdrop |
| Ink | `#123A45` | Body and heading text; passes contrast on light surfaces |
| Surface | `#F1FAFC` | Main canvas |
| Surface raised | `#FFFFFF` | Input and raised work areas |
| Border | `#B7D8E0` | Controls and separators |
| Primary action | `#123A45` | High-contrast action background with white text |
| Success | `#147D64` | Connected state, always paired with label and icon |
| Warning | `#9A5700` | Degraded state or policy caveat, always paired with label and icon |
| Error | `#B42318` | Failure, always paired with label and recovery text |

Do not use white text on `#2EAAC5`; use `#123A45` text on cyan surfaces. Keep normal text contrast at least 4.5:1 and interactive boundaries at least 3:1.

## Typography and spacing

- Prefer a humanist sans suitable for Windows system UI; use a distinct mono face only for IP addresses, ports, and log excerpts.
- Use tabular numerals for addresses, ports, times, and diagnostic data.
- Establish a compact desktop scale: 12px metadata, 14px controls/body, 16px section headings, 22–26px page title.
- Follow a 4/8px spacing rhythm. Keep form labels above or consistently aligned with their controls.
- Body copy stays short and measured; longer explanations use progressive disclosure without hiding route scope or safety-critical behavior.

## Interaction and state

- Keep native-feeling buttons, selects, checkboxes, and text inputs with visible focus and disabled states.
- Every asynchronous state has readable text: connecting, browser sign-in, gateway selection, connected, disconnected, and error/recovery.
- Communicate status with text and icon as well as color. Errors name a useful next step.
- Respect reduced motion. Keep hover feedback brief and do not shift neighboring layout.
