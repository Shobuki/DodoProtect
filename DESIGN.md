---
name: DodoProtect
description: A compact Windows connection interface with one clear view of the route in use.
world: "peta-transit"
colors:
  primary: "#2EAAC5"
  sky: "#9FDBEB"
  ink: "#123A45"
  muted-ink: "#45646D"
  canvas: "#F1FAFC"
  surface: "#FFFFFF"
  border: "#AFCFD7"
  border-strong: "#6D959E"
  route-ink: "#126477"
  success: "#147D64"
  warning: "#8A4B00"
  error: "#B42318"
  focus: "#126477"
typography:
  headline:
    fontFamily: '"Public Sans", "Segoe UI", sans-serif'
    fontSize: "19px"
    fontWeight: 700
    lineHeight: 1.15
    letterSpacing: "-0.035em"
  title:
    fontFamily: '"Public Sans", "Segoe UI", sans-serif'
    fontSize: "19px"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.025em"
  body:
    fontFamily: '"Public Sans", "Segoe UI", sans-serif'
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.45
  label:
    fontFamily: '"Public Sans", "Segoe UI", sans-serif'
    fontSize: "12px"
    fontWeight: 650
    lineHeight: 1.45
  status:
    fontFamily: '"Public Sans", "Segoe UI", sans-serif'
    fontSize: "12px"
    fontWeight: 650
    lineHeight: 1.3
  field:
    fontFamily: '"Public Sans", "Segoe UI", sans-serif'
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.3
  button:
    fontFamily: '"Public Sans", "Segoe UI", sans-serif'
    fontSize: "12px"
    fontWeight: 700
    lineHeight: 1.45
  mono:
    fontFamily: 'ui-monospace, "Cascadia Mono", Consolas, monospace'
    fontSize: "11px"
    lineHeight: 1.5
    fontFeature: '"tnum"'
rounded:
  control: "6px"
  route: "7px"
  route-block: "8px"
  panel: "11px"
  pill: "999px"
components:
  button-primary:
    backgroundColor: "{colors.ink}"
    textColor: "{colors.surface}"
    typography: "{typography.button}"
    rounded: "{rounded.control}"
    padding: "7px 13px"
    height: "37px"
  button-primary-hover:
    backgroundColor: "#1D5867"
  button-primary-disabled:
    backgroundColor: "#5A7379"
    textColor: "{colors.surface}"
  button-secondary:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    typography: "{typography.button}"
    rounded: "{rounded.control}"
    padding: "7px 13px"
    height: "37px"
  button-secondary-hover:
    backgroundColor: "#E7F5F8"
  button-danger:
    backgroundColor: "#FCECEA"
    textColor: "#8C1D16"
    typography: "{typography.button}"
    rounded: "{rounded.control}"
    padding: "7px 13px"
    height: "37px"
  button-danger-hover:
    backgroundColor: "#F8DEDB"
  button-danger-disabled:
    backgroundColor: "#F5ECEB"
    textColor: "#6C5552"
  input:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    typography: "{typography.field}"
    rounded: "{rounded.control}"
    padding: "6px 9px"
    height: "33px"
  connection-panel:
    backgroundColor: "{colors.surface}"
    rounded: "{rounded.panel}"
    padding: "13px"
  route-strip:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.route}"
    padding: "9px 10px 8px"
  connection-status:
    backgroundColor: "#EFF9FC"
    textColor: "{colors.ink}"
    typography: "{typography.status}"
    rounded: "{rounded.pill}"
    padding: "6px 10px"
    height: "32px"
---

# Design System: DodoProtect

## Overview

**Creative North Star: “Peta Transit”**

DodoProtect presents VPN setup as a compact Windows work surface. The interface keeps connection state at the top, gathers portal and account details in one focused form, and makes the selected route legible before the user connects. Its structure follows the order of the task: identify the connection, choose gateway and route behavior, review the route, then connect or complete browser sign-in.

The visual signature is a thin, labeled transit line on a pale cyan ground. It uses only the source and destination the product knows, and changes its destination label to reflect portal-provided routes or the selected intermediate host. Public Sans, dark-teal ink, white raised work surfaces, visible focus, and restrained borders keep the compact controls readable. The palette and route treatment come from the selected Peta Transit direction; the surface avoids fictional network maps and stacks of unrelated settings cards.

**Key Characteristics:**
- Compact Windows app shell with a text connection status.
- One route strip that explains route and DNS scope before Connect.
- User-provided cyan palette, dark-teal labels, and Public Sans.
- Secondary access tools and diagnostics in named disclosure rows.

## Colors

The palette pairs the user-provided cyan and soft sky with dark-teal text, pale cyan canvas, white surfaces, and cool blue-gray dividers; separate feedback colors mark success, caution, and errors.

### Primary
- **Route Cyan** (`{colors.primary}`): marks the top edge of the app header and the active route line.

### Secondary
- **Soft Sky** (`{colors.sky}`): fills the header and route origin marker, with the light cyan ground supporting the connection surface.

### Neutral
- **Deep Teal Ink** (`{colors.ink}`): primary labels, body text, and primary action text contrast.
- **Muted Teal** (`{colors.muted-ink}`): helper copy and secondary explanations.
- **Pale Cyan Canvas** (`{colors.canvas}`): the window background around raised white content.
- **Raised White** (`{colors.surface}`): the connection panel, fields, and route strip.
- **Cool Divider** and **Strong Field Border** (`{colors.border}`, `{colors.border-strong}`): separate sections and outline inputs.
- **Route Ink** and **Focus Ink** (`{colors.route-ink}`, `{colors.focus}`): route marks, arrows, and keyboard focus.
- **Success**, **Warning**, and **Error** (`{colors.success}`, `{colors.warning}`, `{colors.error}`): distinguish connection outcomes and inline errors.

**The Route Accent Rule.** Reserve the user-provided cyan pair for the active route and its soft ground; keep dense text in dark teal for contrast.

## Typography

**Headline and Body Font:** Public Sans (with Segoe UI, sans-serif fallbacks)
**Technical Font:** UI monospace (`Cascadia Mono`, Consolas, monospace)

**Character:** Public Sans keeps the compact Windows interface humanist and direct. The technical stack gives addresses and diagnostic output a clearly separate, tabular reading rhythm.

Public Sans is self-hosted at `apps/dodoprotect-ui/dist/assets/fonts/public-sans-latin.woff2`; the bundled font license is `apps/dodoprotect-ui/dist/assets/fonts/PublicSans-OFL.txt`.

### Hierarchy
- **Headline** (700, 19px, 1.15): the DodoProtect title.
- **Title** (700, 19px, 1.25): the VPN connection section heading.
- **Subhead** (700, 14px, 1.35): routing and diagnostics subheads.
- **Body** (400, 14px, 1.45): default explanatory copy.
- **Field values** (400, 13px, 1.3): portal, account, and route inputs.
- **Labels and helper copy** (650/400, 12px): field labels, status text, and compact guidance.
- **Technical output** (11px, 1.5): diagnostic log; the intermediate host and diagnostic numerals use tabular figures.

**The Technical Numeral Rule.** Set addresses, ports, and diagnostic output in a monospace stack with tabular numerals so numeric strings scan steadily.

## Layout

The Windows window uses a centered content column capped at 760px. A compact header pairs the DodoProtect identity with a text status; the main area places the connection heading above one white form panel. Portal and account fields use two columns at ordinary widths, while route mode and gateway selection sit together above the route strip. The connection actions share one row at the end of the form.

The built HTML supports narrow window widths: identity fields stack below 420px, route fields become two columns at 480px, the header and actions adapt below 400px, and the header padding changes below 620px. At 760px and wider, the header aligns to the centered content column. The primary panel uses compact internal spacing; access tools and diagnostics follow below as full-width sections with disclosure rows.

## Elevation & Depth

Depth is restrained and mostly comes from tonal layering: the pale canvas sits behind white work surfaces, with thin blue-gray borders separating fields and sections. The main connection panel is the only raised surface and uses one soft teal-tinted shadow; route, callback, and gateway surfaces use light fills and borders instead of additional shadows. Access tools remain flat behind divider lines.

### Shadow Vocabulary
- **Connection panel** (`0 5px 16px rgba(18, 58, 69, 0.08)`): the single low shadow under the main connection form.

**The One Lift Rule.** Use the soft shadow for the primary connection panel; keep route details, prompts, and lower tool sections flat or border-defined.

## Shapes

The form language uses small, practical rounded corners: controls and buttons share a 6px radius, the route strip is slightly softer at 7px, the routing block uses 8px, and the main panel uses 11px. The connection status is a fully rounded pill. One-pixel borders define surfaces and fields; the header's cyan top rule and the route line provide the recurring linear geometry.

## Components

### Buttons
- **Character:** compact, high-contrast actions with text labels.
- **Shape:** softly rounded corners (6px).
- **Primary:** dark-teal fill with white text, 7px 13px padding, and a 37px minimum height.
- **Secondary:** white fill with a stronger outline; hover adds a pale cyan fill.
- **Disconnect:** pale red fill and dark red text; disabled state lowers emphasis.
- **Hover / Focus:** short color transitions; keyboard focus has a visible 3px outline with a 2px offset.

### Cards / Containers
- **Character:** one clear raised work surface, with flat supporting areas.
- **Corner Style:** gently rounded connection panel (11px); route strip (7px).
- **Background:** white on the pale cyan canvas; route and auth prompts may use a pale cyan fill.
- **Shadow Strategy:** only the connection panel uses the low shadow described in Elevation & Depth.
- **Border:** thin cool blue-gray around the panel and route strip.
- **Internal Padding:** compact 13px panel padding; route strip uses 9px 10px 8px.

### Inputs / Fields
- **Style:** white fields with a 1px stronger border, 6px radius, 6px 9px padding, and 33px minimum height.
- **Focus:** the border shifts to focus ink and receives a distinct 3px translucent outline.
- **Error / Disabled:** errors use the dedicated error color; disabled actions reduce contrast and retain readable text.

### Status
- **Style:** text status in a pale pill with a small state dot; the text remains visible in every connection state.
- **State:** success, warning, connecting, and error states use separate dot colors while status copy names the state.

### Disclosure Rows
- **Style:** flat rows separated by thin rules, with a right-side chevron and a minimum 42px summary target.
- **Behavior:** HIP reporting, Windows Firewall access, Cloudflare WARP status/disconnect, SOCKS5, and diagnostics remain available in named expandable sections; callback and gateway prompts remain visible when requested. Confirm before asking WARP to disconnect, and never remove WFP filters directly.

### Route Strip
- **Character:** the single signature component, translating the route choice into a compact transit line.
- **Structure:** a labeled Windows PC origin, thin arrow line, and the actual portal-route or intermediate-host destination.
- **State:** route-only mode highlights the entered host and says Windows DNS and other portal routes stay unchanged. Portal mode says Windows uses the portal's routes and DNS.
- **Motion:** the route marker travels only while connecting; reduced-motion preferences disable the animation.

## Do's and Don'ts

### Do:
- **Do** use the user-provided cyan for the active route and the soft sky color for its ground; keep interface labels dark teal.
- **Do** use Public Sans for interface text and tabular numerals for addresses, ports, and diagnostics.
- **Do** keep a visible text status beside the state dot and retain the visible focus treatment.
- **Do** place the route strip directly below route mode and explain route and DNS effects before Connect.
- **Do** give concurrent VPN sessions separate windows titled “VPN 1” and “VPN 2”; each window owns one status, log, retry loop, and Disconnect action. Keep VPN 2 in one-host mode so its routing and DNS scope stays explicit.
- **Do** keep Connect and Disconnect together at the end of the form, with secondary tools in named disclosure rows.

### Don't:
- **Don't** draw a fictional network map; show one route line with only the source and destination the product knows.
- **Don't** rely on color alone to communicate connection state.
- **Don't** split route choices into unrelated cards; the selected route and its scope belong in one route strip.
