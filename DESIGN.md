---
version: 2.0
name: Kachd-Obsidian-Craft
description: >
  A precision-crafted obsidian dark communication and creator platform fusing Linear's
  surface-ladder discipline and hairline lighting, Raycast's tight spatial geometry and
  keycap/command chrome, and Superhuman's editorial typographic compression and speed-first
  clarity. Built around a 5-step cool-obsidian surface ladder (#08090B -> #0C0D10 ->
  #111216 -> #16181D -> #1E2028), hairline white-alpha borders (7% / 12% / 16%), ONE locked
  chromatic brand accent (Kachd Indigo #5E6AD2 with crisp white ink) paired with high-contrast
  inverse white CTAs (#F7F8F8 / #090A0D), Space Grotesk negative-tracked display typography,
  Inter UI text (calt/kern/liga/ss03 + tabular numerals), and SF Mono / JetBrains Mono
  metadata. Applies identically across iOS, macOS, Android, Windows, Linux, and Web.

colors:
  # 5-Step Obsidian Surface Ladder (Never pure #000000; elevation comes from surface lift, not drop shadows)
  canvas-deep: "#08090B"        # Desktop icon rail (56px), command scrim, sunken code wells, mobile tab bar
  canvas: "#0C0D10"             # Context sidebar (248px), mobile root canvas, window chrome backdrop
  surface-1: "#111216"          # Primary active workspace (message stream, home feed, directory canvas)
  surface-2: "#16181D"          # Cards, composer box, poll containers, sign-in monolith, modals/sheets
  surface-3: "#1E2028"          # Active nav rows, hovered rows, secondary buttons, focused input fill, keycap top
  surface-4: "#262934"          # Pressed controls, active segmented pills, hovered surface-3

  # Hairline Borders (One cool-white alpha family — never thick opaque grey boxes)
  hairline: "rgba(255, 255, 255, 0.07)"
  hairline-solid: "#1E2027"
  hairline-top: "rgba(255, 255, 255, 0.12)"     # Top-edge specular catchlight on elevated cards & modals
  hairline-strong: "rgba(255, 255, 255, 0.16)"
  hairline-strong-solid: "#2D303B"

  # Single Locked Brand Accent (Kachd Indigo — WCAG AA 4.8:1 with white ink)
  primary: "#5E6AD2"
  primary-hover: "#7480E8"
  primary-pressed: "#4B56BA"
  primary-tint: "rgba(94, 106, 210, 0.14)"      # Own-message subtle tint, active indicator wash, voted poll bar
  primary-tint-strong: "rgba(94, 106, 210, 0.24)"
  primary-ring: "rgba(94, 106, 210, 0.45)"      # 2px keyboard focus ring
  on-primary: "#FFFFFF"

  # High-Contrast Inverse Action (Raycast primary CTA — max ONE solid white CTA per viewport)
  action-inverse: "#F7F8F8"
  action-inverse-hover: "#FFFFFF"
  action-inverse-pressed: "#E2E4E9"
  on-action-inverse: "#090A0D"

  # Text Hierarchy (Cool crisp ink ladder — WCAG AA+ across every surface)
  ink: "#F4F5F7"                # Headlines, message bodies, author names, primary labels
  ink-secondary: "#A6ABB8"      # Channel names, previews, descriptions, tab labels
  ink-muted: "#6B7080"          # Timestamps, # prefixes, section eyebrows, placeholders, meta
  ink-disabled: "#454957"       # Disabled controls, inactive icons

  # Functional Status (Strictly semantic — NEVER decorative or used as a second CTA hue)
  status-online: "#3DD68C"      # Presence online dot & live LiveKit voice indicator ONLY
  status-online-tint: "rgba(61, 214, 140, 0.14)"
  status-encrypted: "#7C88EC"   # OpenMLS E2EE lock badge & Private DM banner ONLY (tonally locked to primary)
  status-encrypted-tint: "rgba(124, 136, 236, 0.12)"
  status-warning: "#F5B841"
  status-warning-tint: "rgba(245, 184, 65, 0.12)"
  status-danger: "#EF6461"
  status-danger-tint: "rgba(239, 100, 97, 0.12)"

typography:
  display-xl:
    fontFamily: "Space Grotesk"
    fontSize: "56px"
    fontWeight: 600
    lineHeight: 1.02
    letterSpacing: "-0.035em"
  display-lg:
    fontFamily: "Space Grotesk"
    fontSize: "32px"
    fontWeight: 600
    lineHeight: 1.08
    letterSpacing: "-0.03em"
  headline:
    fontFamily: "Space Grotesk"
    fontSize: "22px"
    fontWeight: 600
    lineHeight: 1.18
    letterSpacing: "-0.02em"
  title:
    fontFamily: "Space Grotesk"
    fontSize: "17px"
    fontWeight: 600
    lineHeight: 1.25
    letterSpacing: "-0.015em"
  section-title:
    fontFamily: "Inter"
    fontSize: "15px"
    fontWeight: 600
    lineHeight: 1.35
    letterSpacing: "-0.01em"
  body:
    fontFamily: "Inter"
    fontSize: "14px"            # 14px on desktop, 15px on mobile touch
    fontWeight: 400
    lineHeight: 1.50
    letterSpacing: "-0.005em"
    fontFeature: '"calt", "kern", "liga", "ss03"'
  body-strong:
    fontFamily: "Inter"
    fontSize: "14px"
    fontWeight: 500
    lineHeight: 1.45
    letterSpacing: "-0.005em"
    fontFeature: '"calt", "kern", "liga", "ss03"'
  body-sm:
    fontFamily: "Inter"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.45
    letterSpacing: "0"
    fontFeature: '"calt", "kern", "liga", "ss03"'
  button:
    fontFamily: "Inter"
    fontSize: "13px"
    fontWeight: 500
    lineHeight: 1.20
    letterSpacing: "0"
  eyebrow:
    fontFamily: "Inter"
    fontSize: "11px"
    fontWeight: 600
    lineHeight: 1.20
    letterSpacing: "0.08em"
    textTransform: uppercase
  caption:
    fontFamily: "Inter"
    fontSize: "12px"
    fontWeight: 400
    lineHeight: 1.35
    letterSpacing: "0"
  mono:
    fontFamily: "SF Mono, JetBrains Mono, ui-monospace, Menlo, monospace"
    fontSize: "12px"
    fontWeight: 400
    lineHeight: 1.40
    letterSpacing: "0"
    fontVariantNumeric: "tabular-nums"
  mono-xs:
    fontFamily: "SF Mono, JetBrains Mono, ui-monospace, Menlo, monospace"
    fontSize: "11px"
    fontWeight: 500
    lineHeight: 1.20
    letterSpacing: "0.02em"
    fontVariantNumeric: "tabular-nums"

# Tight Architectural Shape Scale (Raycast x Linear — continuous squircle corners where supported)
rounded:
  xs: "4px"         # Keycaps (⌘K), micro badges, inline status chips, active left bar
  sm: "6px"         # Sidebar rows, channel rows, reaction chips, compact icon buttons
  md: "8px"         # Standard buttons, text inputs, search bars, community squircle icons
  lg: "12px"        # Cards, poll containers, message composer shell, sign-in monolith, settings groups
  xl: "16px"        # Modals, sheets, command palette overlay, marketing product frames
  pill: "9999px"    # User avatars, presence dots, unread count pips, live voice return pill

spacing:
  xxs: "2px"
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "24px"
  xxl: "32px"
  section: "64px"

components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.on-primary}"
    typography: "{typography.button}"
    rounded: "{rounded.md}"
    padding: "8px 14px"
    height: "34px"
  button-primary-hover:
    backgroundColor: "{colors.primary-hover}"
    textColor: "{colors.on-primary}"
    rounded: "{rounded.md}"
  button-primary-pressed:
    backgroundColor: "{colors.primary-pressed}"
    textColor: "{colors.on-primary}"
    rounded: "{rounded.md}"
  button-inverse:
    backgroundColor: "{colors.action-inverse}"
    textColor: "{colors.on-action-inverse}"
    typography: "{typography.button}"
    rounded: "{rounded.md}"
    padding: "9px 16px"
    height: "38px"
  button-secondary:
    backgroundColor: "{colors.surface-3}"
    textColor: "{colors.ink}"
    border: "1px solid {colors.hairline}"
    typography: "{typography.button}"
    rounded: "{rounded.md}"
    padding: "8px 14px"
    height: "34px"
  button-ghost:
    backgroundColor: "transparent"
    textColor: "{colors.ink-secondary}"
    typography: "{typography.button}"
    rounded: "{rounded.sm}"
    padding: "6px 10px"
    height: "30px"
  button-danger:
    backgroundColor: "{colors.status-danger-tint}"
    textColor: "{colors.status-danger}"
    border: "1px solid rgba(239, 100, 97, 0.28)"
    typography: "{typography.button}"
    rounded: "{rounded.md}"
    padding: "8px 14px"
    height: "34px"
  text-input:
    backgroundColor: "{colors.canvas}"
    textColor: "{colors.ink}"
    border: "1px solid {colors.hairline}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "9px 12px"
    height: "38px"
  text-input-focused:
    backgroundColor: "{colors.surface-2}"
    textColor: "{colors.ink}"
    border: "1px solid {colors.primary}"
    ring: "2px {colors.primary-ring}"
    rounded: "{rounded.md}"
  sidebar-row:
    backgroundColor: "transparent"
    textColor: "{colors.ink-secondary}"
    typography: "{typography.body-sm}"
    rounded: "{rounded.sm}"
    padding: "6px 10px"
    height: "32px"
  sidebar-row-active:
    backgroundColor: "{colors.surface-3}"
    textColor: "{colors.ink}"
    indicatorLeft: "2px solid {colors.primary}"
    typography: "{typography.body-strong}"
    rounded: "{rounded.sm}"
    padding: "6px 10px"
    height: "32px"
  keycap:
    backgroundColor: "{colors.surface-3}"
    textColor: "{colors.ink-secondary}"
    border: "1px solid {colors.hairline-top}"
    typography: "{typography.mono-xs}"
    rounded: "{rounded.xs}"
    padding: "2px 5px"
    height: "20px"
  monolith-card:
    backgroundColor: "{colors.surface-2}"
    textColor: "{colors.ink}"
    border: "1px solid {colors.hairline}"
    topHighlight: "1px inset {colors.hairline-top}"
    rounded: "{rounded.lg}"
    padding: "20px"
  composer-shell:
    backgroundColor: "{colors.surface-2}"
    border: "1px solid {colors.hairline-strong}"
    rounded: "{rounded.lg}"
    padding: "8px 10px"
  poll-card:
    backgroundColor: "{colors.surface-2}"
    border: "1px solid {colors.hairline}"
    topHighlight: "1px inset {colors.hairline-top}"
    rounded: "{rounded.lg}"
    padding: "14px 16px"
  encryption-badge:
    backgroundColor: "{colors.status-encrypted-tint}"
    textColor: "{colors.status-encrypted}"
    border: "1px solid rgba(124, 136, 236, 0.24)"
    typography: "{typography.mono-xs}"
    rounded: "{rounded.xs}"
    padding: "3px 7px"
  unread-pill:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.on-primary}"
    typography: "{typography.mono-xs}"
    rounded: "{rounded.pill}"
    padding: "1px 6px"
  voice-dock:
    backgroundColor: "{colors.surface-2}"
    borderTop: "1px solid {colors.hairline}"
    indicator: "{colors.status-online}"
    padding: "10px 12px"
---

# Kachd Design Language (`DESIGN.md` v2.0 — Obsidian Craft)

**Kachd** is a fast, native-first, open-source community and end-to-end encrypted messaging platform. Its design language — **Obsidian Craft** — fuses **Linear's** deep cool-black surface hierarchy and hairline edge discipline, **Raycast's** crisp command-palette spatial density and keycap chrome, and **Superhuman's** compressed typographic clarity and speed-obsessed restraint.

This specification is the single source of visual truth for **iOS & macOS (SwiftUI)**, **Android (Jetpack Compose)**, **Windows & Linux (native Rust egui)**, and **Web / Marketing**.

---

## 1. Visual Philosophy & Non-Negotiable Laws

1. **Software craft, never generic CRUD or AI-template chrome.**
   - Every screen must read like an engineered native tool built by a design-obsessed team — never default OS list rows floating in empty black space, never bubbly 20px cards stacked in a narrow column surrounded by void, and never purple gradient glow cards.
2. **Depth comes from the 5-step surface ladder + hairline edges, not drop shadows.**
   - Moving from `canvas-deep` (`#08090B`) → `canvas` (`#0C0D10`) → `surface-1` (`#111216`) → `surface-2` (`#16181D`) → `surface-3` (`#1E2028`) creates immediate architectural separation without muddy shadows or thick `#434653` borders.
   - Elevated panels (`monolith-card`, `poll-card`, modals, keycaps) carry a subtle `1px` top catchlight (`rgba(255, 255, 255, 0.12)`) over their `7%` hairline perimeter to give surfaces Linear's tactile "pixel-rendered" edge.
3. **One chromatic brand accent (`#5E6AD2`), locked everywhere — zero OS blue leaks.**
   - Default macOS/iOS bright blue (`#0A84FF`) or stock Material purple MUST NEVER appear on sidebar selection rows, toggles, segmented controls, or focus rings.
   - Primary brand actions, active rail pips, unread counters, selected poll bars, and keyboard focus rings use **Kachd Indigo (`#5E6AD2`)** with `#FFFFFF` ink.
   - Singular hero CTAs (`Sign In`, `Create Account`, `Join Community`) may use **Action Inverse (`#F7F8F8` fill, `#090A0D` text)** — maximum ONE solid white CTA per viewport.
4. **Status colors are strictly functional, never decorative.**
   - **Online / Voice Live (`#3DD68C`):** Presence dots and active LiveKit voice/call bars ONLY.
   - **OpenMLS Encrypted (`#7C88EC`):** Private DM & Group DM E2EE lock badges ONLY.
   - **Danger (`#EF6461`):** Destructive actions, errors, and moderation kicks/bans ONLY.
5. **Truthful security language (non-negotiable).**
   - Direct Messages & Group DMs using OpenMLS display a crisp lock badge: **`OpenMLS E2EE`** / **`Private conversation`**.
   - Community channels are **server-hosted & moderated** — never mark community channels as end-to-end encrypted.
   - Voice channels and DM calls use LiveKit (`wss://voice.kachd.com` or operator-configured server).
6. **Zero empty voids, zero helper-text bloat.**
   - Cut redundant taglines, stacked subtitles, and explanatory fluff. If a layout needs helper paragraphs to explain itself, fix the hierarchy.
   - On desktop viewports (`>= 900px`), NEVER float a single narrow column inside an empty black window — fill the viewport purposefully with our 3-pane spatial shell or 2-column architectural dashboard grid.

---

## 2. Color Roles & Surface Ladder

| Role | Token | Hex / Value | Exact Usage |
|---|---|---|---|
| Rail & Chrome Floor | `canvas-deep` | `#08090B` | Desktop 56px icon rail, mobile tab bar backdrop, sunken code wells |
| Context Sidebar | `canvas` | `#0C0D10` | Desktop 248px channel/DM sidebar, mobile root background, text input resting well |
| Active Workspace | `surface-1` | `#111216` | Main message stream, Home dashboard canvas, Communities/Vault workspace |
| Elevated Card / Panel | `surface-2` | `#16181D` | Composer container, poll cards, dashboard cards, Sign-In monolith, sheets/modals |
| Interactive Lift | `surface-3` | `#1E2028` | Active sidebar row, hovered rows, secondary buttons, focused input fill, keycaps |
| Pressed / Deep Lift | `surface-4` | `#262934` | Pressed controls, hovered secondary buttons |
| Hairline Divider | `hairline` | `rgba(255,255,255,0.07)` | All 1px pane dividers, card edges, list row separators |
| Top Specular Edge | `hairline-top` | `rgba(255,255,255,0.12)` | Top 1px edge highlight on lifted cards, modals, and keycaps |
| Strong Border | `hairline-strong` | `rgba(255,255,255,0.16)` | Composer frame, command palette frame, emphasized borders |
| Brand Accent | `primary` | `#5E6AD2` | Primary CTAs, unread pills, active rail pip, selected poll fill, focus ring |
| Primary Hover / Press | `primary-hover` / `pressed` | `#7480E8` / `#4B56BA` | Hover and pressed states of `primary` |
| Inverse Hero CTA | `action-inverse` | `#F7F8F8` (`#090A0D` ink) | Singular primary hero CTA (Sign In, Create Account, Download) — max 1 per screen |
| Primary Ink | `ink` | `#F4F5F7` | Display titles, author names, message bodies, active nav labels |
| Secondary Ink | `ink-secondary` | `#A6ABB8` | Channel names, inactive nav labels, descriptions, previews |
| Muted Ink | `ink-muted` | `#6B7080` | Timestamps, `#` prefixes, uppercase eyebrows, placeholders, server origin meta |
| Presence / Live Audio | `status-online` | `#3DD68C` | Online dots & active LiveKit voice/call indicator ONLY |
| OpenMLS E2EE Badge | `status-encrypted` | `#7C88EC` | Lock icon & Private DM E2EE badge ONLY |
| Danger | `status-danger` | `#EF6461` | Errors, destructive actions, bans/kicks |

---

## 3. Typography & Micro-Craft

### Font Stack
- **Display & Headings:** `Space Grotesk` (weights `500`, `600`) with tight negative tracking (`-0.035em` at hero sizes tapering to `-0.015em` at 17px titles). Avoid muddy `700+` display weights.
- **UI & Message Body:** `Inter` (weights `400`, `500`, `600`) with OpenType features `"calt", "kern", "liga", "ss03"` enabled and `tabular-nums` on every counter, timestamp, and poll percentage.
- **Technical Metadata & Chrome:** `SF Mono` (Apple) / `JetBrains Mono` (Android, Windows, Linux, Web) at `11–12px` for timestamps (`14:22`), `#` channel glyphs, `⌘K` keycaps, unread counters, invite codes, server hostnames, and OpenMLS verification badges.

### Type Scale
| Token | Size | Weight | Line Height | Tracking | Role |
|---|---|---|---|---|---|
| `display-lg` | `32px` | `600` | `1.08` | `-0.03em` | Hero greeting, Sign-In brand title |
| `headline` | `22px` | `600` | `1.18` | `-0.02em` | Workspace headers, modal titles |
| `title` | `17px` | `600` | `1.25` | `-0.015em` | Active channel/DM title, card headers |
| `section-title` | `15px` | `600` | `1.35` | `-0.01em` | Card titles, poll questions |
| `body` | `14px` desktop / `15px` mobile | `400` | `1.50` | `-0.005em` | Messages, feed copy, inputs |
| `body-strong` | `14px` | `500` | `1.45` | `-0.005em` | Author names, active nav items |
| `body-sm` | `13px` | `400` | `1.45` | `0` | Sidebar rows, secondary metadata |
| `eyebrow` | `11px` | `600` | `1.20` | `+0.08em` | Uppercase sidebar group headers (`TEXT CHANNELS`, `VOICE`, `DIRECT MESSAGES`) |
| `mono` | `12px` | `400` | `1.40` | `0` | Timestamps, server origins, code snippets |
| `mono-xs` | `11px` | `500` | `1.20` | `+0.02em` | Keycaps (`⌘K`), unread pips, `OpenMLS E2EE` pill, poll vote counts |

---

## 4. Spatial Shell Architecture (Desktop vs Mobile)

### Desktop Spatial Shell (macOS SwiftUI, Windows & Linux Rust egui, Web `>= 900px`)
Never render a 2-column master/detail window with an empty void or system-blue sidebar highlight. Desktop Kachd uses a **3-pane Linear × Raycast × Slack spatial workspace**:

1. **Pane 1 — Navigation & Community Rail (`56px` fixed, `#08090B`, right `1px hairline`):**
   - Top: Kachd monolith square mark (`32×32`, `8px` squircle).
   - Core icons (`36×36`, `8px` radius): **Home**, **Messages** (with `#5E6AD2` unread pip), **Vault**, **Alerts**. Active item gets `surface-3` fill + a crisp `3×18px` `#5E6AD2` pill on the left rail edge.
   - `1px hairline` horizontal rule separating core nav from **Joined Communities** (each rendered as a `36×36` `8px` continuous squircle monogram/avatar with hover radius tighten and active left pip + unread badge) plus a subtle `+` button to Create/Explore/Join.
   - Bottom: Compact `32×32` user avatar circle with live `#3DD68C` presence dot opening Settings / Account switcher.

2. **Pane 2 — Context Sidebar (`248px` fixed, `#0C0D10`, right `1px hairline`):**
   - Top (`52px` header): Active context title (`Home`, `Messages`, or active Community name with quick invite/settings chevron) + compact search trigger row (`Search or jump…` with physical `⌘K` keycap).
   - Body (scrollable, tight `4px` vertical rhythm):
     - In a **Community**: Uppercase `eyebrow` sections (`TEXT CHANNELS`, `VOICE CHANNELS`) with `32px`-high `6px`-radius rows (`#` mono prefix + channel name + unread `#5E6AD2` mono pill; voice channels show live speaker icon + participant count + one-click join).
     - In **Messages**: `FRIENDS` quick action + `DIRECT MESSAGES` list (`36px` avatar + online dot + display name + `OpenMLS` lock micro-icon + mono timestamp + unread badge).
     - In **Home / Vault / Alerts**: Contextual filters (`All activity`, `Mentions`, `Unread channels` on Home; `Files`, `My Files`, `Purchases`, `Sales` in Vault; `All`, `Mentions`, `Unread` in Alerts) so the sidebar is always purposeful.
   - Bottom — **Persistent User & Voice Dock (`56px` resting, expands cleanly when in LiveKit voice/call):**
     - Resting: Avatar + handle + `api.kachd.com` mono origin + quick Settings button.
     - Active Voice/Call: `#3DD68C` live waveform dot, channel/caller name, Mute and Deafen icon buttons plus danger End Call (DM) or Leave Voice (channel). Incoming calls show caller avatar, Incoming call, Accept, and Decline.

3. **Pane 3 — Fluid Active Workspace (`#111216`, fills remaining width, optional `260px` right inspector):**
   - **52px Unified Workspace Header** (`#111216`, bottom `1px hairline`):
     - Left: `#` (mono muted) + bold `17px` channel name (or `@user` + `OpenMLS E2EE` badge) + vertical divider + single-line truncated topic in `ink-secondary`.
     - Right: Minimal `30×30` ghost icon buttons (`Pins`, `Create Poll`, `Search`, `Members` toggle, `Voice/Call`). Zero giant cluttered button bars!
   - **Message Stream** (grouped Slack/Linear density):
     - Consecutive messages from the same author within 5 minutes collapse into compact continuation rows (`4px` vertical gap, hover reveals subtle mono timestamp in left gutter).
     - New author group: `32×32` avatar, `body-strong` author name, `mono` muted timestamp (`14:22`), optional `Pinned` tag, clean `14px` body copy (`max-width: 72ch` for comfortable reading, flush-left inside the full-width stream — NEVER centered in floating bubbles!).
     - Inline **Poll Cards** (`surface-2`, `12px` radius, `1px hairline` + top catchlight): crisp question, clickable option rows with animated `#5E6AD2` (`14%` tint + `2px` progress bar) vote fill and right-aligned tabular mono percentage/vote count.
     - Inline **Reaction Chips** (`6px` radius, `surface-2` resting, `primary-tint` + `primary` 1px border when user reacted, tabular mono count).
     - Hovering any message reveals a sleek floating `surface-3` micro-action pill (React, Reply/Thread, Pin, Edit/Delete) anchored top-right.
   - **Anchored Bottom Composer (`surface-2`, `12px` radius, `1px hairline-strong`, `12px` outer margin):**
     - Optional reply-to banner tucked cleanly inside the top of the composer frame.
     - Left `+` button (upload file / create poll), fluid borderless text input (`Message #general…` or `Encrypted message to @user…`), right crisp `#5E6AD2` `30×30` `8px` send button (dimmed to `surface-3` when empty).
   - **Home Dashboard (when Home is active on Desktop):**
     - 2-column architectural bento layout (`max-width: 1120px`, `24px` gutter, left `1.6fr` / right `1fr` — zero dead void!):
       - Top compact command header: `Space Grotesk` greeting (`Welcome back, @handle`), live server connection pill (`● api.kachd.com`), and compact right-aligned quick action strip (`New DM`, `Create Community`, `Join by Invite`).
       - Left Column: **Recent activity** inside a single crisp `surface-2` container with `1px hairline` row dividers (clicking any row jumps straight into that channel/message!).
       - Right Column: **Your communities** quick-jump grid + **Online friends** quick-DM list + **Security & server** telemetry tile.



### Canonical copy lock (all platforms)
Buttons, tabs, navigation labels, and dialog titles use Title Case. Section headings,
empty-state titles, and body copy use Sentence case. These labels are exact:

| Intent | Canonical copy |
|---|---|
| Destinations | Home · Messages · Communities · Vault · Alerts |
| Compose | New DM · Direct Message · Group DM · Start Conversation |
| Community actions | Create Community · Join by Invite · Join Community · Explore Communities · Invite People · Create Channel · Create Poll |
| Voice and calls | Join Voice · Leave Voice · Accept · Decline · End Call |
| Vault tabs and action | Files · My Files · Purchases · Sales · Upload to Vault |
| Friends | Friends · Requests · Blocked · Send Request · Add Members · Make Owner · Remove Member · Remove Friend · Block User |
| Moderation | Remove from Community · Delete Channel · Delete Community |
| Message actions (order) | Reply · Copy Text · Start Thread · Pin Message / Unpin Message · Edit Message · Delete Message |
| Thread counts | 1 reply / N replies |
| Alerts | All · Mentions · Unread · You're caught up |
| Retry | Try Again |
| Security setup | Set Up This Device; title: Set up private messaging; Ready / Not set up / Unavailable |
| Settings headings | Account · Privacy & security · Active sessions · Notifications · Server · Sign out |
| Sessions | Revoke; confirmation: Revoke Session |
| Auth | Sign In · Create Account · Username or email · Connect |
| Auth footnote | OpenMLS E2EE private DMs · Self-hostable Rust servers. |

Relative list timestamps: now · 12m · 3h · Yesterday · Mon (within seven days) · Mar 4 · Mar 4, 2025.
Counts use 1.4k; unread badges cap at 99+. Danger is reserved for errors and destructive
or moderation actions; Do Not Disturb uses status-warning. E2EE locks use status-encrypted.


### Mobile Spatial Shell (iOS SwiftUI & Android Jetpack Compose — `appllama-app-design-skill` Native Fidelity)
1. **5-Tab Bottom Navigation (`Home`, `Messages`, `Communities`, `Vault`, `Alerts`):**
   - Deep obsidian bar (`#08090B` / translucent native material blur) with `0.5pt` top `hairline`, `SF Symbols` (iOS) / `Material Symbols Rounded` (Android) strictly — zero mixed icon packs, zero emoji in chrome.
   - Active tab uses `#5E6AD2`; inactive uses `#6B7080`. Re-tapping active tab pops stack to root.
2. **Scannable Edge-to-Edge Lists (NEVER bloated floating card stacks for every row):**
   - Communities, channels, DMs, and notifications render as crisp edge-to-edge rows on `surface-1` (`#111216`) separated by `0.5pt` `hairline` inset dividers (`60px` row height, `40×40` avatar/squircle left, title + 1-line preview center, tabular mono timestamp + `#5E6AD2` unread pill right).
   - Reserve `surface-2` `12px` cards for genuinely structured objects: **Polls**, **Active Voice Banner**, **Sign-In Monolith**, and **Vault File Tiles**.
3. **Native Navigation Semantics:**
   - Push deeper (`Community → Channel → Thread`, `Messages → DM Thread`) with native edge-swipe / hardware back.
   - Short interruptions (`Create Poll`, `Create Channel`, `Join by Invite`, `Server Switcher`, `Message Actions`) present as native **Sheets with detents** (`presentationDetents` on iOS, `ModalBottomSheet` on Android).
   - Auth → Main App is a **one-way door** (root state swap, never push Login onto the home stack).
4. **Touch Targets & Safe Areas:**
   - All mobile interactive controls hold `>= 44pt` (iOS) / `>= 48dp` (Android) hit area.
   - Safe areas and Dynamic Island / navigation bar insets respected natively — composer tracks keyboard smoothly with zero overlap.

---

## 5. Auth & Server Onboarding Anatomy (All 5 Platforms)

- **Backdrop:** Subtle obsidian architectural canvas (`#08090B` outer vignette fading into `#0C0D10` center — zero neon mesh gradients, zero stock blur blobs).
- **Centered Monolith Card (`max-width: 400px`, `surface-2` `#16181D`, `12px` radius, `1px hairline` + `1px hairline-top` catchlight, `28px` padding):**
  1. **Brand Header:** `44×44` Kachd monolith icon (`10px` continuous squircle) + tight `Space Grotesk` `24px` **Kachd** wordmark.
  2. **Server Selector Chip:** Compact `surface-3` `8px` row showing green/indigo live indicator + `api.kachd.com` in `mono` + right `Switch` ghost action.
  3. **Mode Switcher:** Compact segmented pill (`canvas` track, `surface-3` active thumb, `8px` radius): `Sign In` | `Create Account` (NEVER stock blue segmented tint!).
  4. **Fields:** Clean `8px` inputs (`canvas` resting fill, `1px hairline`, `#5E6AD2` border + ring on focus) with crisp `12px` labels above.
  5. **Primary CTA:** Full-width **Action Inverse (`#F7F8F8` fill, `#090A0D` 600-weight text, `40px` height, `8px` radius)** — instant visual focal point!
  6. **Security Footnote:** Single muted line with tiny `#7C88EC` lock glyph: *OpenMLS E2EE private DMs · Self-hostable Rust servers.*

---

## 6. Motion & Interaction Laws (`appllama-app-design-skill`)

- **Frequency Gate:** Tab switches, keyboard appearance, scroll, and back navigation use native platform behavior with zero extra flourish. Row hover/press feedback lands in `<= 120ms` (`surface-3` background lift on rows; subtle `0.98` scale on buttons).
- **Spring Physics for Gestures:** Interactive sheets and drawers use crisp critically-damped springs (`response: 0.32, dampingFraction: 0.88`).
- **State Cycles (Mandatory on Every Screen):**
  - **Loading:** Structural skeletons matching the exact row/message geometry (NEVER bare centered spinners over empty black screens after initial cold start).
  - **Empty States:** Compact, composed icon + 1-line title + 1 concrete action button (`New DM`, `Upload to Vault`, `Explore Communities`).
  - **Errors:** Inline `status-danger-tint` banner with exact message and one-tap Retry/Dismiss.
- **Reduce Motion:** Respect OS Reduce Motion (`accessibilityReduceMotion` / `animator_duration_scale`) by collapsing spatial motion to clean cross-fades.

---

## 7. Do's & Don'ts (Mechanical Anti-Slop Pre-Flight Checklist)

### Do
- Use the 5-step obsidian surface ladder (`#08090B → #0C0D10 → #111216 → #16181D → #1E2028`) + `rgba(255,255,255,0.07)` hairlines for every structural boundary.
- Keep **Kachd Indigo (`#5E6AD2`)** as the ONLY chromatic brand accent and **Action Inverse (`#F7F8F8`)** for at most one hero CTA per screen.
- Override stock macOS/iOS list selection highlight (`listRowBackground` / custom `Button` rows) so system `#0A84FF` blue NEVER appears.
- Render desktop apps with the full **3-pane spatial workspace** (`56px` rail + `248px` context sidebar + fluid workspace) and 2-column Home dashboard.
- Use `Space Grotesk` with negative tracking for display/headers, `Inter` (`tabular-nums`) for UI/chat, and `SF Mono / JetBrains Mono` for timestamps, `#` prefixes, keycaps, and security badges.
- Verify every redesigned screen by capturing real running screenshots on macOS, iOS Simulator, Android Emulator, and Rust Desktop (`appllama-app-design-skill` simulator loop).

### Don't
- **Don't** use muddy pastel `#B1C5FF` buttons or bright opaque `#434653` borders anywhere.
- **Don't** allow system `#0A84FF` blue or Material default purple to leak into selected rows, tabs, or toggles.
- **Don't** leave large dead empty black margins on desktop screens.
- **Don't** wrap every list item in a bubbly `16px+` floating card — use `6px` sidebar rows and `0.5pt` hairline mobile list rows.
- **Don't** use emoji as UI navigation icons (use SF Symbols / Material Symbols / crisp vector icons; emoji belong only in message content and reactions).
- **Don't** add rainbow gradients, glow halos, decorative drop shadows, or marketing fluff inside app chrome.

### Mechanical Slop Pre-Flight Gate (Must Pass Before Merging Any UI Change)
1. Distinct chromatic brand accent hues across all screens = **`1`** (`#5E6AD2`, plus functional status `#3DD68C` online & `#EF6461` danger only).
2. System default blue `#0A84FF` leaks in screenshots = **`0`**.
3. Emoji used in navigation/toolbar chrome = **`0`**.
4. Corner radii outside `[4, 6, 8, 12, 16, pill]` = **`0`**.
5. Desktop screens with >40% uncomposed empty black void = **`0`**.
6. Every screen verified via live running screenshot capture before marking done.
