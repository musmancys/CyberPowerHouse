# CyberPowerHouse Frontend Design Plan

## 1. Color Palette (Light-First Default + Separately Crafted Dark Theme)

### Light Theme (Default)
- **Paper White (`#F7F7F5`)** — Primary page background; warm-cool archival paper feel, zero glare.
- **Pure White (`#FFFFFF`)** — Primary report document sheet, input surfaces, and persistent chat panel.
- **Ink Navy (`#141B29`)** — Primary headings and body text (high contrast >= 12:1 on `#F7F7F5`).
- **Slate Muted (`#556070`)** — Secondary captions, table headers, and metadata.
- **Hairline Stone (`#DDE1E6`)** — 1px structural dividers and row rules (replaces heavy shadows).
- **Deep Teal (`#0F6B63`)** — Single accent color for primary actions, active tabs, and links.

### Muted Severity Palette (used strictly for severity indicators)
- **Critical:** `#B42318`
- **High:** `#C2410C`
- **Medium:** `#B7791F`
- **Low:** `#2F6F9F`
- **Safe:** `#2E7D4F`

### Dark Theme (Optional, Separately Designed)
- **Deep Slate (`#0E131B`)** background, **Elevated Charcoal (`#161D28`)** panels, **Warm Off-White (`#EAECEF`)** text, **Teal Bright (`#2AA89B`)** accent, **Hairline (`#263040`)**.

---

## 2. Typefaces & Roles

- **Source Serif 4** (`400, 600, 700`): Page titles, report section headings, and the Lead analyst's narrative prose.
- **Public Sans** (`400, 500, 600, 700`): All UI controls, navigation, tables, chat messages, and buttons.
- **JetBrains Mono** (`400, 500`): Strictly inside actual `<pre><code>` blocks (diffs, code snippets, SBOM JSON) — never for decorative labels, badges, or timestamps.
- **Measure & Case**: Body prose constrained to `max-width: 68ch` (< 75 chars per line). Sentence case everywhere; no tracked-out all-caps eyebrow labels.

---

## 3. Layout Concept & ASCII Wireframes

### Landing Page (Immediate Utility: Real Scan Box + Live Chat Preview)
```
+-------------------------------------------------------------------+
| [Logo] CyberPowerHouse   Home  Scan  Results  Security   [Ask(/) ]|
+-------------------------------------------------------------------+
|                                                                   |
|  Security review for the code and sites you ship.                 |
|  Six specialist reviewers check your project and hand you a       |
|  plain-language report and a fix guide.                           |
|                                                                   |
|  +-----------------------------+  +----------------------------+  |
|  | Scan a project or site      |  | Ask the analyst            |  |
|  | [Upload | Paste | GitHub |  |  | [Ask general security Qs]  |  |
|  |  Website | Code + Site]     |  |                            |  |
|  | [ Input / Dropzone ]        |  | Chips: "Which scan mode?"  |  |
|  | [x] I own or have permission|  |        "What are cookies?" |  |
|  | [Scan my project]           |  |                            |  |
|  | Sample: [Project] [Website] |  | [Type a question...      ] |  |
|  +-----------------------------+  +----------------------------+  |
|                                                                   |
|  What the six reviewers check (clean 2-column prose list, no      |
|  identical shadow-card grid)                                      |
+-------------------------------------------------------------------+
```

### Live Scan Page (The One Bold Page + Persistent 360px Chat)
```
+------------------------------------------+------------------------+
| Scanning: Sample project                 | Ask the analyst    [x] |
| ---------------------------------------- | ---------------------- |
| * Surface mapper                         | Context: Scan running  |
|   Mapping pages, forms, and scripts...   |                        |
| * Cookie and TLS reviewer                | "What are the          |
|   Checking the 2 cookies the page sets...|  reviewers checking    |
| * Code reviewer                          |  right now?"           |
|   Found 12 issues in Python & JS files.  |                        |
| * Secrets and dependencies               | [Chips]                |
|   Reading dependency versions...         |                        |
| * Infrastructure and malware             | [Message history...]   |
| * Login and privacy reviewer             |                        |
|                                          |                        |
| Live findings as they arrive:            | [Type question... / ]  |
| - [Critical] SQL Injection (app.py:33)   |                        |
+------------------------------------------+------------------------+
```

### Results Page (Document-Style Reading Column + Persistent 360px Chat)
```
+------------------------------------------+------------------------+
| Report for: vulnerable_app               | Ask the analyst    [x] |
| Grade F (0/100)   [Re-scan] [Download v] | ---------------------- |
|                                          | Talking about:         |
| Lead analyst summary (Source Serif 4):   | [SQL Injection x]      |
| "I found 3 problems you should fix..."   |                        |
|                                          | [Streaming markdown +  |
| [Simple] [Findings] [Cookies] [Headers]  |  code block + Copy]    |
| [Chains] [Replay] [Threat] [Compliance]  |                        |
| [Roadmap] [SBOM]                         | [Stop] [Explain simple]|
|                                          | [EN/UR] [Mic]          |
| Findings grouped by severity (list rows, | [Type a question... / ]|
| expandable details, "Ask about this"):   |                        |
| Critical (13)                            |                        |
|  > SQL Injection via Dynamic Query       |                        |
|    app.py:33   [Ask about this]          |                        |
+------------------------------------------+------------------------+
```

---

## 4. Five Design Principles

1. **Document over Dashboard:** Findings and reports read like a calm, single-column written brief with hairline dividers, not a wall of dark glowing boxes.
2. **One Bold Moment:** Restraint everywhere except the Live Scan page, where plain reviewer rows narrate in real time what they are inspecting.
3. **Human Voice, Zero Hype:** First-person Lead analyst prose, sentence case, exact button labels (*"Scan my project"*, *"Copy the fix"*, *"Download the report"*).
4. **Accessible & Uncluttered:** Paper-white `#F7F7F5` and ink-navy `#141B29` exceed AA contrast; body copy stays under 75ch; responsive down to 360px with a mobile bottom sheet for *"Ask the analyst"*.
5. **Honest Failure & Transparency:** No fake AI text; if an AI call fails, surface the exact error and a Retry button while preserving deterministic scanner findings.

---

## 5. Self-Critique Against AI-Design Tells

Reviewing the initial draft against the forbidden AI-design tells:
- **Changed 1 (Landing Page Hero):** Originally had a marketing hero with 3 identical feature cards and 6 identical agent cards underneath. **Changed to:** Opening directly with the real working scan box beside the live *"Ask the analyst"* chat preview, followed by a clean, unboxed 2-column typographic list of what the 6 reviewers check.
- **Changed 2 (Logo Mark):** Replaced the shield-with-checkmark icon (too close to generic shield-with-circuit security tropes) with a clean architectural keystone / monogram mark (`CPH` geometric bracket mark) in `#0F6B63`.
- **Changed 3 (Findings Layout):** Replaced identical rounded cards with grouped-by-severity list rows separated by `1px solid #DDE1E6` hairlines and expandable `<details>` disclosures.
- **Changed 4 (SOC Terminal Log):** Removed the black `#030712` fake terminal window on the Live Scan page; replaced it with plain human-language reviewer status rows and an inline live findings list.
- **Changed 5 (Badges & Labels):** Removed all `ALL-CAPS` tracked-out eyebrow labels, middle-dot meta strings, `"→"` arrows on buttons, and `"Demo mode"` pills.
