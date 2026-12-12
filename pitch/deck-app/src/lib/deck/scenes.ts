import { speakerNotes } from "./notes";

// Every slide is a list of elements on a 1920×1080 canvas. To edit the deck, edit this file.
// Text may carry inline styles, e.g. "{cyan:background process}" (see rich.ts).

export type Tone =
  "ink" | "soft" | "muted" | "dim" | "rose" | "cyan" | "coral" | "mint" | "panel" | "border" | "bg";

/** Card styles, matching the Claude Slides look: tinted gradients, glows, rounded corners. */
export type Variant =
  | "card" // default panel: dark gradient, soft shadow
  | "dark" // flatter panel (the "before" side of a comparison)
  | "flat" // plain inset box
  | "mint" // green glow: the thing that matters (verifier, TODAY)
  | "cyan" // cyan glow: SwarmShield's side of a comparison, NEXT
  | "coral" // red glow: the alarming stat
  | "wide" // mint-to-cyan banner
  | "outline" // cyan outlined chip
  | "dashed" // future / not built yet
  | "pill" // dashed rounded label
  | "ring" // market circles: middle ring
  | "core" // market circles: solid centre
  | "chip" // small pipeline step
  | "chip-mint"; // small pipeline step, highlighted

export type Background = "corner" | "hook" | "gap" | "center";

export type IconName =
  | "badge-check"
  | "users"
  | "clock"
  | "alert"
  | "globe"
  | "list-checks"
  | "timer"
  | "circle-check"
  | "user-check"
  | "database"
  | "lock"
  | "key";

export type Element = {
  kind: "text" | "rect" | "ellipse" | "line" | "table" | "image" | "icon" | "swarm";
  x: number;
  y: number;
  w: number;
  h: number;
  text?: string;
  size?: number;
  tone?: Tone;
  fill?: Tone;
  font?: "display" | "body" | "mono";
  bold?: boolean;
  align?: "left" | "center" | "right";
  dashed?: boolean;
  arrow?: boolean;
  reveal?: number;
  rows?: string[][];
  opacity?: number;
  variant?: Variant;
  tracking?: number; // letter spacing in px
  strike?: boolean;
  gradient?: "cyan" | "coral"; // gradient-filled text
  width?: number; // line thickness
  src?: string;
  icon?: IconName;
  flip?: boolean; // mirror the swarm pattern
};
export type Scene = {
  id: string;
  title: string;
  notes: string;
  bg?: Background;
  elements: Element[];
};

// --- helpers --------------------------------------------------------------------------------

const t = (
  text: string,
  x: number,
  y: number,
  w: number,
  h: number,
  size = 32,
  tone: Tone = "ink",
  font: Element["font"] = "body",
  extra: Partial<Element> = {},
): Element => ({ kind: "text", text, x, y, w, h, size, tone, font, ...extra });

/** A styled card. */
const card = (x: number, y: number, w: number, h: number, variant: Variant = "card"): Element => ({
  kind: "rect",
  x,
  y,
  w,
  h,
  variant,
});

const l = (
  x: number,
  y: number,
  w: number,
  h = 0,
  tone: Tone = "border",
  arrow = false,
  extra: Partial<Element> = {},
): Element => ({ kind: "line", x, y, w, h, tone, arrow, ...extra });

const arrow = (x: number, y: number, w: number, tone: Tone = "cyan") =>
  l(x, y, w, 0, tone, true, { width: 4 });

const icon = (name: IconName, x: number, y: number, size = 48, tone: Tone = "cyan"): Element => ({
  kind: "icon",
  icon: name,
  x,
  y,
  w: size,
  h: size,
  tone,
});

const logo = (x = 1628, y = 52, w = 164): Element => ({
  kind: "image",
  src: "/logo-full.png",
  x,
  y,
  w,
  h: Math.round((w * 349) / 1433),
});

const swarm = (tone: Tone, opacity: number, flip = false): Element => ({
  kind: "swarm",
  x: flip ? 0 : 1020,
  y: 0,
  w: 900,
  h: 1080,
  tone,
  opacity,
  flip,
});

const kicker = (text: string, tone: Tone = "cyan", x = 128, y = 128) =>
  t(text, x, y, 1200, 32, 24, tone, "mono", { bold: true, tracking: 4 });

const label = (text: string, x: number, y: number, w: number, tone: Tone = "muted") =>
  t(text, x, y, w, 32, 24, tone, "mono", { tracking: 2 });

/** Logo, section label and headline: the top of every content slide. */
const header = (section: string, title: string, tone: Tone = "cyan", lines = 1): Element[] => [
  logo(),
  kicker(section, tone),
  t(title, 128, 172, 1664, lines * 90, 72, "ink", "display", { bold: true }),
];

const foot = (text: string) => t(text, 128, 986, 1664, 34, 24, "muted");

// --- slides ---------------------------------------------------------------------------------

const scenes: Scene[] = [];
function add(id: string, title: string, bg: Background, elements: Element[]) {
  scenes.push({ id, title, bg, notes: speakerNotes[scenes.length] ?? "", elements });
}

add("hook", "Hook", "hook", [
  swarm("cyan", 0.6),
  logo(128, 48, 296),
  t("Congrats on your Series A. 🎉", 128, 176, 1300, 270, 120, "ink", "display", { bold: true }),
  t("New office.", 128, 496, 1200, 56, 44, "soft", "body", { reveal: 1 }),
  t("Dental insurance.", 128, 556, 1200, 56, 44, "soft", "body", { reveal: 2 }),
  t("Your first enterprise deal.", 128, 616, 1200, 56, 44, "soft", "body", { reveal: 3 }),
  t("…and a 200-question security questionnaire.", 128, 736, 1500, 170, 72, "coral", "display", {
    bold: true,
    gradient: "coral",
    reveal: 4,
  }),
]);

const stats: [IconName, string, string, boolean][] = [
  ["badge-check", "85%+", "of enterprise buyers require SOC 2 (85–95%)", false],
  ["users", "1", "security hire. That's your whole security team.", false],
  ["clock", "1×", "pentest a year is what they can afford: 6–10 weeks, ~$18K", false],
  ["alert", "45%", "of AI-written code has security flaws, and you ship daily", true],
];
add("problem", "Problem", "corner", [
  ...header("THE PROBLEM", "Enterprise deals come with enterprise security.", "coral"),
  ...stats.flatMap(([name, num, text, alarm], i) => {
    const x = 128 + i * 422;
    return [
      card(x, 310, 398, 590, alarm ? "coral" : "card"),
      icon(name, x + 36, 346, 48, alarm ? "coral" : "cyan"),
      t(num, x + 36, 640, 326, 110, 96, alarm ? "coral" : "ink", "display", { bold: true }),
      t(text, x + 36, 764, 326, 110, 24, alarm ? "rose" : "muted"),
    ];
  }),
  foot(
    "Sources: industry SOC 2 surveys; Edgescan, Triaxiom, Synack; Veracode 2025 GenAI Code Security Report",
  ),
]);

add("gap", "The Gap", "gap", [
  swarm("coral", 0.35),
  kicker("THE GAP", "coral", 128, 372),
  t("Attackers move in hours.", 128, 420, 1500, 110, 96, "coral", "display", { bold: true }),
  t("Defenders test once a year.", 128, 530, 1500, 110, 96, "ink", "display", { bold: true }),
  t(
    "Median time from disclosure to mass exploitation: {b:0 days}. Half of companies pentest once a year or less.",
    128,
    664,
    1200,
    96,
    32,
    "soft",
  ),
  foot("Sources: Verizon DBIR 2025; Horizon3.ai; Fortra 2024 Pen Testing Report"),
]);

add("solution", "Solution + Time Saved", "corner", [
  ...header(
    "THE SOLUTION",
    "Turn your annual pentest into a {cyan:background process}.",
    "cyan",
    2,
  ),
  card(128, 370, 760, 190, "dark"),
  label("ANNUAL PENTEST · FIRST FINDING", 168, 402, 680),
  t("6–10 weeks", 168, 444, 680, 106, 96, "dim", "display", { bold: true, strike: true }),
  arrow(912, 465, 96),
  card(1032, 370, 760, 190, "cyan"),
  label("SWARMSHIELD · FIRST FINDING", 1072, 402, 680, "cyan"),
  t("Minutes", 1072, 444, 680, 106, 96, "ink", "display", { bold: true }),
  card(128, 592, 816, 124, "flat"),
  label("COVERAGE", 160, 616, 760),
  t("Once a year → {cb:Every release}", 160, 656, 760, 45, 32, "muted"),
  card(976, 592, 816, 124, "flat"),
  label("YOUR TEAM'S TIME", 1008, 616, 760),
  t("~40 hrs* → {cb:~1 hr + 15 min/finding}", 1008, 656, 760, 45, 32, "muted"),
  card(128, 748, 1664, 170, "wide"),
  icon("globe", 160, 805, 56, "mint"),
  t("WHY WE'RE DIFFERENT: IT GETS SMARTER", 244, 772, 1500, 32, 24, "mint", "mono", {
    bold: true,
    tracking: 2,
  }),
  t(
    "An {b:industry-wide intelligence layer} plus our {b:proprietary data flywheel}: every customer and every run makes SwarmShield sharper for all.",
    244,
    812,
    1516,
    90,
    32,
    "ink",
  ),
  foot(
    "*Team estimate of scoping + triage. Pentest timing: 4–7 week lead times + ~3 weeks to results (Edgescan, Cobalt).",
  ),
]);

const steps: [string, string][] = [
  ["Code change", "A new release ships"],
  ["AI plans", "Picks what's most worth testing"],
  ["Safe probe", "Marked requests from the scanner's own test accounts"],
  ["Verifier", "Confirms what's actually exploitable"],
  ["Patch, learn & share", "A fix drafted for you; lessons to every customer"],
];
add("how", "How It Works", "corner", [
  ...header("HOW IT WORKS", "How it works"),
  t("shared lessons", 1100, 264, 300, 32, 24, "muted", "mono", { align: "right" }),
  card(1424, 252, 176, 46, "pill"),
  t("Customer B", 1424, 259, 176, 32, 24, "muted", "mono", { align: "center" }),
  card(1616, 252, 176, 46, "pill"),
  t("Customer C", 1616, 259, 176, 32, 24, "muted", "mono", { align: "center" }),
  l(1644, 318, -132, -14, "muted", true, { dashed: true }),
  l(1644, 318, 60, -14, "muted", true, { dashed: true }),
  ...steps.flatMap(([name, desc], i) => {
    const x = 128 + i * 342;
    const verifier = i === 3;
    return [
      card(x, 320, 296, 300, verifier ? "mint" : "card"),
      t(
        String(i + 1).padStart(2, "0"),
        x + 28,
        348,
        240,
        32,
        24,
        verifier ? "mint" : "cyan",
        "mono",
      ),
      t(name, x + 28, 392, 240, 80, 32, "ink", "display", { bold: true }),
      t(desc, x + 28, 480, 240, 130, 24, "muted"),
      ...(i < 4 ? [arrow(x + 302, 470, 32)] : []),
    ];
  }),
  l(1644, 626, 0, 64, "cyan", false, { width: 3 }),
  l(1644, 690, -1368, 0, "cyan", false, { width: 3 }),
  l(276, 690, 0, -64, "cyan", true, { width: 3 }),
  t("on every release", 760, 704, 400, 32, 24, "muted", "mono", { align: "center" }),
  t(
    "AI decides what to test. {mint:Code decides what's real.}",
    128,
    800,
    1664,
    60,
    44,
    "cyan",
    "display",
    {
      bold: true,
    },
  ),
]);

const pipeline: [string, string][] = [
  ["Keewano", "Memory + event log for each customer"],
  ["AI planner", "Intelligently generates and ranks scenarios"],
  ["Probe engine", "Sends only allowlisted, benign requests"],
  ["Verifier", "Decides what's real from observed behaviour"],
];
const guardrails: [IconName, string][] = [
  ["list-checks", "{b:Allowlists:} the AI can't invent attacks or targets"],
  ["timer", "{b:Hard budgets in code:} 12 scenarios · 120 s · $1 per run"],
  ["circle-check", "{b:Four verdicts:} ambiguous never counts as a pass"],
  ["user-check", '{b:Human approval} before a finding is "verified" or a patch deploys'],
  ["database", "{b:Replayable:} every finding reproduces from stored evidence"],
];
add("built", "How We Built It", "corner", [
  ...header("UNDER THE HOOD", "How we built it"),
  ...pipeline.flatMap(([name, desc], i) => {
    const x = 128 + i * 434;
    const verifier = i === 3;
    return [
      card(x, 304, 362, 150, verifier ? "mint" : "card"),
      t(name, x + 28, 328, 306, 40, 32, "ink", "display", { bold: true }),
      t(desc, x + 28, 374, 306, 70, 24, "muted"),
      ...(i < 3 ? [arrow(x + 370, 379, 56)] : []),
    ];
  }),
  t(
    "Verdicts + evidence flow back into Keewano for the next run.",
    128,
    476,
    1664,
    32,
    24,
    "muted",
    "mono",
  ),
  t("Guardrails", 128, 548, 900, 40, 32, "ink", "display", { bold: true }),
  ...guardrails.flatMap(([name, text], i) => [
    icon(name, 128, 612 + i * 66, 32),
    t(text, 180, 608 + i * 66, 900, 40, 28, "soft"),
  ]),
  t("Built with", 1180, 548, 612, 40, 32, "ink", "display", { bold: true }),
  card(1180, 606, 612, 70, "outline"),
  t("{b:Keewano:} event store + security memory", 1208, 623, 560, 40, 26, "soft"),
  card(1180, 696, 612, 70, "outline"),
  t("{b:Gemini:} planner + patch drafts", 1208, 713, 560, 40, 26, "soft"),
]);

const stages: [string, string, Variant, Tone][] = [
  [
    "TODAY · MVP",
    "Finds, proves and patches weaknesses on every change, with your approval.",
    "mint",
    "mint",
  ],
  ["NEXT", "Fix pull requests on your own repos, from a parallel swarm of agents.", "cyan", "cyan"],
  ["VISION", "A fully autonomous loop: find → fix → verify → learn.", "dashed", "muted"],
];
const stillDemo: [string, Tone][] = [
  ["Targets: our own three apps, real vulnerable code, invented data", "soft"],
  ["Patches deploy to an in-memory copy, not a pull request", "soft"],
  ["Single planner agent today; parallel swarm is next", "soft"],
  [
    "Live: 9 weaknesses across 3 apps, each proven by real requests and re-proven after the fix",
    "mint",
  ],
];
add("roadmap", "What's Live + Path Forward", "corner", [
  ...header("WHERE WE ARE", "Live today. Autonomous tomorrow."),
  ...stages.flatMap(([name, desc, variant, tone], i) => {
    const x = 128 + i * 576;
    return [
      card(x, 300, 512, 260, variant),
      t(name, x + 32, 332, 448, 32, 24, tone, "mono", { bold: true, tracking: 2 }),
      t(desc, x + 32, 384, 448, 160, 32, i === 2 ? "soft" : "ink"),
      ...(i < 2 ? [arrow(x + 520, 430, 48, "muted")] : []),
    ];
  }),
  card(128, 608, 1664, 252, "flat"),
  t("WHAT'S STILL DEMO", 160, 640, 1200, 32, 24, "muted", "mono", { bold: true, tracking: 2 }),
  ...stillDemo.map(([text, tone], i) =>
    t(text, 160 + (i % 2) * 816, 700 + Math.floor(i / 2) * 76, 784, 64, 24, tone),
  ),
]);

const audience: [IconName, string][] = [
  ["users", "{b:Series A–C B2B SaaS} at the moment SOC 2 and pentests become mandatory"],
  ["lock", "{b:Beachhead: fintech & healthtech.} They ship fast and handle sensitive data."],
  ["key", "{b:Buyer:} the first security hire, or the CTO before one exists"],
];
add("market", "Market + Customers", "corner", [
  ...header("THE MARKET", "Built for the first enterprise deal."),
  ...audience.flatMap(([name, text], i) => [
    icon(name, 128, 352 + i * 150, 40),
    t(text, 188, 344 + i * 150, 680, 100, 32, "soft"),
  ]),
  { kind: "ellipse", x: 960, y: 300, w: 480, h: 480, fill: "panel", tone: "border" },
  { kind: "ellipse", x: 1035, y: 450, w: 330, h: 330, variant: "ring" },
  { kind: "ellipse", x: 1115, y: 610, w: 170, h: 170, variant: "core" },
  t("TAM", 1050, 326, 300, 32, 24, "muted", "mono", { align: "center" }),
  t("~$3B → $8B", 1050, 360, 300, 52, 44, "ink", "display", { align: "center", bold: true }),
  t("SAM", 1100, 472, 200, 32, 24, "cyan", "mono", { align: "center" }),
  t("~$450M", 1100, 504, 200, 52, 44, "ink", "display", { align: "center", bold: true }),
  t("SOM", 1125, 638, 150, 32, 24, "bg", "mono", { align: "center", bold: true }),
  t("~$9M", 1125, 668, 150, 52, 44, "bg", "display", { align: "center", bold: true }),
  t("{b:TAM:} pentesting + attack simulation, 2025 → 2030", 1472, 340, 320, 70, 24, "muted"),
  t("{b:SAM:} ~15K US SaaS companies × ~$30K/yr", 1472, 490, 320, 70, 24, "muted"),
  t("{b:SOM:} 300 customers in 3 years (ARR)", 1472, 650, 320, 70, 24, "muted"),
  t("WHY NOW", 128, 852, 200, 32, 24, "cyan", "mono", { bold: true, tracking: 2 }),
  t("AI made shipping 10× faster. Security didn't keep up.", 300, 842, 1400, 45, 32, "ink"),
  foot(
    "Sources: P&S, MarketsandMarkets, TBRC, Astute Analytica, Latka/Ascendix. SAM and SOM are team estimates.",
  ),
]);

add("close", "Close", "center", [
  swarm("cyan", 0.3),
  swarm("cyan", 0.2, true),
  logo(714, 260, 492),
  t("A security team of one gets a swarm.", 160, 430, 1600, 270, 120, "ink", "display", {
    align: "center",
    bold: true,
    gradient: "cyan",
  }),
  t("Continuous pentesting for every release.", 160, 730, 1600, 56, 44, "soft", "body", {
    align: "center",
  }),
]);

const original = [
  "Built in a day: the attack harness, the Keewano event store, shared security memory, demo sites and the dashboard.",
];
const extension = [
  "Three real demo apps with genuinely vulnerable code",
  "Findings proven by behaviour checks, not canned replies",
  "Code patches, approved by a human, then re-attacked",
  "Editable deck, narrated demo, CI on every push",
];
add("credits", "Credits", "corner", [
  ...header("CREDITS", "Built at SpeedHacks. Extended since."),
  card(128, 310, 772, 590),
  label("THE ORIGINAL PROJECT", 168, 346, 700),
  t("SpeedHacks · SF Tech Week 2026", 168, 394, 700, 50, 40, "ink", "display", { bold: true }),
  t("Eleyn Xiong · Sriya Sthanikam · Anika Lakhani", 168, 458, 700, 40, 30, "soft"),
  t(original[0]!, 168, 530, 692, 120, 26, "muted"),
  t("github.com/Anika-Lakhani/speedhacks-hackathon26", 168, 836, 700, 32, 24, "cyan", "mono"),
  arrow(916, 605, 88),
  card(1020, 310, 772, 590, "cyan"),
  label("THIS VERSION", 1060, 346, 700, "cyan"),
  t("An extension by Anika Lakhani", 1060, 394, 700, 50, 40, "ink", "display", { bold: true }),
  ...extension.flatMap((text, i) => [
    icon("circle-check", 1060, 478 + i * 76, 32, "mint"),
    t(text, 1108, 474 + i * 76, 652, 40, 26, "soft"),
  ]),
  t("github.com/Anika-Lakhani/swarmshield", 1060, 836, 700, 32, 24, "cyan", "mono"),
]);

const components: [string, string, string][] = [
  [
    "Demo customer sites",
    "3 real apps (shop, SaaS, CMS) with 9 weaknesses, invented data only",
    "sites/",
  ],
  [
    "Keewano event store",
    "Per-customer tables, schema-validated ingest, write-once evidence, sliced reads",
    "keewano/",
  ],
  [
    "Security memory",
    "customer-X.md per tenant, plus privacy-gated shared-intelligence.md",
    "memory/",
  ],
];
const harness: [string, number, Variant][] = [
  ["Planner (Gemini)", 290, "chip"],
  ["Behaviour checks", 290, "chip"],
  ["Verifier", 170, "chip-mint"],
  ["Approval gate", 250, "chip"],
  ["Patch + re-attack", 300, "chip"],
];
// Arrows between the harness and the components above it.
const flows: [number, string, Tone, "up" | "down", "left" | "right"][] = [
  [368, "marked probes", "cyan", "up", "right"],
  [900, "event history", "cyan", "down", "left"],
  [1020, "verdicts", "mint", "up", "right"],
  [1552, "context", "cyan", "down", "right"],
];
add("architecture", "Appendix — Architecture", "corner", [
  ...header("ARCHITECTURE", "One loop, four components."),
  ...components.flatMap(([name, desc, dir], i) => {
    const x = 128 + i * 592;
    return [
      card(x, 300, 480, 240),
      t(name, x + 24, 324, 432, 40, 32, "ink", "display", { bold: true }),
      t(desc, x + 24, 372, 432, 100, 24, "muted"),
      t(`${dir} · {mint:built}`, x + 24, 484, 432, 32, 24, "muted", "mono"),
    ];
  }),
  arrow(612, 420, 100),
  t("events", 612, 372, 104, 32, 24, "muted", "mono", { align: "center" }),
  arrow(1204, 420, 100),
  t("slices", 1204, 372, 104, 32, 24, "muted", "mono", { align: "center" }),
  ...flows.flatMap(([x, text, tone, dir, side]) => [
    dir === "up"
      ? l(x, 636, 0, -88, tone, true, { width: 3 })
      : l(x, 548, 0, 88, tone, true, { width: 3 }),
    t(text, side === "right" ? x + 16 : x - 260, 572, 244, 32, 24, "muted", "mono", {
      align: side === "right" ? "left" : "right",
    }),
  ]),
  card(128, 640, 1664, 252, "cyan"),
  t("Attack harness", 160, 664, 400, 40, 32, "ink", "display", { bold: true }),
  t("attack/ · {mint:built}", 432, 670, 400, 32, 24, "muted", "mono"),
  ...harness.flatMap(([name, w, variant], i) => {
    const x = 160 + harness.slice(0, i).reduce((sum, [, cw]) => sum + cw + 64, 0);
    return [
      card(x, 720, w, 52, variant),
      t(name, x, 729, w, 32, 24, "ink", "mono", { align: "center" }),
      ...(i < harness.length - 1 ? [arrow(x + w + 16, 746, 32)] : []),
    ];
  }),
  t(
    "Budgets and allowlists enforced in code · every run stamped with code + knowledge version · replay from evidence",
    160,
    808,
    1600,
    32,
    24,
    "muted",
  ),
  foot("All four components are built and run in our repo today."),
]);

add("sources", "Appendix — Sources", "corner", [
  ...header("APPENDIX", "Sources"),
  ...[
    "Pentest market: P&S Intelligence (~$2.1B 2025 → ~$4.7B 2030); MarketsandMarkets (~$2.0B 2025 → ~$4.4B 2031)",
    "Breach & attack simulation: TBRC (~$0.93B 2025, ~36% CAGR); Astute Analytica (~$0.57B 2025, ~40% CAGR)",
    "Pentest timing/cost: Edgescan (4–7 week lead times); Triaxiom (4–6 weeks end to end); Cobalt (~3.1 weeks to results); Synack (~$18K average)",
    "Testing cadence: Fortra/Core Security 2024; Horizon3.ai (49% test once a year or less)",
    "Exploitation speed: Verizon DBIR 2025 (median time to mass exploitation: 0 days); Synack 2026 (window narrowed to hours)",
    "AI-generated code: Veracode 2025 GenAI Code Security Report (45%)",
    "SOC 2 demand: industry surveys (85–95% of enterprise buyers)",
    "SaaS company counts: Latka / Ascendix (~12–17K US)",
  ].flatMap((text, i) => [
    t(text, 128, 300 + i * 82, 1664, 74, 24, "muted"),
    l(128, 372 + i * 82, 1664),
  ]),
]);

export const deck = scenes;
