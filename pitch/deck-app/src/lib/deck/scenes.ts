import { speakerNotes } from "./notes";
export type Tone = "ink" | "muted" | "cyan" | "coral" | "mint" | "panel" | "border" | "bg";
export type Element = {
  kind: "text" | "rect" | "ellipse" | "line" | "table";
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
  align?: "left" | "center";
  dashed?: boolean;
  arrow?: boolean;
  reveal?: number;
  rows?: string[][];
  opacity?: number;
};
export type Scene = { id: string; title: string; notes: string; elements: Element[] };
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
const r = (
  x: number,
  y: number,
  w: number,
  h: number,
  fill: Tone = "panel",
  tone: Tone = "border",
  dashed = false,
): Element => ({ kind: "rect", x, y, w, h, fill, tone, dashed });
const l = (
  x: number,
  y: number,
  w: number,
  h = 0,
  tone: Tone = "border",
  arrow = false,
): Element => ({ kind: "line", x, y, w, h, tone, arrow });
const header = (title: string): Element[] => [
  t("SWARMSHIELD", 96, 66, 500, 38, 24, "cyan", "mono"),
  t(title, 96, 160, 1728, 175, 68, "ink", "display", { bold: true }),
];
const foot = (text: string) => t(text, 96, 995, 1728, 45, 16, "muted");
const motif = (): Element[] =>
  Array.from({ length: 34 }, (_, i) => {
    const x = 1240 + ((i * 137) % 570),
      y = 190 + ((i * 97) % 650);
    return {
      kind: "ellipse",
      x,
      y,
      w: i % 5 === 0 ? 8 : 4,
      h: i % 5 === 0 ? 8 : 4,
      fill: i % 4 === 0 ? "cyan" : "muted",
      tone: "bg",
      opacity: 0.32,
    } as Element;
  }).concat([
    l(1377, 287, 137, 97),
    l(1514, 384, 137, 97),
    l(1345, 675, 137, -140),
    l(1482, 535, 137, 97),
  ]);
const scenes: Scene[] = [];
function add(id: string, title: string, elements: Element[]) {
  scenes.push({ id, title, notes: speakerNotes[scenes.length] ?? "", elements });
}
add("hook", "Hook", [
  ...motif(),
  t("SWARMSHIELD", 96, 96, 700, 45, 28, "cyan", "mono"),
  t("Congrats on your Series A. 🎉", 96, 248, 1728, 115, 72, "ink", "display", { bold: true }),
  t("New office.", 100, 423, 1200, 65, 44, "ink", "body", { reveal: 1 }),
  t("Dental insurance.", 100, 511, 1200, 65, 44, "ink", "body", { reveal: 2 }),
  t("Your first enterprise deal.", 100, 599, 1500, 65, 44, "ink", "body", { reveal: 3 }),
  t("…and a 200-question security questionnaire.", 96, 769, 1650, 200, 80, "coral", "display", {
    bold: true,
    reveal: 4,
  }),
]);
add("problem", "Problem", [
  ...header("Enterprise deals come with enterprise security."),
  ...[
    ["85–95%", "of enterprise buyers require SOC 2"],
    ["1", "— your first security hire is a team of one"],
    ["1×/year", "— the pentest they can afford: 6–10 weeks, ~$18K"],
    ["45%", "of AI-written code contains security flaws — and you ship daily"],
  ].flatMap(([num = "", label = ""], i) => {
    let x = 96 + (i % 2) * 900,
      y = 372 + Math.floor(i / 2) * 224;
    return [
      t(num, x, y, 760, 112, 96, "cyan", "display", { bold: true }),
      t(label, x, y + 118, 780, 94, 32),
      l(x, y + 211, 780),
    ];
  }),
  r(96, 869, 1728, 91, "panel", "coral"),
  t(
    "Attackers move in hours. Defenders test once a year.",
    125,
    886,
    1670,
    64,
    44,
    "coral",
    "display",
    { bold: true },
  ),
  foot(
    "Sources: industry SOC 2 surveys; Edgescan, Triaxiom, Synack (pentest timing/cost); Veracode 2025 GenAI Code Security Report.",
  ),
]);
add("solution", "Solution + Time Saved", [
  ...header("Turn your annual pentest into a background process."),
  t(
    "SwarmShield safely attacks every release and tells you what to fix — in minutes, not months.",
    96,
    344,
    1660,
    100,
    38,
    "muted",
  ),
  {
    kind: "table",
    x: 96,
    y: 495,
    w: 1728,
    h: 400,
    rows: [
      ["", "Annual pentest", "SwarmShield"],
      ["First finding", "6–10 weeks", "Minutes after deploy"],
      ["Coverage", "Once a year", "Every release"],
      ["Your team's time", "~40 hrs scoping + triage*", "~1 hr setup + ~15 min per finding"],
    ],
  },
  foot(
    "*Team estimate. Pentest timing: 4–7 week lead times + ~3 weeks to results (Edgescan, Cobalt).",
  ),
]);
const loopNames = ["Code change", "AI plans", "Safe probe", "Verifier", "Learn & share"];
const loopDescriptions = [
  "a new release ships",
  "picks what's most worth testing",
  "marked, sandboxed test requests",
  "confirms what's actually exploitable",
  "findings to you; lessons to every customer",
];
add("how", "How It Works", [
  ...header("How it works"),
  ...loopNames.flatMap((name, i) => {
    let x = 96 + i * 352;
    return [
      r(x, 375, 316, 230, "panel", i === 3 ? "mint" : "border"),
      t(name, x + 24, 412, 268, 54, 30, i === 3 ? "mint" : "cyan", "mono", { bold: true }),
      t(loopDescriptions[i] ?? "", x + 24, 490, 268, 102, 28),
      ...(i < 4 ? [l(x + 319, 485, 29, 0, "cyan", true)] : []),
    ];
  }),
  l(1662, 605, 0, 74, "cyan"),
  l(253, 679, 1409, 0, "cyan"),
  l(253, 605, 0, 74, "cyan", true),
  t("shared intelligence", 1390, 725, 405, 45, 24, "muted", "mono"),
  ...[0, 1, 2].flatMap((i) => [
    l(1630, 770, -185 + i * 150, 30, "border"),
    r(1230 + i * 200, 809, 185, 68, "panel"),
    t("other customer", 1240 + i * 200, 821, 165, 56, 24, "muted", "mono"),
  ]),
  t(
    "AI decides what to test. Code decides what's real.",
    96,
    930,
    1728,
    85,
    52,
    "cyan",
    "display",
    { bold: true },
  ),
]);
add("built", "How We Built It", [
  ...header("How we built it"),
  ...["Keewano", "Planner", "Probe engine", "Deterministic verifier"].flatMap((name, i) => {
    const x = 96 + i * 440;
    return [
      r(x, 337, 400, 142),
      t(name, x + 22, 365, 356, 55, 30, "cyan", "mono", { bold: true }),
      ...(i === 0
        ? [t("memory & event log", x + 22, 424, 356, 40, 26, "muted")]
        : i === 1
          ? [t("(Claude[ / Darwin])", x + 22, 424, 356, 40, 26, "muted", "mono")]
          : []),
      ...(i < 3 ? [l(x + 403, 408, 34, 0, "cyan", true)] : []),
    ];
  }),
  l(1630, 479, 0, 45, "cyan"),
  l(296, 524, 1334, 0, "cyan"),
  l(296, 479, 0, 45, "cyan", true),
  ...[
    "Scenario + target allowlists — the AI can't invent attacks or targets",
    "Hard budgets enforced in code — 12 scenarios, 120 s, $1 per run",
    "Four verdicts: confirmed · not reproduced · inconclusive · blocked — ambiguous never counts as a pass",
    'Human approval before any finding is "verified"',
    "Every finding replays from stored evidence",
  ].flatMap((text, i) => [
    r(98, 594 + i * 81, 12, 12, "cyan", "cyan"),
    t(text, 132, 580 + i * 81, 1120, 77, 28),
  ]),
  r(1340, 584, 484, 122),
  t("Keewano", 1364, 601, 430, 36, 28, "cyan", "mono", { bold: true }),
  t("per-customer event store and security memory", 1364, 644, 430, 60, 24, "muted"),
  r(1340, 716, 484, 120, "panel", "muted", true),
  t(
    "[DARWIN — planner/orchestration, if integrated; otherwise remove]",
    1364,
    737,
    436,
    86,
    24,
    "muted",
    "mono",
  ),
  r(1340, 862, 484, 120, "panel", "muted", true),
  t(
    "[SPARTA — safe testing sandboxes, if integrated; otherwise remove]",
    1364,
    883,
    436,
    86,
    24,
    "muted",
    "mono",
  ),
]);
add("roadmap", "What's Live + Path Forward", [
  ...header("Live today. Autonomous tomorrow."),
  ...[
    ["TODAY (MVP)", "Finds, proves and patches weaknesses on every change, with your approval."],
    ["NEXT", "Fix pull requests on your own repos, from a parallel swarm of agents."],
    ["VISION", "A fully autonomous loop: find → fix → verify → learn."],
  ].flatMap(([name = "", desc = ""], i) => {
    let x = 96 + i * 588;
    return [
      r(
        x,
        350,
        550,
        230,
        i === 0 ? "mint" : "panel",
        i === 0 ? "mint" : i === 1 ? "cyan" : "muted",
        i === 2,
      ),
      t(name, x + 28, 377, 494, 52, 30, i === 0 ? "bg" : i === 1 ? "cyan" : "muted", "mono", {
        bold: true,
      }),
      t(desc, x + 28, 450, 494, 112, 32, i === 0 ? "bg" : i === 1 ? "ink" : "muted"),
      ...(i < 2 ? [l(x + 552, 465, 33, 0, "cyan", true)] : []),
    ];
  }),
  r(96, 664, 1728, 337),
  t("What's still demo", 126, 693, 1600, 50, 32, "muted", "mono", { bold: true }),
  ...[
    "Targets are our own three apps: real vulnerable code, invented data",
    "Patches deploy to an in-memory copy of the app, not a pull request",
    "Single planner agent today; parallel swarm is next",
  ].map((text, i) => t(text, 126, 761 + i * 53, 1668, 48, 28, "muted", "body")),
  t(
    "Live: 9 weaknesses across 3 apps, each proven by real requests and re-proven after the fix",
    126,
    920,
    1668,
    48,
    28,
    "mint",
    "body",
  ),
]);
add("market", "Market + Customers", [
  ...header("Built for the first enterprise deal."),
  ...[
    "Series A–C B2B SaaS — the moment SOC 2 and pentests become mandatory",
    "Beachhead: fintech & healthtech (ship fast, handle sensitive data)",
    "Buyer: the first security hire — or the CTO before one exists",
  ].flatMap((text, i) => [
    r(96, 376 + i * 155, 48, 48, "panel", "cyan"),
    l(108, 388 + i * 155, 24, 24, "cyan"),
    t(text, 177, 366 + i * 155, 805, 123, 34),
    l(177, 497 + i * 155, 805),
  ]),
  { kind: "ellipse", x: 1130, y: 337, w: 650, h: 650, fill: "panel", tone: "border" },
  { kind: "ellipse", x: 1242, y: 494, w: 426, h: 426, fill: "bg", tone: "cyan" },
  { kind: "ellipse", x: 1350, y: 663, w: 210, h: 210, fill: "panel", tone: "cyan" },
  t("TAM ~$3B → ~$8B by 2030", 1090, 391, 730, 50, 30, "cyan", "display", {
    align: "center",
    bold: true,
  }),
  t("pentesting + attack simulation", 1100, 445, 720, 45, 24, "muted", "body", { align: "center" }),
  t("SAM ~$450M", 1270, 545, 368, 45, 32, "cyan", "display", { align: "center", bold: true }),
  t("~15K US SaaS companies × ~$30K/yr", 1260, 598, 388, 65, 24, "muted", "body", {
    align: "center",
  }),
  t("SOM ~$9M ARR", 1330, 715, 250, 45, 27, "cyan", "display", { align: "center", bold: true }),
  t("300 customers\nin 3 years", 1358, 766, 194, 67, 24, "muted", "body", { align: "center" }),
  t(
    "Why now: AI made shipping 10× faster. Security didn't keep up.",
    96,
    897,
    975,
    90,
    38,
    "cyan",
    "display",
    { bold: true },
  ),
  foot(
    "Sources: P&S Intelligence, MarketsandMarkets (pentesting); TBRC, Astute Analytica (BAS); Latka/Ascendix (SaaS counts). SAM/SOM are team estimates.",
  ),
]);
add("close", "Close", [
  ...motif(),
  t("SWARMSHIELD", 96, 96, 650, 45, 28, "cyan", "mono"),
  t("A security team of one gets a swarm.", 290, 337, 1340, 265, 88, "ink", "display", {
    align: "center",
    bold: true,
  }),
  t(
    "SwarmShield — continuous pentesting for every release.",
    290,
    674,
    1340,
    70,
    36,
    "cyan",
    "body",
    { align: "center" },
  ),
  r(200, 942, 1520, 64, "bg", "border", true),
  t(
    "[TEAM NAMES] · [GITHUB REPO URL] · Built at SpeedHacks, SF Tech Week 2026",
    215,
    959,
    1490,
    40,
    24,
    "muted",
    "mono",
    { align: "center" },
  ),
]);
add("sources", "Appendix — Sources", [
  ...header("Sources"),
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
    t(text, 96, 337 + i * 82, 1728, 74, 27, "muted"),
    l(96, 409 + i * 82, 1728),
  ]),
]);
export const deck = scenes;
