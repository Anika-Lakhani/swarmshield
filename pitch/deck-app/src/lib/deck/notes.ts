// Speaker notes, one entry per slide, in the same order as scenes.ts.
export const speakerNotes = [
  // hook
  "Congrats — you just raised your Series A. Bigger office, real benefits, and your first enterprise customer. And then their security team sends you a 200-question questionnaire. That's the moment we built SwarmShield for.",
  // problem
  "Your first enterprise deal is usually the first time you have to take security seriously — 85 to 95 percent of enterprise buyers require SOC 2. So you hire one security person. Realistically, they can run one pentest a year: it takes six to ten weeks from booking to report and costs around eighteen thousand dollars. Meanwhile your engineers ship every day, increasingly with AI — and Veracode found 45% of AI-generated code has security flaws.",
  // gap
  "Attackers move in hours — Verizon found the median time from a vulnerability's disclosure to mass exploitation is zero days. Defenders test once a year — about half of companies pentest once a year or less. That gap is the problem we're solving.",
  // solution
  "SwarmShield turns that once-a-year pentest into a background process. Every time you ship, it decides what changed, safely tests it the way an attacker would, and verifies whether the weakness is real. Your first finding arrives minutes after a deploy instead of six to ten weeks later — and your security person spends about fifteen minutes reviewing each finding instead of a week scoping and triaging a report. That includes setup and review time — we're not hiding the human part. And here's why we're different: we're building an industry-wide intelligence layer. Every verified finding, scrubbed of anything that identifies the customer, becomes a lesson that tests every other customer. Combined with our proprietary data flywheel — every run's events, verdicts, and evidence — SwarmShield gets smarter over time. A pentest firm starts from zero on every engagement. We never do.",
  // how
  "Here's the loop. A code change ships. An AI planner reads what changed and what we already know about this customer, and picks the tests most worth running. A probe engine sends safe, clearly marked requests from the scanner's own test accounts. Then — and this is the important part — a deterministic verifier, not the AI, decides whether the weakness is real. You get the finding and a drafted fix, and generalized, privacy-scrubbed lessons go to every other customer. AI decides what to test. Code decides what's real.",
  // built
  'Under the hood: Keewano stores every event and each customer\'s security memory. An AI planner ranks scenarios from a fixed catalog — it returns scenario IDs, not code. A probe engine executes only allowlisted, benign requests, and a deterministic verifier decides from what the app actually does. Budgets are enforced in code, not in the prompt, and nothing becomes "verified" — and no patch deploys — without a human. Every confirmed finding can be replayed from its stored evidence. Gemini plans the tests and drafts the patches.',
  // roadmap
  "Here's what's real today: SwarmShield finds weaknesses on every change, proves each one with real requests, drafts a code patch, and after a human approves it, proves the fix worked. To be transparent about what's still demo: the targets are three apps we built with real vulnerable code and invented data, patches deploy to an in-memory copy rather than opening a pull request, and it's a single planner agent rather than a full parallel swarm. Next: fix pull requests on your own repos. The vision is a fully autonomous loop: find, fix, verify, and learn.",
  // market
  "Our customer is a Series A to C B2B SaaS company at its first enterprise deal — starting with fintech and healthtech. The buyer is that first security hire, or the CTO before one exists. Pentesting and attack simulation together are about a three-billion-dollar market today, heading toward eight billion by 2030. Our serviceable market is roughly fifteen thousand US SaaS companies at about thirty thousand a year — around 450 million. And the timing is right: AI made shipping ten times faster, and security didn't keep up.",
  // close
  "Attackers move in hours. With SwarmShield, so do defenders. A security team of one gets a swarm. Thank you.",
  // sources (appendix)
  "",
];
