# SwarmShield: Demo Video Script

**Target length:** about 4:45 (hard limit 5:00), roughly 680 spoken words at a relaxed pace.
**Format:** deck, then the live dashboard across all three demo apps, then the deck again.
Screen-record the deck in Present mode and the dashboard in a browser.
**Speakers:** written for one narrator. To split it: Anika (slides 1–4), Eleyn (live demo),
Sriya (slides 5–8). Adjust to who built what.

`[SLIDE]` = what's on screen · `[DO]` = action during recording · spoken lines are plain text.
Fill every `[X]` with a real number from your rehearsal run.

---

## Before you hit record

- [ ] Start the dashboard from the repo root. All three demo apps run inside it; nothing else
  needs to be running.
  ```bash
  SWARMSHIELD_SHARE_MODE=auto uv run --env-file .env uvicorn dashboard.app:create_demo_app --factory --port 8000
  ```
  `.env` holds `GEMINI_API_KEY`. Without it the dashboard uses the offline planner and the
  hand-written reference patches. If so, say "offline planner" out loud; don't hide it.
- [ ] Each customer starts with one weakness switched on: customer-a's order IDOR, customer-b's
  cross-company account read, customer-c's search SQL injection.
- [ ] Rehearse the whole demo once (a → b → c). Note the seconds from **Run security scan** to the
  first finding; that's `[X]`. Offline it's about 5 seconds; Gemini adds planning time.
- [ ] **Reset after rehearsing.** A run writes to the checked-in `memory/` pages and patches the
  running apps in memory. Stop the server, then:
  ```bash
  git checkout -- memory/ && git clean -fdq memory/
  ```
  Restart the server so the recording starts clean.
- [ ] Deck open in Present mode in a second window. Browser zoom around 110% so the proof steps
  and diff are readable.

---

## Timing

| Time | Section | Screen |
|---|---|---|
| 0:00–0:15 | Hook | Slide 1 |
| 0:15–0:45 | Problem | Slide 2 |
| 0:45–1:10 | Solution | Slide 3 |
| 1:10–1:25 | How it works | Slide 4 |
| 1:25–2:35 | **Demo 1:** customer-a, find → prove → patch → re-prove | Dashboard |
| 2:35–3:05 | **Demo 2:** customer-b, the lesson travels | Dashboard |
| 3:05–3:30 | **Demo 3:** customer-c, a different class of bug | Dashboard |
| 3:30–3:55 | How we built it | Slide 5 |
| 3:55–4:15 | What's real today | Slide 6 |
| 4:15–4:35 | Market | Slide 7 |
| 4:35–4:45 | Close | Slide 8 |

---

## Script

### 0:00 Hook
`[SLIDE 1: click through the three lines, then the punchline]`

Congrats, you just raised your Series A. New office. Dental insurance. Your first enterprise deal.
…And a two-hundred-question security questionnaire.

### 0:15 Problem
`[SLIDE 2]`

Enterprise buyers require SOC 2, so you hire one security person, and they can afford one
pentest a year: six to ten weeks, about eighteen thousand dollars. Meanwhile you ship every day,
and nearly half of AI-written code has security flaws. Attackers move in hours. Defenders test
once a year.

### 0:45 Solution
`[SLIDE 3]`

SwarmShield turns that annual pentest into a background process. It attacks every release,
proves what's real, drafts the fix, and proves the fix worked. And every lesson it learns tests
every other customer, so it gets smarter with each run. A pentest firm starts from zero every
time. We never do.

### 1:10 How it works
`[SLIDE 4]`

The rule that runs the whole system: AI decides what to test. Code decides what's real. Let me
show you on three different apps.

### 1:25 Demo 1: customer-a, an online shop
`[DO: switch to the dashboard home page. Point at the three customers, all marked live.]`

These are three real web apps we built as training targets: a shop, a SaaS dashboard and a
content site. Each one shipped a bad deploy.

`[DO: open customer-a. Point at the "real app · behaviour-verified" chip. Click **Run security scan** and start the stopwatch.]`

I hit Run. The planner reads this customer's security memory and the shared lessons, then
picks what to test.

`[DO: point at the finding when it lands]`

One finding: customers can read other customers' orders. That took `[X]` seconds.

`[DO: expand **How it was proven**]`

And here's why you can trust it. SwarmShield used two test accounts the customer gave it. The
owner logs in and reads their own order, which is the control. Then a second account requests
the same order, and gets it. That's a real request against the real app, not a guess from a
model.

`[DO: click **Propose code fix**. Scroll so the diff is visible.]`

Now the fix. SwarmShield finds the exact function and drafts a patch. Code checks it before I
ever see it: it touches only that function, adds no imports, calls nothing dangerous. Here's the
diff: it removes the branch that skipped the ownership check.

`[DO: click **Approve & deploy patch**]`

I approve, it redeploys, and it attacks again.

`[DO: point at the result line]`

Not reproduced. And the other three checks didn't change, so the patch broke nothing. If it had
failed or caused a regression, SwarmShield would have rolled it back on its own. Found, proven,
fixed, and proven fixed.

### 2:35 Demo 2: customer-b, the lesson travels
`[DO: scroll down to Shared intelligence. Point at SI-object_access_authz and its sources count.]`

That finding just became an anonymised lesson in the shared intelligence layer: "records fetched
by ID without an ownership check." No customer data, just the pattern.

`[DO: open customer-b, click **Run security scan**, point at the finding]`

customer-b is a different app: a multi-tenant SaaS dashboard. Same class of mistake, different
shape: one company can read another company's billing account. The planner had the shared
lesson in hand when it planned this run, and the lesson's source count goes up, because two
independent apps have now confirmed it.

### 3:05 Demo 3: customer-c, a different class of bug
`[DO: open customer-c, click **Run security scan**, expand **How it was proven**]`

And it's not one trick. customer-c is a content site, and the bug is SQL injection in search.
The proof is three requests: a term that matches nothing returns nothing. The same term plus an
always-true condition returns five articles, including two unpublished drafts. Plus an
always-false condition, nothing again. The only explanation is that the input is running as
SQL.

`[OPTIONAL if under time: click **Propose code fix**, then **Approve & deploy patch**]`
Same loop: the patch swaps in a parameterised query, and the re-attack comes back clean.

### 3:30 How we built it
`[SLIDE 5]`

Under the hood, the AI never touches anything directly. It picks from allowlisted scenarios,
budgets are enforced in code, and every check refuses anything that isn't a local test target.
Every event lands in a per-customer store that no query can cross, and every finding replays
from stored evidence. We even test the verifier against an app that lies about its own
configuration, and the verdicts still come out right.

### 3:55 What's real today
`[SLIDE 6]`

To be clear about what's real: everything you just saw runs end to end today. The attacks are
real requests against real apps with real vulnerable code, and the patches are real code
changes. What's still demo: those apps are our own training targets with invented data, the
patches deploy to an in-memory copy rather than opening a pull request, and it's one planner
agent rather than a full parallel swarm. Next: fix PRs on your actual repo, approved by a human.

### 4:15 Market
`[SLIDE 7]`

We sell to Series A-to-C B2B SaaS at their first enterprise deal, starting with fintech and
healthtech. Pentesting and attack simulation is about a three-billion-dollar market today,
heading to eight billion by 2030. AI made shipping ten times faster; security didn't keep up.

### 4:35 Close
`[SLIDE 8]`

Attackers move in hours. With SwarmShield, so do defenders. A security team of one gets a swarm.

---

## Notes

- **Keep the "What's real today" lines** even if you cut for time: training-target apps with
  invented data, in-memory deploys, one planner agent. Also say "offline planner" if Gemini
  isn't on.
- **If you're over 5:00, cut in this order:** the optional customer-c patch → the lying-app line
  on slide 5 → the rollback sentence in Demo 1 → the second sentence of the Solution.
- **If something goes wrong live:** every customer page has a reset (`POST /api/customer/<id>/reset`)
  that restores the original code and flags. Restarting the server also works.
- **The deck is out of date on two points.** Slide 6 still lists auto-fix as "Next" and says the
  weaknesses are simulated. Suggested slide 6 TODAY card: "Finds, proves and patches real
  vulnerabilities in our demo apps on every change, with human approval." NEXT card: "Fix pull
  requests on your own repo."
