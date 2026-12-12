# SwarmShield: Demo Video Script

**Target length:** about 4:45 (hard limit 5:00), roughly 700 spoken words at a relaxed pace.
**Format:** deck (`pitch/deck-app`, see its README), then mission control (the swarm against
VAmPI, an app we didn't write: human approval, then autopilot as new code ships), a quick look at
our own demo apps, then the deck again. Screen-record the deck in Present mode and the dashboard
in a browser.
**Speakers:** written for one narrator. To split it: Anika (slides 1–5), Eleyn (live demo),
Sriya (slides 6–9). Adjust to who built what.

`[SLIDE]` = what's on screen · `[DO]` = action during recording · spoken lines are plain text.
Fill every `[X]` with a real number from your rehearsal run.

---

## Before you hit record

- [ ] Set up the third-party target once (clones VAmPI at a pinned commit into its own venv):
  ```bash
  uv run python -m swarm setup vampi
  ```
- [ ] Start the dashboard from the repo root. It starts VAmPI on `127.0.0.1:5051` by itself and
  resets it to upstream on every start, so a restart is all the reset you need.
  ```bash
  SWARMSHIELD_SHARE_MODE=auto uv run uvicorn dashboard.app:create_demo_app --factory --port 8000
  ```
  With no `GEMINI_API_KEY` the healers use the hand-written reference fixes and the card says
  "Drafter: reference fix". If so, say "reference fixes" out loud; don't hide it.
- [ ] Rehearse once: **Unleash the swarm** → **Approve & merge** → **Autopilot** → **Ship new code**
  twice. Note the seconds to the first finding (`[X]`, about 2 s), to all six fixed (`[Y]`, about
  17–20 s) and from a push to its merge (`[Z]`, about 8 s). The pacing is
  `SWARMSHIELD_PACE` (default 0.25 s per request, so the log is readable).
- [ ] **Restart the server after rehearsing** so the recording starts from upstream VAmPI. If you
  also rehearsed the customer pages, reset the memory pages too:
  ```bash
  git checkout -- memory/ && git clean -fdq memory/
  ```
- [ ] Deck open in Present mode in a second window. Browser zoom around 110% so the attack chains
  and diffs are readable.

---

## Timing

| Time | Section | Screen |
|---|---|---|
| 0:00–0:15 | Hook | Slide 1 |
| 0:15–0:45 | Problem + the gap | Slides 2–3 |
| 0:45–1:10 | Solution | Slide 4 |
| 1:10–1:25 | How it works | Slide 5 |
| 1:25–2:35 | **Demo 1:** the swarm vs. an app we didn't write: attack → heal → approve | Mission control |
| 2:35–3:15 | **Demo 2:** autopilot: ship new code, the swarm catches it and merges the fix | Mission control |
| 3:15–3:30 | **Demo 3:** our own apps and the shared lesson | `/customers` |
| 3:30–3:55 | How we built it | Slide 6 |
| 3:55–4:15 | What's real today | Slide 7 |
| 4:15–4:35 | Market | Slide 8 |
| 4:35–4:45 | Close | Slide 9 |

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
and nearly half of AI-written code has security flaws.

`[SLIDE 3]`

Attackers move in hours. Defenders test
once a year.

### 0:45 Solution
`[SLIDE 4]`

SwarmShield turns that annual pentest into a background process. It attacks every release,
proves what's real, drafts the fix, and proves the fix worked. And every lesson it learns tests
every other customer, so it gets smarter with each run. A pentest firm starts from zero every
time. We never do.

### 1:10 How it works
`[SLIDE 5]`

The rule that runs the whole system: AI decides what to test. Code decides what's real. And
the best proof is an app we didn't write.

### 1:25 Demo 1: the swarm vs. an app we didn't write
`[DO: switch to mission control (http://localhost:8000). Point at the target card.]`

This is VAmPI, an open-source REST API by someone else, running locally, untouched. We've never
seen its bugs from the inside.

`[DO: click **Unleash the swarm** and let the board fill in]`

A scout maps all fourteen endpoints from the spec, and the orchestrator hands the work to four
specialists: access control, injection, authentication and data exposure. They attack in
parallel, each with its own throwaway accounts, and every request lands in the live log.

`[DO: point at the first finding card as it pops in]`

First proven bug in `[X]` seconds. Here's the attack chain, in plain English: the swarm signed up
Ann and Ben, Ann stored a private book, Ben asked for it by title, and the API handed it over.
Real requests, not a guess from a model.

`[DO: point at the heal chips filling in on the cards]`

Now the healer team. A drafter writes the fix to the one function at fault, a reviewer checks
it against code rules, a tester turns the proof into a regression test that must fail on the
old code, and a verifier restarts the app and attacks it again. All six bugs, proven and fixed
in `[Y]` seconds.

`[DO: click **Approve & merge**, then open **Show the full diff** on the PR card]`

I approve once. The fixes merge, one commit per bug, each with its proof and its test, and the
app redeploys.

### 2:35 Demo 2: autopilot, as new code ships
`[DO: scroll to the top. Flip the merge switch to **Autopilot**. Click **Ship new code**.]`

But apps don't stand still. This button simulates a developer push: "add account details to
the user directory." The swarm starts on its own.

`[DO: open **View the developer's change** on the release banner, then point at the finding]`

The push leaks every user's password. The swarm goes straight for the code that changed, proves
the leak, and the healers fix it. Every earlier regression test must still pass, and because
every check passed, autopilot merges it alone, `[Z]` seconds after the push. If anything had
failed, it would have stopped and waited for a person.

`[DO: tick **Keep shipping**. Let the next push run. Point at the Scout line in the log.]`

The next push is a "refactor" that quietly undoes an earlier fix. The scout runs the regression
suite first and flags it before an attacker could: one test failing. Caught, fixed, merged.
That's the release timeline: every push, proven and fixed in seconds.

`[DO: untick **Keep shipping**.]`

### 3:15 Demo 3: our own apps and the shared lesson
`[DO: click **Our three demo apps**. Open customer-a, **Run security scan**, point at the finding, then at Shared intelligence.]`

It also works on our own three apps: a shop, a SaaS dashboard and a content site. And every
proven bug becomes an anonymised lesson in shared intelligence, so the next customer's swarm
starts out knowing it.

### 3:30 How we built it
`[SLIDE 6]`

Under the hood, the AI never touches anything directly. Agents pick from allowlisted scenarios,
budgets are enforced in code, and every check refuses anything that isn't a local test target.
The agents coordinate through one event log, which is also what the healers reason over.
Every event lands in a per-customer store that no query can cross, and every finding replays
from stored evidence. We even test the verifier against an app that lies about its own
configuration, and the verdicts still come out right.

### 3:55 What's real today
`[SLIDE 7]`

To be clear about what's real: everything you just saw runs end to end today. The attacks are
real requests against a real app someone else wrote, and the fixes are real commits with real
regression tests. What's still demo: the developer pushes are simulated, and fixes merge into a
local branch rather than opening a GitHub pull request. Next: real pushes and pull requests on
your own repos.

### 4:15 Market
`[SLIDE 8]`

We sell to Series A-to-C B2B SaaS at their first enterprise deal, starting with fintech and
healthtech. Pentesting and attack simulation is about a three-billion-dollar market today,
heading to eight billion by 2030. AI made shipping ten times faster; security didn't keep up.

### 4:35 Close
`[SLIDE 9]`

Attackers move in hours. With SwarmShield, so do defenders. A security team of one gets a swarm.

---

## Notes

- **Keep the "What's real today" lines** even if you cut for time: simulated pushes, local
  merges. Also say "reference fixes" if Gemini isn't on.
- **If you're over 5:00, cut in this order:** Demo 3 → the lying-app line on slide 6 → the
  Keep shipping push in Demo 2 → the second sentence of the Solution.
- **If something goes wrong live:** **Reset to upstream** on mission control (or restarting the
  server) puts VAmPI back as published. Customer pages have their own reset
  (`POST /api/customer/<id>/reset`).
- **Pushes cycle** through `targets/vampi/pushes.yaml`: (1) user directory leaks passwords,
  (2) "refactor" brings back the book BOLA, (3) book listing leaks secrets, (4) "perf" SQL brings
  back SQL injection. The script uses the first two.
- **The deck PDF** (`SwarmShield-Pitch.pdf`) predates the restyle and the "where we are" update. Re-export it from the deck
  app (Export → Print / PDF) before sharing.
