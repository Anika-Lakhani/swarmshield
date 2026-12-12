<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="pitch/logo/logo-full.png">
  <img alt="SwarmShield" src="pitch/logo/logo-icon.png" width="96">
</picture>

# SwarmShield

**A security team of one gets a swarm.**

Continuous pentesting for every release: an AI plans what to test, behaviour checks prove
it, a deterministic verifier decides what's real, and every lesson makes every customer safer.

![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)
![uv](https://img.shields.io/badge/managed%20with-uv-DE5FE9)
![FastAPI](https://img.shields.io/badge/FastAPI-dashboard-009688?logo=fastapi&logoColor=white)
![Gemini](https://img.shields.io/badge/planner-Gemini-4285F4?logo=googlegemini&logoColor=white)
![Local targets only](https://img.shields.io/badge/targets-localhost%20only-2EA44F)

Built at **SpeedHacks** · SF Tech Week · October 11, 2026

[Quickstart](#-quickstart) · [How it works](#-how-it-works) · [Real vs simulated](#-real-vs-simulated) · [Repo map](#-repo-map) · [Safety model](#-safety-model) · [Status](#-status)

📄 [**Pitch deck (PDF, hackathon version)**](SwarmShield-Pitch.pdf) · 🖥️ [Editable deck](pitch/deck-app/) · 🏁 [Original hackathon repo](https://github.com/Anika-Lakhani/speedhacks-hackathon26)

</div>

---

## ✨ Why

You just closed your first enterprise deal, and their security team sends a 200-question
questionnaire. A traditional pentest has weeks of lead time and tests one snapshot of your code.
SwarmShield tests **every release**, in minutes, and **learns across customers** without
sharing anyone's data.

## 🔁 How it works

```mermaid
flowchart LR
    A["🚀 Code change<br/>a release ships"] --> B["🧠 AI plans<br/>Gemini picks what's<br/>most worth testing"]
    B --> C["🎯 Behaviour checks<br/>log in as test accounts,<br/>control + attack"]
    C --> D["⚖️ Verifier<br/>code, not AI, decides<br/>from what the app did"]
    D --> E["📝 Customer memory<br/>findings, regression<br/>tests, next tests"]
    E --> F["🌐 Shared intelligence<br/>privacy-scrubbed lessons"]
    F -. "next run, every customer" .-> B
```

> **AI decides what to test. Code decides what's real.** The planner only picks scenario IDs
> from a catalog; a deterministic verifier decides every verdict from observed behaviour before
> anything counts as a finding.

**How a finding is proven.** Against a real app, each scenario runs a short scripted check with
the customer's pentest accounts, the way a human tester would. For the IDOR, it logs in as the
owner, reads the order (the control), logs in as a second account and asks for the same order
(the attack). For the weak password reset, it requests resets for its own mailbox on either side
of the victim's request, predicts the victim's token, sets a new password, and proves the
takeover by logging in. The verifier never reads the site's own "am I vulnerable?" flags; a test
feeds it a site that lies about every flag and every verdict still comes out right.

**The swarm (Stage 1).** The [`swarm/`](swarm/) engine attacks an app described by a target file
(`targets/<id>/target.yaml`: where it comes from, how to reach it, what's in scope, which
scenarios to run and where each fix belongs). Attackers and healers coordinate through the event
log rather than by talking to each other: every request, verdict, shared fact and healer step is
an event in the store, labelled with the agent that produced it, so any run can be audited and
replayed. Guardrails stay in code: localhost only, allowed verbs only, out-of-scope paths
refused, a request cap per check and a shared budget per mission, secrets redacted from stored
evidence, and fixes to the same file verified one at a time.

**The self-improving loop, in one example:** customer-a ships a change that breaks order
ownership. SwarmShield confirms an IDOR, records it in `customer-a.md` with a regression test,
and generalizes it into a tenant-neutral lesson. On customer-b's next run, the planner already
knows to check object-level authorization, confirms a BOLA, and the shared lesson's confidence
goes up because two independent customers reproduced it.

## 🚀 Quickstart

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```sh
uv sync                      # create .venv and install everything
uv run pytest                # 540+ tests
```

**Run the full demo.** Set up the third-party target once, then start the dashboard. Our three
demo apps run inside it, and it starts and stops the target for you:

```sh
uv run python -m swarm setup vampi   # clones VAmPI at a pinned commit, installs it in its own venv
SWARMSHIELD_SHARE_MODE=auto uv run uvicorn dashboard.app:create_demo_app --factory --port 8000
```

For the live Gemini planner and patcher, put `GEMINI_API_KEY=...` in a `.env` file at the repo
root (it's gitignored) and add `--env-file .env` after `uv run`. Without it, the dashboard uses a
deterministic planner and hand-written reference patches.

### ⚡ The one-minute demo: an app we didn't write

Open <http://localhost:8000> and press **Unleash the swarm**. The target is
[VAmPI](https://github.com/erev0s/VAmPI), an open-source, deliberately vulnerable REST API by
erev0s, running on `127.0.0.1` as its own process. In about 20 seconds:

1. **Scout** maps its 14 endpoints from the OpenAPI spec; the orchestrator hands scenarios to
   four specialists (**Breaker**, **Injector**, **Prober**, **Sifter**), who attack in parallel
   with their own throwaway accounts. Every request streams into the live log under its agent.
2. Findings pop in as they're proven, each with its attack chain in plain English, e.g. *Signed
   up Ann and Ben → Ann stored a private book → Ben asked for it by title → the API handed Ben
   Ann's secret.* All 6 of VAmPI's targeted weaknesses are proven with real requests.
3. The **healer team** takes over: the Drafter writes a fix to the one function at fault, the
   Reviewer checks it, the Tester writes a regression test that must **fail on the old code**,
   and the Verifier restarts the app, attacks it again, runs every earlier test, and commits.
4. You approve once (**Approve & merge**): the fixes merge into the deployed app and it
   restarts. One commit per fix, each with its proof, its test and its re-attack result (on
   `swarmshield/main` in `targets/vampi/work`; the PR description is saved under `.data/prs/`).

**Then keep shipping (the self-iterating loop).** Flip the merge switch to **Autopilot** and
press **Ship new code**. That simulates a developer pushing to the running app; the scripted
pushes in [`targets/vampi/pushes.yaml`](targets/vampi/pushes.yaml) either add a new bug ("add
account details to the user directory" leaks passwords) or quietly undo an earlier fix ("refactor:
simplify the book lookup" brings BOLA back). Each push starts the swarm on its own:

- Scout first runs the regression tests earlier fixes left behind ("5/6 pass; failing:
  test_VMP-BOLA-001.py"), and the orchestrator sends the specialist for the code the push touched
  in first.
- The healers fix it with the same bar as before, plus: every regression test that passed before
  the fix must still pass after it.
- Autopilot merges and redeploys **only** when every proven finding got a fully verified fix.
  Anything less is held for a human, in either mode.

Tick **Keep shipping** and it runs hands-free: push → attack → heal → merge → next push, with
each release on the timeline (proven, fixed, who merged, seconds from push to fix: about 7–9 s
per push with the demo's pacing). **Reset to upstream** starts over; every server start does too.

**AI mode and demo mode.** Both modes find the code the same way, from the source: the API
spec's `operationId` leads to the endpoint's handler, and a call graph from there gives the
candidate functions ([`swarm/locate.py`](swarm/locate.py)). A push's touched functions come from
its real `git diff`. With `GEMINI_API_KEY` set (**AI mode**), the model gets the proof plus every
candidate's code, picks the function at fault and writes the edits. Without a key (**demo
mode**), the fix comes from a hand-written reference library, used only if its function is on
the traced path. The badge on mission control shows which mode is running. In both modes the same
gate decides what merges: review, a regression test that fails before the fix, a re-attack, and
every earlier test. A test with a scripted model shows a wrong AI choice being caught and never
merged.

The CLI does the same without the UI: `uv run python -m swarm run vampi --approve` (one
mission, human gate) or `uv run python -m swarm loop vampi` (autopilot through every push).

### 🎬 Our three demo apps (about 3 minutes)

Each customer starts with one weakness switched on. Open <http://localhost:8000/customers>.

1. **customer-a (shop): find, prove, fix, prove the fix.**
   - Open customer-a and hit **Run security scan**. Within seconds: *Customers can read other
     customers' orders*.
   - Expand **How it was proven**: the owner test account reads order 1090 (control), then a
     second test account requests the same order and gets it. Five real requests against the
     real app.
   - Click **Propose code fix**. You get a diff of `get_order` that has already passed the code
     checks (stays inside the function, no new imports, no dangerous calls).
   - Click **Approve & deploy patch**. The app redeploys and is attacked again: *not
     reproduced ✓ · 3 other checks unchanged*. The `idor_orders` flag still selects the
     vulnerable build, so the patched code is what holds. A patch that fails or breaks another
     check is rolled back.
2. **customer-b (SaaS dashboard): the lesson travels.** Scroll to **Shared intelligence** and
   note `SI-object_access_authz`. Run customer-b: *One company can read another company's
   billing account*, the same class of bug in a multi-tenant shape. The shared lesson's version
   and source count go up.
3. **customer-c (content site): a different class of bug.** Run customer-c: *Search box can run
   database commands*. The proof is a three-request differential: a no-match term returns
   nothing, the same term plus an always-true condition returns 5 articles (including 2
   unpublished drafts), and an always-false one returns nothing. Propose and deploy the fix to
   swap in a parameterised query.

Each run also updates that customer's memory page (`memory/customer-*.md`) live from the event
stream.

> **Note:** demo runs write to the checked-in `memory/` pages. To start fresh, stop the server
> and run `git checkout -- memory/ && git clean -fdq memory/`. To reset just one customer's code
> and flags, `POST /api/customer/<id>/reset`.

The narrated video version is in [`pitch/demo-video-script.md`](pitch/demo-video-script.md).

<details>
<summary><b>More commands</b></summary>

```sh
# Event store (Dev B): ingestion + per-tenant read API on :4000
uv run uvicorn keewano.api:create_app --factory --port 4000

# One attack run from the CLI (Dev A), against fakes
uv run python -m attack.harness run --customer customer-a --fake --dummy-planner \
  --flag idor_orders=true --auto-approve

# Distill events into a customer page (Dev C): from fixtures or the live store
uv run python -m distill.customer_analysis --customer customer-a \
  --events fixtures/events/customer-a.jsonl --dry-run
uv run python -m distill.customer_analysis --customer customer-a --keewano http://localhost:4000

# Shared intelligence (Dev C)
uv run python -m distill.shared_updater approve --customer customer-a --class idor
uv run python -m distill.shared_updater update
uv run python -m distill.shared_updater review      # quarantine queue
uv run python -m distill.shared_updater audit       # privacy audit of the shared page

# Optional: find remediation agents for shared lessons via Darwin Search
uv run python -m distill.integrations.darwin
```

</details>

## 🗺️ Repo map

| Path | Owner | What it does |
|---|---|---|
| [`attack/`](attack/) | Dev A | Harness with budgets and approval gates, Gemini planner, probe engine, scenario catalog, verifier, Gemini fix loop |
| [`swarm/`](swarm/) | Anika | Stage 1 engine: target files, guarded agent client, behaviour checks, attack swarm, healer team, missions |
| [`targets/`](targets/) | Anika | Third-party targets (VAmPI): target file and localhost launcher; the clone itself is gitignored |
| [`dashboard/`](dashboard/) | Dev A, Anika | Mission control (`/`), plus one page per demo customer (`/customers`) |
| [`sites/`](sites/) | Dev B | Three demo customers: e-commerce, SaaS dashboard, CMS (local only) |
| [`keewano/`](keewano/) | Dev B | Per-tenant event store: ingestion, isolation, paginated read API |
| [`contracts/`](contracts/) | All | Event schema v1.1, flag registry, verdicts and evidence labels |
| [`distill/`](distill/) | Dev C | Customer-analysis agent, shared updater, privacy gates, Darwin integration |
| [`memory/`](memory/) | Dev C | `customers/customer-X.md` memory pages and `shared-intelligence.md` |
| [`docs/`](docs/) | All | Specs; start with [`swarmshield-mvp-overview.md`](docs/swarmshield-mvp-overview.md) |
| [`pitch/`](pitch/) | All | Pitch deck (editable app in `pitch/deck-app/`), demo script and logo |

## 🧠 The memory layer

Each customer gets a Markdown memory page with ten fixed sections (environment, assets and
invariants, changes, observed events, **confirmed findings**, hypotheses, prior runs,
**regression tests**, **next tests**, candidate lessons). The analysis agent updates it with
small keyed patches, never full rewrites, and every claim carries an evidence label:

| Label | Meaning |
|---|---|
| `observed` | Seen in events |
| `hypothesized` | Suggested by signals, not yet tested |
| `reproduced` | Confirmed by a swarm run |
| `verified` | Confirmed **and** approved by a human |

`shared-intelligence.md` is the network's memory: versioned lessons written from tenant-neutral
templates, scoped by weakness class, with confidence that grows only with independent
reproduction (one report = low; two customers = high).

## 🔬 Real vs simulated

| Part | What's real |
|---|---|
| **VAmPI** (third party) | Real, and not ours: [erev0s/VAmPI](https://github.com/erev0s/VAmPI) at a pinned commit, run as a separate process on `127.0.0.1` with Flask's debugger off, reached only over HTTP. The swarm proves 6 weaknesses (BOLA, password change for any user, admin via sign-up, SQL injection, passwords in a debug endpoint, username enumeration) from behaviour. VAmPI's global "vulnerable" switch stays on, and the Reviewer rejects any fix that depends on it, so every fix is a code change. Fixes are hand-written reference fixes offline, or Gemini drafts with a key. |
| **customer-a** (e-commerce) | A real FastAPI app. Each flag switches a route between its patched code and a genuinely vulnerable version: a missing ownership check (`/orders/{id}`), no attempt limiter (`/login`, `/login/verify-otp`), sequential reset tokens. |
| **customer-b** (multi-tenant SaaS) | A real FastAPI app with two tenant orgs: a missing tenant check (`/api/accounts/{id}`, BOLA), an admin list that checks login but not role (`/admin/users`), and a webhook tester that skips its outbound-URL check (SSRF). Outbound calls go through a simulated network, so the SSRF can only reach fake internal hosts and the app never opens a real socket. |
| **customer-c** (CMS) | A real FastAPI app: search that pastes input into SQL (on a private, read-only, in-memory SQLite database), comment previews without HTML encoding, and uploads whose filename picks the storage path (on an in-memory virtual filesystem, never the real disk). |
| **Simulated sites** | `FakeSite` still exists for tests and for `DemoWorld(live_sites=False)`: it answers marked probes with canned responses, and the verifier cross-checks them with the site's flag. |
| **Fix** (real apps) | A real code patch. Gemini (or a hand-written reference fix offline) drafts edits to the vulnerable function; code validates them; you review the diff and approve; the app is redeployed from the patched source and re-attacked **with the vulnerable flag still on**. |
| **Fix** (simulated sites) | Switches the endpoint's flag off and re-attacks. |
| **Planner** | Gemini when `GEMINI_API_KEY` is set; otherwise a deterministic planner. |

Behaviour checks find the real apps' weaknesses with no access to the flags. The flag registry
is still the ground truth used to **score** the verifier: all 8 flag combinations of each real
app are tested and every verdict must match.

**How a fix is proven.** "Propose code fix" sends the model only the function(s) that contain
the vulnerable code path, plus the request trail that proved the attack. Code then decides
whether the patch can run at all: every edit must land exactly once inside those functions, and
the result must parse, add no imports, functions or flag writes, and use none of a list of
dangerous names (`os`, `subprocess`, `eval`, `open`, dunders and so on). A patch that fails falls
back to the reference fix, and the dashboard says why. After you approve, the app is rebuilt
from the patched source with its flags untouched, and every scenario is re-run. The patch stays
only if the weakness is gone and no other verdict changed; otherwise it is rolled back.

**The cross-customer loop, for real.** A test runs both real apps back to back: customer-a's
IDOR is proven by behaviour and turned into a tenant-neutral lesson. customer-b's planner
receives that lesson, and its own BOLA is then proven by an actual cross-org read. Two
independent reproductions raise the lesson's confidence to high.

## 🛡️ Safety model

- **Deliberately vulnerable, strictly local.** customer-a contains real weaknesses, so it holds
  invented data only and runs in-process or on `127.0.0.1`. Behaviour checks refuse any target
  that isn't local (`localhost`, `127.0.0.1`, `*.localhost`), act only as the scanner's own
  pentest accounts, cap their requests, and use only allowed HTTP verbs. Simulated sites answer
  marked probes from fake data.
- **Third-party targets run on our terms.** VAmPI is cloned at a pinned commit into a gitignored
  folder with its own virtualenv, and started by our launcher on `127.0.0.1` with its debugger
  off. Agents act only through the swarm's own throwaway accounts (they never log in as, or
  change, an existing user), never touch out-of-scope paths such as VAmPI's database reset, and
  redact passwords and tokens from everything stored or shown.
- **Tenant isolation.** Every read is scoped to one `customer_id`; no query crosses tenants.
- **Privacy gates on shared knowledge.** Lessons are rendered from templates, never copied from
  a customer page. Candidates and output are scanned for secrets, PII, tenant identifiers and
  re-identifying details; anything suspicious is quarantined for human review. Provenance is a
  keyed token, never a customer name. Every change is audited and can be rolled back.
- **Humans stay in the loop where it matters.** Promoting a finding to `verified` needs approval;
  sharing lessons can require approval too (`SWARMSHIELD_SHARE_MODE=review`, the default).

## 🤝 Sponsor tools

| Tool | How we use it |
|---|---|
| **Darwin** | Optional, search only: for each shared lesson, finds remediation agents in Darwin's index. Only tenant-neutral, privacy-gated lesson text is sent. Found agents are listed, not run. |
| **Keewano** | The event store's interface is built to sit on Keewano; the real Keewano sink is still a stub (ingestion method and credentials pending), so the demo uses the local store. |

## 📊 Status

| Area | State |
|---|---|
| Attack harness, planner, verifier, fix loop | ✅ Built and tested |
| Dashboard, full loop with no external services | ✅ Built and tested |
| Behaviour-based checks + verifier against a real app (customer-a) | ✅ Built and tested |
| Event store: ingestion + read API | ✅ Built and tested |
| Memory layer: analysis agent, shared updater, privacy gates | ✅ Built and tested |
| customer-a demo app with real vulnerable builds | ✅ Built and tested |
| customer-b demo app (BOLA, role check, SSRF) with real vulnerable builds | ✅ Built and tested |
| customer-c demo app (SQL injection, output encoding, upload traversal) with real vulnerable builds | ✅ Built and tested |
| Code-patch fixes: draft, validate, review, deploy, re-attack, roll back | ✅ Built and tested |
| Swarm engine against a third-party app (VAmPI): parallel attackers, healer team, regression tests, local PR | ✅ Built and tested (end to end in CI) |
| Mission control UI | ✅ Built |
| Release loop: simulated developer pushes, regression suite, autopilot merge with a human fallback | ✅ Built and tested (end to end in CI) |
| Real pushes (a git webhook) and pull requests on GitHub (today: simulated pushes, a local merge + description) | 🔜 Next |
| Real Keewano sink | 🚧 Stub |

## 👥 Team

SwarmShield started at SpeedHacks (SF Tech Week, October 2026), built in a day by
**Eleyn Xiong · Sriya Sthanikam · Anika Lakhani**. The original project is at
[Anika-Lakhani/speedhacks-hackathon26](https://github.com/Anika-Lakhani/speedhacks-hackathon26).

This repo is Anika Lakhani's extension of it: real demo apps with genuinely vulnerable code,
behaviour-based checks, human-approved code patches that are re-attacked, and the editable deck.
Git history keeps everyone's original commits.

<details>
<summary><b>Contributing</b></summary>

- Python 3.12 + uv. Add dependencies with `uv add <pkg>`; commit `pyproject.toml` and `uv.lock`
  together.
- `uv run pytest` and `uv run ruff check` before pushing.
- Shared contracts (`contracts/`, page schemas) change only with sign-off from all three devs;
  log changes in `docs/CONTRACT-CHANGES-*.md`.

</details>
