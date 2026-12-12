"""The Stage 1 swarm engine: attack swarms and healer teams against a configured target.

Unlike `attack/` (the hackathon harness, built around our three demo apps and their flag
registry), this package attacks an app described by a target file
(`targets/<id>/target.yaml`) that runs as its own process and is reached only over HTTP.

- `target`: the target file, plus the local runtime (git checkout, virtualenv, server).
- `log`: every agent action as an event in the event store, labelled with the agent.
- `checks`: behaviour-based checks that decide verdicts from what the app actually does.
- `attack`: the attack swarm (a recon agent plus specialist attackers working in parallel).
- `heal`: the healer team (drafter, reviewer, tester, verifier) that fixes what was proven.
- `mission`: one end-to-end run, attack -> heal -> human approval -> pull request.
"""
