# VAmPI target

[VAmPI](https://github.com/erev0s/VAmPI) by erev0s (MIT): a deliberately vulnerable REST API
built to benchmark API security tools. SwarmShield did not write it; that's the point.

```sh
uv run python -m swarm setup vampi     # clone at the pinned commit + install in .venv/
uv run python -m swarm run vampi       # attack, heal; add --approve to write the PR
```

- `target.yaml`: pinned commit, port, scope, the 6 scenarios and where each fix belongs.
- `serve.py`: starts VAmPI on `127.0.0.1` with Flask's debugger off (upstream's `app.py` binds
  `0.0.0.0` with the debugger on) and reseeds its demo users on every start.
- `upstream/`, `work/`, `.venv/` are gitignored. `work/` is the git worktree the healers patch,
  one `swarmshield/mission-<id>` branch per mission.
