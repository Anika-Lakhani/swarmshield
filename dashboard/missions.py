"""Mission control routes: start a swarm mission against a target, watch it live, approve.

    GET  /api/targets                     configured targets and whether each is set up
    POST /api/missions        {target}    start a mission (one at a time)
    GET  /api/missions/{id}?since=N       live state + feed lines from N
    POST /api/missions/{id}/approve       the human gate: open the (local) pull request
    GET  /api/missions/{id}/events        the mission's events from the store, by agent
"""

from collections import Counter

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from swarm.mission import MissionControl
from swarm.target import TargetError, TargetRuntime, list_targets, load_target


class StartBody(BaseModel):
    target: str = "vampi"


def register_mission_routes(app: FastAPI, control: MissionControl) -> None:
    def mission(mission_id: str):
        m = control.missions.get(mission_id)
        if m is None:
            raise HTTPException(404, f"unknown mission '{mission_id}'")
        return m

    @app.get("/api/targets")
    def targets():
        out = []
        for tid in list_targets():
            t = load_target(tid)
            out.append({
                "id": t.id, "name": t.name, "description": t.description, "author": t.author,
                "upstream": t.upstream.removesuffix(".git"), "license": t.license,
                "commit": t.pinned_commit[:7], "base_url": t.base_url,
                "scenarios": len(t.scenarios), "ready": TargetRuntime(t).is_installed(),
                "setup": f"uv run python -m swarm setup {t.id}",
            })
        return {"targets": out}

    @app.post("/api/missions")
    def start(body: StartBody):
        if body.target not in list_targets():
            raise HTTPException(404, f"unknown target '{body.target}'")
        try:
            m = control.start(body.target)
        except (RuntimeError, TargetError) as e:
            raise HTTPException(409, str(e)) from e
        return {"mission_id": m.id}

    @app.get("/api/missions/{mission_id}")
    def status(mission_id: str, since: int = 0):
        return mission(mission_id).snapshot(since)

    @app.post("/api/missions/{mission_id}/approve")
    def approve(mission_id: str):
        try:
            return control.approve(mission(mission_id).id)
        except RuntimeError as e:
            raise HTTPException(409, str(e)) from e

    @app.get("/api/missions/{mission_id}/events")
    def events(mission_id: str, limit: int = 1000):
        m = mission(mission_id)
        rows = control.store.query_events(m.target.id, run_id=m.id, limit=limit)
        by_agent = Counter((e.attrs or {}).get("agent", "?") for e in rows)
        by_type = Counter(e.event_type for e in rows)
        return {
            "tenant": m.target.id, "run_id": m.id, "total": len(rows),
            "by_agent": dict(by_agent.most_common()), "by_type": dict(by_type.most_common()),
            "recent": [
                {"ts": e.ts.isoformat(), "agent": (e.attrs or {}).get("agent"),
                 "type": e.event_type, "target": e.target, "action": e.action,
                 "verdict": e.verdict, "evidence_ref": e.evidence_ref}
                for e in rows[-40:]
            ],
        }
