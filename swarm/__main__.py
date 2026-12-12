"""Command line for the swarm engine.

    uv run python -m swarm setup vampi      # clone the pinned target and install it
    uv run python -m swarm run vampi        # one mission: attack, heal (--approve merges)
    uv run python -m swarm loop vampi       # autopilot: scan, then ship every scripted push
    uv run python -m swarm targets          # list configured targets
"""

import argparse
import sys

from swarm.mission import MissionControl
from swarm.target import TargetRuntime, list_targets, load_target


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="swarm")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("targets")
    s = sub.add_parser("setup")
    s.add_argument("target")
    r = sub.add_parser("run")
    r.add_argument("target")
    r.add_argument("--offline", action="store_true", help="reference fixes, no Gemini")
    r.add_argument("--approve", action="store_true", help="approve the fixes and write the PR")
    lp = sub.add_parser("loop")
    lp.add_argument("target")
    lp.add_argument("--pushes", type=int, default=4, help="how many developer pushes to ship")
    args = p.parse_args(argv)

    if args.cmd == "targets":
        for t in list_targets():
            target = load_target(t)
            ready = "ready" if TargetRuntime(target).is_installed() else "not set up"
            print(f"{t:10} {target.name} by {target.author} ({ready})")
        return 0
    if args.cmd == "setup":
        TargetRuntime(load_target(args.target)).setup()
        print(f"{args.target} is set up")
        return 0

    control = MissionControl(offline=getattr(args, "offline", True))
    if args.cmd == "loop":
        try:
            control.set_autopilot(args.target, True)
            for i in range(args.pushes + 1):
                m = control.ship_sync(args.target) if i else control.run_sync(args.target)
                r = m.release
                print(f"release {r.n} {r.commit} {r.title[:52]:52} proven {r.proven} "
                      f"fixed {r.fixed} {r.status}"
                      + (f" by {r.merged_by} in {r.time_to_fix}s" if r.merged_by else ""))
            return 0
        finally:
            control.shutdown()
    try:
        m = control.run_sync(args.target)
        snap = m.snapshot()
        print(f"mission {m.id}: {snap['phase']}  ({snap['requests']} requests, "
              f"{snap['events']} events, {snap['elapsed']:.1f}s)")
        if m.error:
            print("error:", m.error)
            return 1
        for c in snap["checked"]:
            print(f"  {c['verdict']:15} {c['scenario_id']:14} {c['summary']}")
        for k, fx in snap["fixes"].items():
            print(f"  fix {k:14} {fx['stage']:10} {fx['commit'] or fx['reason']}")
        if args.approve and m.phase == "awaiting_approval":
            pr = control.approve(m.id)
            print(f"PR #{pr['number']} merged into {pr['merged_into']}: {pr['file']}")
        return 0
    finally:
        control.shutdown()


if __name__ == "__main__":
    sys.exit(main())
