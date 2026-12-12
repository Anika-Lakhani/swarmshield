"""Command line for the swarm engine.

    uv run python -m swarm setup vampi      # clone the pinned target and install it
    uv run python -m swarm run vampi        # one mission: attack, heal, then approve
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

    control = MissionControl(offline=args.offline)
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
            print(f"PR #{pr['number']} on {pr['branch']}: {pr['file']}")
        return 0
    finally:
        control.shutdown()


if __name__ == "__main__":
    sys.exit(main())
