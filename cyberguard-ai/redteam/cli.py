"""
Simple command-line interface for the redteam orchestrator.
"""

import argparse
from redteam.orchestrator import Orchestrator, Campaign
from redteam.safety import SafetyController

orb = Orchestrator()

parser = argparse.ArgumentParser(description="RedTeam Orchestrator CLI")
subparsers = parser.add_subparsers(dest='command')

sched = subparsers.add_parser('schedule')
sched.add_argument('name')
sched.add_argument('--techniques', nargs='*')

run = subparsers.add_parser('run')
run.add_argument('name')

kill = subparsers.add_parser('kill')

args = parser.parse_args()

if args.command == 'schedule':
    c = Campaign(args.name, techniques=args.techniques)
    orb.schedule(c)
    print(f"Scheduled campaign {args.name}")
elif args.command == 'run':
    ok = orb.run(args.name)
    print(f"Run campaign {args.name}: {ok}")
elif args.command == 'kill':
    SafetyController().trigger_kill()
    print("Kill switch triggered")
else:
    parser.print_help()
