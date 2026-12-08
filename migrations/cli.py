"""Production CLI for planning, executing, reconciling, and rolling back account migrations."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
from typing import Any

from migrations.adapters import JsonExportSourceAdapter
from migrations.engine import MigrationEngine
from migrations.keycloak_sync import MigrationKeycloakClient
from migrations.planner import MigrationPlanner


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lokoon-migrate",
        description="Lokoon IAM legacy Events & Places account migration CLI",
    )
    parser.add_argument("--input", required=True, help="Path to exported LegacyDataset JSON file")
    parser.add_argument(
        "--mode",
        choices=("dry-run", "execute", "reconcile"),
        default="dry-run",
        help="Operation mode (default: dry-run)",
    )
    parser.add_argument("--batch-id", default=None, help="Optional migration batch identifier")
    parser.add_argument("--keycloak-url", default="http://127.0.0.1:8005")  # auth-service Admin REST
    parser.add_argument("--keycloak-realm", default="lokoon")
    parser.add_argument("--keycloak-client-id", default=None)
    parser.add_argument("--keycloak-client-secret", default=None)
    parser.add_argument("--report-out", default=None, help="Optional path to write JSON report")
    return parser


async def run_cli(args: argparse.Namespace) -> dict[str, Any]:
    dataset = await JsonExportSourceAdapter(Path(args.input)).load()
    planner = MigrationPlanner()
    dry_run = args.mode == "dry-run"
    plan = planner.build_plan(dataset, dry_run=dry_run)

    kc = (
        MigrationKeycloakClient(
            base_url=args.keycloak_url,
            realm=args.keycloak_realm,
            client_id=args.keycloak_client_id,
            client_secret=args.keycloak_client_secret,
        )
        if not dry_run and args.keycloak_client_id and args.keycloak_client_secret
        else None
    )
    engine = MigrationEngine(keycloak=kc)
    exec_result = await engine.execute(plan, batch_id=args.batch_id)

    payload: dict[str, Any] = {
        "mode": args.mode,
        "plan_report": plan.report.model_dump(mode="json"),
        "execution": exec_result.model_dump(mode="json"),
    }
    if args.mode == "reconcile":
        payload["reconciliation"] = (await engine.reconcile(plan)).model_dump(mode="json")

    if args.report_out:
        Path(args.report_out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    output = asyncio.run(run_cli(args))
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
