"""Backup and restore verification script for Lokoon IAM PostgreSQL databases."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path

DATABASES = (
    "lokoon_auth",
    "lokoon_iam",
    "lokoon_user_service",
    "lokoon_audit",
    "lokoon_notifications",
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def backup_all(
    *,
    container: str = "lokoon-iam-postgres",
    pg_user: str = "postgres",
    out_dir: Path,
) -> dict[str, object]:
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    manifest: dict[str, object] = {"created_at": ts, "container": container, "dumps": {}}

    for db in DATABASES:
        dump_path = out_dir / f"{db}-{ts}.sql"
        cmd = ["docker", "exec", container, "pg_dump", "-U", pg_user, "--clean", "--if-exists", db]
        res = subprocess.run(cmd, capture_output=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"pg_dump failed for {db}: {res.stderr.decode('utf-8', 'replace')}")
        dump_path.write_bytes(res.stdout)
        manifest["dumps"][db] = {
            "file": str(dump_path),
            "bytes": len(res.stdout),
            "sha256": _sha256_file(dump_path),
        }

    manifest_path = out_dir / f"manifest-{ts}.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    manifest["manifest_file"] = str(manifest_path)
    return manifest


def verify_manifest(manifest_path: Path) -> bool:
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    for db, info in data["dumps"].items():
        file_path = Path(info["file"])
        if not file_path.exists():
            raise FileNotFoundError(f"Missing dump file for {db}: {file_path}")
        actual = _sha256_file(file_path)
        if actual != info["sha256"]:
            raise ValueError(f"Checksum mismatch for {db}: expected {info['sha256']}, got {actual}")
    return True


def restore_database(
    *,
    db: str,
    dump_file: Path,
    container: str = "lokoon-iam-postgres",
    pg_user: str = "postgres",
) -> None:
    sql_bytes = dump_file.read_bytes()
    cmd = ["docker", "exec", "-i", container, "psql", "-v", "ON_ERROR_STOP=1", "-U", pg_user, db]
    res = subprocess.run(cmd, input=sql_bytes, capture_output=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"psql restore failed for {db}: {res.stderr.decode('utf-8', 'replace')}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Lokoon IAM PostgreSQL backup & restore utility")
    sub = parser.add_subparsers(dest="action", required=True)

    b = sub.add_parser("backup", help="Dump all isolated Lokoon IAM databases with SHA-256 manifest")
    b.add_argument("--container", default="lokoon-iam-postgres")
    b.add_argument("--user", default="postgres")
    b.add_argument("--out-dir", default="backups")

    v = sub.add_parser("verify", help="Verify backup dump SHA-256 checksums against manifest")
    v.add_argument("--manifest", required=True)

    r = sub.add_parser("restore", help="Restore a single database dump (explicit target required)")
    r.add_argument("--db", required=True, choices=DATABASES)
    r.add_argument("--file", required=True)
    r.add_argument("--container", default="lokoon-iam-postgres")
    r.add_argument("--user", default="postgres")

    args = parser.parse_args()
    if args.action == "backup":
        print(json.dumps(backup_all(container=args.container, pg_user=args.user, out_dir=Path(args.out_dir)), indent=2))
    elif args.action == "verify":
        ok = verify_manifest(Path(args.manifest))
        print(json.dumps({"verified": ok, "manifest": args.manifest}))
    elif args.action == "restore":
        restore_database(db=args.db, dump_file=Path(args.file), container=args.container, pg_user=args.user)
        print(json.dumps({"restored": args.db, "file": args.file}))


if __name__ == "__main__":
    main()
