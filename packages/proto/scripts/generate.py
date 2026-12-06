"""Generate Python protobuf and gRPC stubs using grpcio-tools."""

from __future__ import annotations

import pathlib
import sys

from grpc_tools import protoc


def main() -> int:
    package_root = pathlib.Path(__file__).resolve().parent.parent
    proto_root = package_root / "protos"
    out_dir = package_root / "src"
    out_dir.mkdir(parents=True, exist_ok=True)

    proto_files = sorted(str(p) for p in proto_root.rglob("*.proto"))
    if not proto_files:
        print("No .proto files found", file=sys.stderr)
        return 1

    # Include grpc_tools bundled well-known google/protobuf/*.proto descriptors
    import grpc_tools

    well_known_include = str(pathlib.Path(grpc_tools.__file__).resolve().parent / "_proto")

    args = [
        "grpc_tools.protoc",
        f"-I{proto_root}",
        f"-I{well_known_include}",
        f"--python_out={out_dir}",
        f"--pyi_out={out_dir}",
        f"--grpc_python_out={out_dir}",
        *proto_files,
    ]
    exit_code = protoc.main(args)
    if exit_code != 0:
        return exit_code

    # Ensure package __init__.py files exist for setuptools/hatchling discovery
    for rel in (
        "lokoon",
        "lokoon/iam",
        "lokoon/iam/user",
        "lokoon/iam/user/v1",
    ):
        init_file = out_dir / rel / "__init__.py"
        if not init_file.exists():
            init_file.write_text('"""Generated Lokoon IAM protobuf package."""\n', encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
