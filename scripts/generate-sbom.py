#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 SBOM for Noctegis from cargo metadata + Cargo.lock.

The output is deterministic for a given dependency graph: component order,
serial number, and (when SOURCE_DATE_EPOCH is set) timestamp do not depend on
wall-clock time or the machine that generated it.

Usage:
    python3 scripts/generate-sbom.py --output dist/noctegis.cdx.json
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import tomllib
import uuid
from pathlib import Path
from typing import NoReturn

GENERATOR_NAME = "noctegis-sbom-generator"
GENERATOR_VERSION = "0.1.0"
ROOT_PACKAGE = "noctegis-cli"


def fail(message: str) -> NoReturn:
    print(f"generate-sbom: error: {message}", file=sys.stderr)
    raise SystemExit(1)


def cargo_metadata(project_dir: Path) -> dict:
    cmd = ["cargo", "metadata", "--format-version", "1", "--locked"]
    try:
        raw = subprocess.check_output(cmd, cwd=project_dir, text=True)
    except FileNotFoundError:
        fail("cargo was not found in PATH")
    except subprocess.CalledProcessError as exc:
        fail(f"cargo metadata failed:\n{exc.output or exc}")
    metadata = json.loads(raw)
    if metadata.get("resolve") is None:
        fail("cargo metadata returned no dependency resolution graph")
    return metadata


def package_purl(name: str, version: str) -> str:
    return f"pkg:cargo/{name}@{version}"


def license_entries(expr: str | None) -> list[dict]:
    if not expr:
        return []
    # Cargo stores an SPDX expression (e.g. "MIT OR Apache-2.0"). Use `name`
    # for single values so legacy non-SPDX strings such as "MIT/Apache-2.0"
    # still validate as free-text license names.
    if any(token in expr for token in (" OR ", " AND ", " WITH ")):
        return [{"expression": expr}]
    return [{"license": {"name": expr}}]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--project-dir",
        default=str(Path(__file__).resolve().parent.parent),
        help="Noctegis workspace root (default: parent of scripts/)",
    )
    parser.add_argument(
        "--output",
        "-o",
        default="dist/noctegis.cdx.json",
        help="Output path, relative to --project-dir unless absolute",
    )
    args = parser.parse_args()

    project_dir = Path(args.project_dir).resolve()
    metadata = cargo_metadata(project_dir)
    packages = {pkg["id"]: pkg for pkg in metadata["packages"]}
    resolve_nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}

    root_pkg = next(
        (pkg for pkg in packages.values() if pkg["name"] == ROOT_PACKAGE),
        None,
    )
    if root_pkg is None:
        fail(f"workspace package {ROOT_PACKAGE!r} not found")

    lock_path = project_dir / "Cargo.lock"
    try:
        lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        fail(f"cannot read Cargo.lock: {exc}")
    checksums = {
        (pkg["name"], pkg["version"]): pkg["checksum"]
        for pkg in lock.get("package", [])
        if pkg.get("checksum")
    }

    # Every resolved package except the root application becomes a component.
    included_ids = sorted(
        (pkg_id for pkg_id in resolve_nodes if pkg_id in packages and pkg_id != root_pkg["id"]),
        key=lambda pkg_id: (
            packages[pkg_id]["name"],
            packages[pkg_id]["version"],
            packages[pkg_id]["id"],
        ),
    )
    refs: dict[str, str] = {pkg_id: package_purl(packages[pkg_id]["name"], packages[pkg_id]["version"]) for pkg_id in included_ids}
    used_refs: set[str] = set()
    for pkg_id, ref in list(refs.items()):
        if ref in used_refs:
            # Keep bom-refs unique even if Cargo resolves the same name+version twice.
            digest = hashlib.sha256(pkg_id.encode()).hexdigest()[:12]
            ref = f"{ref}?source={digest}"
            refs[pkg_id] = ref
        used_refs.add(ref)

    components = []
    dependency_entries = []
    digest_material = []
    for pkg_id in included_ids:
        pkg = packages[pkg_id]
        ref = refs[pkg_id]
        checksum = checksums.get((pkg["name"], pkg["version"]))
        component = {
            "type": "library",
            "bom-ref": ref,
            "name": pkg["name"],
            "version": pkg["version"],
            "purl": ref,
        }
        description = (pkg.get("description") or "").strip()
        if description:
            component["description"] = description
        licenses = license_entries(pkg.get("license"))
        if licenses:
            component["licenses"] = licenses
        if checksum:
            component["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        components.append(component)
        deps = sorted({refs[dep] for dep in resolve_nodes.get(pkg_id, {}).get("dependencies", []) if dep in refs})
        entry = {"ref": ref}
        if deps:
            entry["dependsOn"] = deps
        dependency_entries.append(entry)
        digest_material.append(f"{ref}:{checksum or ''}")

    root_ref = package_purl(root_pkg["name"], root_pkg["version"])
    root_deps = sorted({refs[dep] for dep in resolve_nodes.get(root_pkg["id"], {}).get("dependencies", []) if dep in refs})
    root_entry = {"ref": root_ref}
    if root_deps:
        root_entry["dependsOn"] = root_deps
    root_component = {
        "type": "application",
        "bom-ref": root_ref,
        "name": "noctegis",
        "version": root_pkg["version"],
        "purl": root_ref,
        "description": "Noctegis — Sovereign Zero-Trust & Anti-Surveillance Security Mesh (Phase 1 endpoint CLI)",
        "licenses": [{"license": {"id": "Apache-2.0"}}],
        "externalReferences": [
            {"type": "vcs", "url": "https://github.com/rdxhemadri/noctegis"},
            {"type": "website", "url": "https://github.com/rdxhemadri/noctegis"},
        ],
    }

    graph_digest = hashlib.sha256("\n".join(sorted(digest_material)).encode()).hexdigest()
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"https://github.com/rdxhemadri/noctegis/sbom/{graph_digest}")

    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch is not None:
        try:
            timestamp = dt.datetime.fromtimestamp(int(epoch), tz=dt.timezone.utc)
        except ValueError:
            fail("SOURCE_DATE_EPOCH must be an integer Unix timestamp")
    else:
        timestamp = dt.datetime.now(tz=dt.timezone.utc)
    timestamp_str = timestamp.strftime("%Y-%m-%dT%H:%M:%SZ")

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp_str,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": GENERATOR_NAME,
                        "version": GENERATOR_VERSION,
                    }
                ]
            },
            "component": root_component,
            "properties": [
                {"name": "noctegis:lockfile-graph-sha256", "value": graph_digest},
                {
                    "name": "noctegis:minimum-rust-version",
                    "value": root_pkg.get("rust_version") or "unspecified",
                },
            ],
        },
        "components": components,
        "dependencies": [root_entry, *dependency_entries],
    }

    output = Path(args.output)
    if not output.is_absolute():
        output = project_dir / output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(
        f"wrote {output} ({len(components)} components, serial {sbom['serialNumber']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
