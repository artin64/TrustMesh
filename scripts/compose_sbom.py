"""Compose Syft source and installed-Python inventories into one CycloneDX BOM."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any


_LOCK_PIN = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^]]+\])?==([^\s\\]+)", re.MULTILINE
)
_REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^]]+\])?")


def _normalize_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def _package_key(component: dict[str, Any]) -> tuple[str, str, str] | None:
    purl = component.get("purl", "")
    if not purl.startswith(("pkg:npm/", "pkg:pypi/")):
        return None
    name = component.get("name")
    version = component.get("version")
    if not name or not version:
        return None
    ecosystem = "npm" if purl.startswith("pkg:npm/") else "pypi"
    return ecosystem, _normalize_name(name), str(version)


def _add_property(component: dict[str, Any], name: str, value: str) -> None:
    properties = component.setdefault("properties", [])
    if not any(item.get("name") == name for item in properties):
        properties.append({"name": name, "value": value})


def compose_sbom(
    source_bom: dict[str, Any],
    python_bom: dict[str, Any],
    lock_text: str,
    requirements_text: str,
) -> dict[str, Any]:
    """Merge source npm packages with exact Python lock matches cataloged by Syft."""
    if source_bom.get("bomFormat") != "CycloneDX":
        raise ValueError("source Syft output must be CycloneDX JSON")
    if python_bom.get("bomFormat") != "CycloneDX":
        raise ValueError("Python Syft output must be CycloneDX JSON")

    pins = {_normalize_name(name): version for name, version in _LOCK_PIN.findall(lock_text)}
    if not pins:
        raise ValueError("Python runtime lock contains no exact package pins")

    python_packages: dict[tuple[str, str], dict[str, Any]] = {}
    for component in python_bom.get("components", []):
        key = _package_key(component)
        if key and key[0] == "pypi" and pins.get(key[1]) == key[2]:
            python_packages[(key[1], key[2])] = component

    missing = sorted(set(pins.items()) - set(python_packages))
    if missing:
        names = ", ".join(f"{name}=={version}" for name, version in missing)
        raise ValueError(f"Syft installed-package inventory does not match lock pins: {names}")

    components: list[dict[str, Any]] = []
    component_refs: dict[tuple[str, str, str], str] = {}

    def include(component: dict[str, Any], inventory_source: str) -> None:
        key = _package_key(component)
        if key is None:
            return
        if key[0] == "pypi" and pins.get(key[1]) != key[2]:
            return
        existing_ref = component_refs.get(key)
        if existing_ref:
            return
        if not component.get("bom-ref"):
            raise ValueError(f"Syft component has no bom-ref: {component.get('name')}")
        copied = dict(component)
        copied["properties"] = list(component.get("properties") or [])
        _add_property(copied, "trustmesh:inventory-source", inventory_source)
        components.append(copied)
        component_refs[key] = copied["bom-ref"]

    for component in source_bom.get("components", []):
        key = _package_key(component)
        if key and key[0] == "npm":
            include(component, "frontend/package-lock.json; Syft source-tree catalog")
        elif key and key[0] == "pypi" and pins.get(key[1]) == key[2]:
            include(component, "backend/requirements.lock; exact Syft package/version match")

    for (name, _version), component in sorted(python_packages.items()):
        include(component, "backend/requirements.lock; exact Syft package/version match")

    if len([key for key in component_refs if key[0] == "pypi"]) != len(pins):
        raise ValueError("composed SBOM does not contain every exact Python runtime lock pin")

    ref_map: dict[str, str] = {}
    for bom in (source_bom, python_bom):
        for component in bom.get("components", []):
            key = _package_key(component)
            if key and key in component_refs and component.get("bom-ref"):
                ref_map[component["bom-ref"]] = component_refs[key]

    included_refs = set(component_refs.values())
    dependencies: dict[str, set[str]] = {}
    for bom in (source_bom, python_bom):
        for entry in bom.get("dependencies", []):
            source_ref = ref_map.get(entry.get("ref"), entry.get("ref"))
            if source_ref not in included_refs:
                continue
            targets = dependencies.setdefault(source_ref, set())
            for dependency in entry.get("dependsOn", []):
                target_ref = ref_map.get(dependency, dependency)
                if target_ref in included_refs and target_ref != source_ref:
                    targets.add(target_ref)

    root_ref = "trustmesh-application"
    direct_dependencies: set[str] = set()
    frontend_package = next(
        (item for item in components if item.get("name") == "trustmesh-frontend"), None
    )
    if frontend_package:
        direct_dependencies.add(frontend_package["bom-ref"])

    for line in requirements_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = _REQUIREMENT.match(line)
        if not match:
            continue
        name = _normalize_name(match.group(1))
        version = pins.get(name)
        if version:
            direct_ref = component_refs.get(("pypi", name, version))
            if direct_ref:
                direct_dependencies.add(direct_ref)

    metadata = dict(source_bom.get("metadata", {}))
    metadata["component"] = {
        "type": "application",
        "bom-ref": root_ref,
        "name": "TRUSTMESH",
        "version": "1.0.0",
        "description": "Source dependency inventory from the frontend and backend runtime lockfiles.",
    }
    metadata["properties"] = list(metadata.get("properties") or [])
    for name, value in (
        ("trustmesh:sbom:generated-by", "Syft source and installed-package scans; composed by scripts/compose_sbom.py"),
        ("trustmesh:sbom:python-scope", "backend/requirements.lock; every exact pin matched a Syft-cataloged installed package"),
        ("trustmesh:sbom:frontend-scope", "frontend/package-lock.json; Syft source-tree scan"),
        ("trustmesh:sbom:exclusions", ".env, .git, .venv, scanner staging, frontend/node_modules, evidence/storage and generated reports"),
    ):
        if not any(item.get("name") == name for item in metadata["properties"]):
            metadata["properties"].append({"name": name, "value": value})

    output = {key: value for key, value in source_bom.items() if key not in ("components", "dependencies")}
    output["metadata"] = metadata
    output["components"] = components
    output["dependencies"] = [{"ref": root_ref, "dependsOn": sorted(direct_dependencies)}]
    output["dependencies"].extend(
        {"ref": ref, "dependsOn": sorted(targets)}
        for ref, targets in sorted(dependencies.items())
        if targets
    )

    all_refs = {root_ref, *included_refs}
    for entry in output["dependencies"]:
        if entry["ref"] not in all_refs or any(ref not in all_refs for ref in entry["dependsOn"]):
            raise ValueError("composed CycloneDX dependency graph references a missing component")
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-sbom", type=Path, required=True, help="Syft CycloneDX source-tree output")
    parser.add_argument("--python-sbom", type=Path, required=True, help="Syft CycloneDX installed Python package output")
    parser.add_argument("--lock", type=Path, default=Path("backend/requirements.lock"))
    parser.add_argument("--requirements", type=Path, default=Path("backend/requirements.txt"))
    parser.add_argument("--output", type=Path, default=Path("docs/reports/supply-chain/trustmesh.cdx.json"))
    args = parser.parse_args()

    result = compose_sbom(
        json.loads(args.source_sbom.read_text(encoding="utf-8")),
        json.loads(args.python_sbom.read_text(encoding="utf-8")),
        args.lock.read_text(encoding="utf-8"),
        args.requirements.read_text(encoding="utf-8"),
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    pypi_count = sum(1 for item in result["components"] if item.get("purl", "").startswith("pkg:pypi/"))
    npm_count = sum(1 for item in result["components"] if item.get("purl", "").startswith("pkg:npm/"))
    print(f"wrote {args.output}: {len(result['components'])} packages ({pypi_count} Python, {npm_count} npm)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
