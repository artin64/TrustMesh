import pytest

from scripts.compose_sbom import compose_sbom


def _component(name, version, purl, bom_ref):
    return {
        "type": "library",
        "name": name,
        "version": version,
        "purl": purl,
        "bom-ref": bom_ref,
    }


def _bom(components, dependencies=()):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "version": 1,
        "metadata": {"tools": {"components": [{"name": "syft", "version": "1.57.2"}]}},
        "components": components,
        "dependencies": list(dependencies),
    }


def test_composes_only_exact_python_lock_matches_and_keeps_dependency_graph():
    frontend = _component("trustmesh-frontend", "1.0.0", "pkg:npm/trustmesh-frontend@1.0.0", "npm-root")
    frontend_lib = _component("safe-lib", "2.0.0", "pkg:npm/safe-lib@2.0.0", "npm-safe")
    source = _bom(
        [frontend, frontend_lib],
        [{"ref": "npm-root", "dependsOn": ["npm-safe"]}],
    )
    py_locked = _component("rfc8785", "0.1.4", "pkg:pypi/rfc8785@0.1.4", "python-old-ref")
    py_unlocked = _component("test-tool", "9.9.9", "pkg:pypi/test-tool@9.9.9", "python-unlocked")
    python = _bom(
        [py_locked, py_unlocked],
        [{"ref": "python-old-ref", "dependsOn": ["python-unlocked"]}],
    )

    result = compose_sbom(source, python, "rfc8785==0.1.4\n", "rfc8785==0.1.4\n")

    refs = {item["bom-ref"] for item in result["components"]}
    assert refs == {"npm-root", "npm-safe", "python-old-ref"}
    assert {entry["ref"]: entry["dependsOn"] for entry in result["dependencies"]} == {
        "trustmesh-application": ["npm-root", "python-old-ref"],
        "npm-root": ["npm-safe"],
    }
    assert result["metadata"]["component"]["name"] == "TRUSTMESH"


def test_refuses_to_publish_sbom_when_any_runtime_lock_pin_is_missing():
    source = _bom([])
    python = _bom([_component("rfc8785", "0.1.3", "pkg:pypi/rfc8785@0.1.3", "old-version")])

    with pytest.raises(ValueError, match="does not match lock pins"):
        compose_sbom(source, python, "rfc8785==0.1.4\n", "rfc8785==0.1.4\n")
