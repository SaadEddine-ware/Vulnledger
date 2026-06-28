import json
import subprocess
import os
import httpx
from pathlib import Path
from datetime import datetime, timezone

from .cache import osv_cache, osv_cache_key


def run_syft(target_path: str) -> dict:
    target_path = str(Path(target_path).resolve())
    if not os.path.exists(target_path):
        return {"error": f"Path does not exist: {target_path}"}
    try:
        result = subprocess.run(
            ["syft", target_path, "-o", "cyclonedx-json"],
            capture_output=True, text=True, timeout=120,
        )
        if result.returncode != 0:
            return {"error": f"Syft error: {result.stderr[:500]}"}
        return json.loads(result.stdout)
    except subprocess.TimeoutExpired:
        return {"error": "Syft scan timed out"}
    except FileNotFoundError:
        return {"error": "syft not found in PATH"}
    except json.JSONDecodeError as e:
        return {"error": f"Invalid Syft output: {e}"}
    except Exception as e:
        return {"error": f"Syft failed: {str(e)[:500]}"}


def lookup_osv(package_name: str, version: str, ecosystem: str = "PyPI") -> list:
    key = osv_cache_key(package_name, version, ecosystem)
    cached = osv_cache.get(key)
    if cached is not None:
        return cached
    try:
        resp = httpx.post(
            "https://api.osv.dev/v1/query",
            json={"package": {"name": package_name, "ecosystem": ecosystem}, "version": version},
            timeout=15,
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
        result = data.get("vulns", [])
        osv_cache[key] = result
        return result
    except Exception:
        return []


def batch_lookup_osv(queries: list[dict]) -> list[list]:
    """Batch-query OSV.dev with per-package caching.

    Checks local cache first for each query; only uncached packages
    are sent to the batch API. Results are merged in input order.
    """
    if not queries:
        return []

    cached_results: dict[int, list] = {}
    misses: list[int] = []
    miss_queries: list[dict] = []

    for idx, q in enumerate(queries):
        pkg = q.get("package", {})
        name = pkg.get("name", "")
        version = q.get("version", "")
        ecosystem = pkg.get("ecosystem", "PyPI")
        key = osv_cache_key(name, version, ecosystem)
        cached = osv_cache.get(key)
        if cached is not None:
            cached_results[idx] = cached
        else:
            misses.append(idx)
            miss_queries.append(q)

    if not miss_queries:
        return [cached_results[i] for i in range(len(queries))]

    try:
        resp = httpx.post(
            "https://api.osv.dev/v1/querybatch",
            json={"queries": miss_queries},
            timeout=60,
        )
        if resp.status_code != 200:
            fresh = [[] for _ in miss_queries]
        else:
            data = resp.json()
            results = data.get("results", [])
            fresh = [r.get("vulns", []) if r else [] for r in results]
    except Exception:
        fresh = [[] for _ in miss_queries]

    for local_idx, vulns in zip(misses, fresh):
        q = queries[local_idx]
        pkg = q.get("package", {})
        name = pkg.get("name", "")
        version = q.get("version", "")
        ecosystem = pkg.get("ecosystem", "PyPI")
        key = osv_cache_key(name, version, ecosystem)
        osv_cache[key] = vulns
        cached_results[local_idx] = vulns

    return [cached_results[i] for i in range(len(queries))]


def extract_fix(vuln: dict) -> str:
    for event in vuln.get("events", []):
        if "fixed" in event:
            return event["fixed"]
    return "unfixed"


def get_severity(vuln: dict) -> str:
    ds = vuln.get("database_specific", {})
    if isinstance(ds, dict) and "severity" in ds:
        return ds["severity"]
    return "UNKNOWN"


def map_ecosystem(syft_type: str) -> str:
    mapping = {
        "python": "PyPI",
        "npm": "npm",
        "gem": "RubyGems",
        "go-module": "Go",
        "java-archive": "Maven",
        "nuget": "NuGet",
        "rust-crate": "crates.io",
        "deb": "Debian",
        "rpm": "Red Hat",
        "apk": "Alpine",
    }
    t = syft_type.lower()
    for key, val in mapping.items():
        if key in t:
            return val
    return "PyPI"


def scan_project(target_path: str) -> dict:
    target_path = str(Path(target_path).resolve())
    if not os.path.exists(target_path):
        return {"error": f"Path does not exist: {target_path}"}

    result = {
        "target": target_path,
        "component_count": 0,
        "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0},
        "cve_details": [],
        "error": None,
    }

    sbom = run_syft(target_path)
    if sbom.get("error"):
        result["error"] = sbom["error"]
        return result

    result["sbom"] = sbom
    components = sbom.get("components", [])
    result["component_count"] = len(components)

    # Build batch query payload for all components at once
    batch_queries = []
    comp_indexes = []
    for idx, comp in enumerate(components):
        name = comp.get("name", "")
        version = comp.get("version", "")
        purl = comp.get("purl", "")
        ecosystem = "PyPI"
        if purl:
            parts = purl.split("/")
            if len(parts) > 1:
                eco = parts[0].split(":")[-1] if ":" in parts[0] else parts[0]
                ecosystem = map_ecosystem(eco)

        if not name or not version:
            continue

        batch_queries.append({
            "package": {"name": name, "ecosystem": ecosystem},
            "version": version,
        })
        comp_indexes.append(idx)

    # Single batch request to OSV.dev
    all_vulns = batch_lookup_osv(batch_queries)

    for comp_idx, vuln_list in zip(comp_indexes, all_vulns):
        comp = components[comp_idx]
        name = comp.get("name", "")
        version = comp.get("version", "")
        for v in vuln_list:
            aliases = v.get("aliases", [])
            cve_id = aliases[0] if aliases else v.get("id", "UNKNOWN")
            severity = get_severity(v)
            sev_key = severity.lower()

            if sev_key in result["summary"]:
                result["summary"][sev_key] += 1
            else:
                result["summary"]["unknown"] += 1

            cve = {
                "cve_id": cve_id,
                "severity": severity,
                "package_name": name,
                "installed_version": version,
                "fixed_version": extract_fix(v),
                "description": v.get("summary", "")[:300],
                "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id.startswith("CVE") else "",
            }
            result["cve_details"].append(cve)

    result["scanned_at"] = datetime.now(timezone.utc).isoformat()
    return result
