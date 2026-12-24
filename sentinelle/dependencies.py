import json
import re
import time
import tomllib
import urllib.error
import urllib.request

from .models import RANK, Finding

OSV = "https://api.osv.dev"
TIMEOUT = 10
TRIES = 3
BATCH = 1000
MAX_PAGES = 50
MAX_RESPONSE = 10_000_000

REQ_PINNED = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)\s*(?:;.*)?$")
REQ_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")
SEVERITY_MAP = {"LOW": "low", "MODERATE": "medium", "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical"}


class OsvError(Exception):
    pass


def http_json(url, payload=None):
    """GET, or POST when a payload is given. 10 s timeout, 3 tries."""
    data = None if payload is None else json.dumps(payload).encode()
    last = "erreur inconnue"
    for attempt in range(TRIES):
        request = urllib.request.Request(
            url, data=data, method="GET" if data is None else "POST",
            headers={"Content-Type": "application/json", "User-Agent": "sentinelle-ci"})
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                return json.loads(response.read(MAX_RESPONSE))
        except (OSError, ValueError, urllib.error.URLError) as error:
            last = type(error).__name__
            if attempt < TRIES - 1:
                time.sleep(1 + attempt)
    raise OsvError(last)


def parse_requirements(path, text):
    """Return (deps, findings). deps: (ecosystem, name, version, path, line)."""
    deps, findings = [], []
    logical, current, start = [], "", 0
    for number, raw in enumerate(text.splitlines(), 1):
        if not current:
            start = number
        raw = raw.strip()
        if raw.endswith("\\"):
            current += raw[:-1] + " "
            continue
        logical.append((start, (current + raw).strip()))
        current = ""
    if current:
        logical.append((start, current.strip()))
    for number, line in logical:
        line = re.split(r"\s#", line)[0].strip()
        line = re.split(r"\s--hash", line)[0].strip()
        if not line or line.startswith(("#", "-")):
            continue
        pinned = REQ_PINNED.match(line)
        if pinned:
            deps.append(("PyPI", pinned.group(1), pinned.group(2), path, number))
            continue
        named = REQ_NAME.match(line)
        label = f"« {named.group(1)} »" if named and "://" not in line.split()[0] else "(entrée non reconnue)"
        findings.append(Finding(
            "DEP002", "unknown", path, number,
            f"Dépendance {label} non vérifiable : version non fixée avec =="))
    return deps, findings


def parse_package_lock(path, text):
    deps, findings = [], []
    try:
        lock = json.loads(text)
        packages = lock.get("packages") if lock.get("lockfileVersion") in (2, 3) else None
    except (ValueError, AttributeError):
        return deps, findings, "package-lock.json illisible"
    if not isinstance(packages, dict):
        findings.append(Finding(
            "DEP002", "unknown", path, 1,
            "package-lock.json non vérifiable : seul lockfileVersion 2 ou 3 est pris en charge"))
        return deps, findings, None
    lines = {}
    for number, line in enumerate(text.splitlines(), 1):
        match = re.match(r'^\s*("(?:[^"\\]|\\.)*")\s*:\s*\{', line)
        if match:
            lines.setdefault(json.loads(match.group(1)), number)
    declared = set()
    for key, entry in packages.items():  # root and workspaces declare the direct dependencies
        if "node_modules/" not in key and isinstance(entry, dict):
            for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                declared.update(entry.get(field) or ())
    for key, entry in packages.items():
        if not key or not isinstance(entry, dict) or entry.get("link"):
            continue
        version = entry.get("version")
        name = entry.get("name") or key.rsplit("node_modules/", 1)[-1]
        if isinstance(version, str) and name:
            local_name = key.removeprefix("node_modules/")
            direct = key.startswith("node_modules/") and local_name in declared
            note = (" (dev)" if entry.get("dev") else "") + ("" if direct or "node_modules/" not in key else " (indirecte)")
            deps.append(("npm", name, version, path, lines.get(key, 1), note))
    return deps, findings, None


def parse_toml_lock(path, text):
    """uv.lock and Cargo.lock. Return (deps, unverifiable count, error)."""
    try:
        packages = tomllib.loads(text).get("package", [])
        lines, waiting = [], False
        for number, line in enumerate(text.splitlines(), 1):
            if line.strip() == "[[package]]":
                waiting = True
            elif waiting and line.startswith("name ="):
                lines.append(number)
                waiting = False
        deps, unverifiable = [], 0
        for index, package in enumerate(packages):
            source = package.get("source")
            if path.endswith("uv.lock"):
                ecosystem, registry = "PyPI", "registry" in source
                local = bool({"editable", "virtual", "directory", "path"} & set(source))
            else:
                ecosystem, source = "crates.io", source or "path+"  # no source: workspace member
                registry = source in ("registry+https://github.com/rust-lang/crates.io-index",
                                      "sparse+https://index.crates.io/")
                local = source.startswith("path+")
            if local:
                continue
            if registry and isinstance(package.get("version"), str):
                deps.append((ecosystem, str(package["name"]), package["version"], path,
                             lines[index] if index < len(lines) else 1))
            else:
                unverifiable += 1  # git, URL or alternative registry
    except (tomllib.TOMLDecodeError, AttributeError, TypeError, KeyError):
        return [], 0, "lockfile illisible"
    return deps, unverifiable, None


def _clean(text, limit=160):
    return re.sub(r"[\x00-\x1f\x7f]+|\s+", " ", str(text)).strip()[:limit]


def _informational(vuln):
    """RustSec marks notices such as "unmaintained" that are not vulnerabilities."""
    for affected in vuln.get("affected") or []:
        kind = (affected.get("database_specific") or {}).get("informational")
        if kind:
            return _clean(kind, 30)
    return None


def _severity(vuln):
    if _informational(vuln):
        return "low"
    raw = (vuln.get("database_specific") or {}).get("severity")
    return SEVERITY_MAP.get(str(raw).upper(), "unknown")


def _query_all(unique):
    """Return {(eco, name, version): [vuln ids]} following pagination."""
    ids = {}
    for offset in range(0, len(unique), BATCH):
        chunk = unique[offset:offset + BATCH]
        queries = [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in chunk]
        results = http_json(OSV + "/v1/querybatch", {"queries": queries}).get("results", [])
        if len(results) != len(chunk):
            raise OsvError("réponse inattendue")
        for dep, result, query in zip(chunk, results, queries):
            found = [v["id"] for v in result.get("vulns", []) if "id" in v]
            token = result.get("next_page_token")
            for _ in range(MAX_PAGES):
                if not token:
                    break
                page = http_json(
                    OSV + "/v1/querybatch", {"queries": [dict(query, page_token=token)]})["results"][0]
                found += [v["id"] for v in page.get("vulns", []) if "id" in v]
                token = page.get("next_page_token")
            else:
                if token:
                    raise OsvError("pagination trop longue")
            ids[dep] = list(dict.fromkeys(found))
    return ids


def _dedupe(ids, details):
    """OSV lists one flaw under several ids (GHSA, PYSEC...): keep the best rated one."""
    kept, seen = [], set()
    for vuln_id in sorted(ids, key=lambda i: -RANK[_severity(details.get(i) or {})]):
        names = {vuln_id, *((details.get(vuln_id) or {}).get("aliases") or [])}
        if not names & seen:
            kept.append(vuln_id)
        seen |= names
    return kept


def check(deps, stats=None):
    """Query OSV. Return (findings, incomplete_reasons). stats receives the verified count."""
    if not deps:
        return [], []
    unique = sorted({(e, n, v) for e, n, v, *_ in deps})
    try:
        ids = _query_all(unique)
    except (OsvError, KeyError, TypeError, AttributeError) as error:
        return [], [f"OSV injoignable ou réponse invalide ({type(error).__name__})"]
    if stats is not None:
        stats["verified"] = len(unique)
    details, reasons = {}, []
    for vuln_id in sorted({i for found in ids.values() for i in found}):
        try:
            details[vuln_id] = http_json(f"{OSV}/v1/vulns/{vuln_id}")
        except OsvError:
            details[vuln_id] = None
            reasons.append(f"détails OSV indisponibles pour {_clean(vuln_id, 40)}")
    findings = []
    for eco, name, version, path, line, *note in deps:
        for vuln_id in _dedupe(ids.get((eco, name, version), []), details):
            vuln = details.get(vuln_id) or {}
            summary = _clean(vuln.get("summary") or "détails indisponibles")
            kind = _informational(vuln)
            findings.append(Finding(
                "DEP001", _severity(vuln), path, line,
                f"{_clean(name, 60)} {_clean(version, 30)}{''.join(note)} : {_clean(vuln_id, 40)} — {summary}"
                + (f" (information : {kind})" if kind else "")))
    return findings, reasons
