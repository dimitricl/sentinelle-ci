import fnmatch
import os
import re
import sys

from . import dependencies, dockerfile, files, report, secrets
from .models import THRESHOLDS, Scan, reaches

REPORT_NAME = "sentinelle-report.json"
DEFAULT_IGNORE = ".sentinelle-ignore"
LOCK_NAMES = {"requirements.txt", "package-lock.json", "uv.lock", "Cargo.lock"}  # larger size limit
REQ_INCLUDE = re.compile(r"(?m)^\s*(?:-r|-e|--requirement|--editable)\b")


class ConfigError(Exception):
    pass


def read_config(env, cwd):
    path = env.get("SENTINELLE_PATH") or "."
    fail_on = (env.get("SENTINELLE_FAIL_ON") or "high").strip().lower()
    incomplete_flag = (env.get("SENTINELLE_FAIL_ON_INCOMPLETE") or "false").strip().lower()
    ignore_file = env.get("SENTINELLE_IGNORE_FILE") or DEFAULT_IGNORE
    if fail_on not in THRESHOLDS:
        raise ConfigError(f"fail-on invalide « {fail_on[:20]} » (attendu : {', '.join(THRESHOLDS)})")
    if incomplete_flag not in ("true", "false"):
        raise ConfigError("fail-on-incomplete doit valoir « true » ou « false »")
    root = os.path.realpath(os.path.join(cwd, path))
    if not os.path.isdir(root):
        raise ConfigError("path n'est pas un dossier existant")
    if os.path.commonpath([root, cwd]) != cwd:
        raise ConfigError("path doit rester dans le dossier de travail")
    return root, fail_on, incomplete_flag == "true", ignore_file


def load_ignores(root, name):
    full = os.path.realpath(os.path.join(root, name))
    if os.path.commonpath([full, root]) != root:
        raise ConfigError("ignore-file doit rester dans le dossier analysé")
    if not os.path.isfile(full):
        if name != DEFAULT_IGNORE:
            raise ConfigError("ignore-file introuvable")
        return []
    rules = []
    with open(full, encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            rule, sep, pattern = line.partition(":")
            if not sep or not rule.strip() or not pattern.strip():
                raise ConfigError(f"ignore-file ligne {number} : format attendu RULE_ID:chemin")
            rules.append((rule.strip(), pattern.strip()))
    return rules


def is_ignored(finding, rules):
    return any(rule in (finding.rule_id, "*") and fnmatch.fnmatchcase(finding.path, pattern)
               for rule, pattern in rules)


def analyse(root, cwd, rules):
    scan = Scan()
    deps = []
    unchecked = {}  # dependency file -> entries that could not be checked
    for full, rel in files.walk(root, cwd):
        name = os.path.basename(rel)
        if rel == REPORT_NAME:
            continue
        is_lock = name in LOCK_NAMES
        limit = files.MAX_LOCK_SIZE if is_lock else files.MAX_SIZE
        try:
            text = files.read_text(full, limit)
        except OSError:
            scan.incomplete_reasons.append("un fichier n'a pas pu être lu")
            continue
        if text is None:
            if os.lstat(full).st_size > limit:
                scan.too_big += 1
            else:
                scan.binary += 1
            if is_lock:
                scan.incomplete_reasons.append(f"{rel} : fichier de dépendances non lu")
            continue
        if name != "package-lock.json":  # requirements.txt may hold index URLs with credentials
            scan.findings += secrets.scan(rel, text)
        if dockerfile.is_dockerfile(name):
            scan.findings += dockerfile.scan(rel, text)
        elif name == "requirements.txt":
            found, issues = dependencies.parse_requirements(rel, text)
            deps += found
            scan.findings += issues
            unchecked[rel] = len(issues) + len(REQ_INCLUDE.findall(text))
        elif name in ("uv.lock", "Cargo.lock"):
            found, skipped, error = dependencies.parse_toml_lock(rel, text)
            deps += found
            unchecked[rel] = skipped
            if error:
                scan.incomplete_reasons.append(f"{rel} : {error}")
        elif name == "package-lock.json":
            found, issues, error = dependencies.parse_package_lock(rel, text)
            deps += found
            scan.findings += issues
            unchecked[rel] = len(issues)
            if error:
                scan.incomplete_reasons.append(f"{rel} : {error}")
    stats = {}
    found, reasons = dependencies.check(deps, stats)
    scan.verified = stats.get("verified", 0)
    scan.unverifiable = sum(unchecked.values())
    # A folder whose dependency files yield no version at all was not checked.
    covered = {os.path.dirname(d[3]) for d in deps}
    scan.incomplete_reasons += [
        f"{rel} : aucune version vérifiable"
        for rel, count in unchecked.items() if count and os.path.dirname(rel) not in covered]
    scan.findings += found
    scan.incomplete_reasons += list(dict.fromkeys(reasons))
    kept = [f for f in scan.findings if not is_ignored(f, rules)]
    scan.ignored = len(scan.findings) - len(kept)
    scan.findings = kept
    return scan


def main(env=None, cwd=None):
    env = os.environ if env is None else env
    cwd = os.path.realpath(cwd or os.getcwd())
    scan, errors, fail_on, fail_incomplete = Scan(), [], "high", False
    try:
        root, fail_on, fail_incomplete, ignore_name = read_config(env, cwd)
        scan = analyse(root, cwd, load_ignores(root, ignore_name))
    except ConfigError as error:
        errors.append(str(error))
    except Exception as error:  # last resort: never leak content, still write the report
        errors.append(f"erreur interne ({type(error).__name__})")
    if errors:
        scan.incomplete_reasons.append("analyse non effectuée")
    if errors or (scan.incomplete and fail_incomplete):
        code = 2
    elif any(reaches(f.severity, fail_on) for f in scan.findings):
        code = 1
    else:
        code = 0
    report_path = os.path.join(cwd, REPORT_NAME)
    report.write_json(report_path, scan, fail_on, code, errors)
    for finding in report.ordered(scan.findings):
        print(report.annotation(finding))
    for error in errors:
        print(f"::error title=Sentinelle::{report._data(error)}")
    if scan.incomplete:
        print("::warning title=Sentinelle::Analyse incomplète : " + report._data("; ".join(scan.incomplete_reasons)))
    print(f"Sentinelle : {len(scan.findings)} résultat(s), {scan.ignored} ignoré(s), code {code}.")
    report.append_env_file("GITHUB_STEP_SUMMARY", report.markdown(scan, fail_on, code, errors), env)
    report.append_env_file("GITHUB_OUTPUT", (
        f"findings-count={len(scan.findings)}\n"
        f"highest-severity={report.highest(scan.findings)}\n"
        f"incomplete={'true' if scan.incomplete else 'false'}\n"
        f"report-path={report_path}\n"), env)
    return code


if __name__ == "__main__":
    sys.exit(main())
