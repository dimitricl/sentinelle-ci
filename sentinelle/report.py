import html
import json
import os

from .models import RANK

MAX_ROWS = 500
LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "notice", "unknown": "notice"}


def _data(text):
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _prop(text):
    return _data(text).replace(":", "%3A").replace(",", "%2C")


def ordered(findings):
    return sorted(findings, key=lambda f: (-RANK[f.severity], f.path, f.line, f.rule_id))


def highest(findings):
    return max((f.severity for f in findings), key=RANK.get, default="none")


def annotation(finding):
    return (f"::{LEVELS[finding.severity]} file={_prop(finding.path)},line={finding.line},"
            f"title={_prop(finding.rule_id + ' (' + finding.severity + ')')}::{_data(finding.message)}")


def _cell(text):
    return html.escape(str(text), quote=False).replace("|", "\\|").replace("\n", " ")


def markdown(scan, fail_on, exit_code, errors=()):
    findings = ordered(scan.findings)
    lines = ["## Sentinelle CI", ""]
    for error in errors:
        lines += [f"❌ Erreur de configuration : {_cell(error)}", ""]
    if scan.incomplete:
        lines += ["⚠️ **Analyse incomplète** : " + _cell("; ".join(scan.incomplete_reasons)), ""]
    lines.append(f"{len(findings)} résultat(s), {scan.ignored} ignoré(s), seuil d'échec : `{fail_on}`, "
                 f"code de sortie : {exit_code}.")
    lines += ["", f"Dépendances : {scan.verified} vérifiée(s), {scan.unverifiable} non vérifiable(s). "
                  f"Fichiers non analysés : {scan.too_big} trop gros, {scan.binary} binaire(s)."]
    if findings:
        lines += ["", "| Gravité | Règle | Fichier | Ligne | Message |", "|---|---|---|---|---|"]
        for f in findings[:MAX_ROWS]:
            lines.append(f"| {f.severity} | {f.rule_id} | `{_cell(f.path)}` | {f.line} | {_cell(f.message)} |")
        if len(findings) > MAX_ROWS:
            lines += ["", f"… {len(findings) - MAX_ROWS} résultat(s) non affiché(s), voir sentinelle-report.json."]
    elif not scan.incomplete and not errors:
        lines += ["", "Aucun résultat."]
    return "\n".join(lines) + "\n"


def write_json(path, scan, fail_on, exit_code, errors=()):
    data = {
        "version": 1,
        "fail_on": fail_on,
        "exit_code": exit_code,
        "findings_count": len(scan.findings),
        "highest_severity": highest(scan.findings),
        "incomplete": scan.incomplete,
        "incomplete_reasons": scan.incomplete_reasons,
        "errors": list(errors),
        "ignored": scan.ignored,
        "dependencies_verified": scan.verified,
        "dependencies_unverifiable": scan.unverifiable,
        "files_too_big": scan.too_big,
        "files_binary": scan.binary,
        "findings": [vars(f) for f in ordered(scan.findings)],
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def append_env_file(env_var, text, env=os.environ):
    target = env.get(env_var)
    if target:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(text)
