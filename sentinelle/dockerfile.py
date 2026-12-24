import re
import shlex

from .models import Finding

SECRET_NAME = re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key)")
# bash, /bin/bash, env bash, /usr/bin/env bash
SHELL = r"(?:(?:/usr)?/bin/)?(?:env\s+(?:(?:/usr)?/bin/)?)?(?:ba|z|da)?sh(?![\w./-])"
SUDO = r"(?:(?:/usr)?/bin/)?sudo(?:\s+-[\w=,.-]+(?:\s+[^-\s|;&][^\s|;&]*)?)*\s+"
QUOTED = r"""(?:"[^"]*"|'[^']*'|[^|;&"'])*"""  # a quoted URL may contain & or ;
CURL_PIPE = re.compile(rf"(?i)\b(?:curl|wget)\b{QUOTED}\|\s*(?:{SUDO})?{SHELL}")
CURL_SUBST = re.compile(r"(?i)\b(?:ba|z|da)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b")
URL = re.compile(r"(?i)^https?://")


def is_dockerfile(name):
    return name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile")


def _logical_lines(text):
    """Join continued lines; yield (first line number, instruction text)."""
    current, start = [], 0
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if stripped.startswith("#") or (not stripped and not current):
            continue
        if not current:
            start = number
        if stripped.endswith("\\"):
            current.append(stripped[:-1])
            continue
        current.append(stripped)
        yield start, " ".join(current).strip()
        current = []
    if current:
        yield start, " ".join(current).strip()


def _tokens(args):
    try:
        return shlex.split(args)
    except ValueError:
        return args.split()


def _env_pairs(args):
    parts = _tokens(args)
    if parts and "=" in parts[0]:
        return [p.split("=", 1) for p in parts if "=" in p]
    return [[parts[0], " ".join(parts[1:])]] if parts else []


def _image_issue(image, stages):
    if image.lower() in stages or image.lower() == "scratch" or "$" in image or "@" in image:
        return None
    tag = image.rsplit("/", 1)[-1]
    if ":" not in tag:
        return "sans tag (équivaut à latest)"
    if tag.split(":", 1)[1].lower() == "latest":
        return "avec le tag latest"
    return None


def _is_root(user):
    name = user.split(":", 1)[0].strip().lower()
    return name in ("root", "0")


def scan(path, text):
    findings = []
    stages = {}          # stage name -> user at the end of that stage
    stage = None         # current stage: {"line", "user", "name"}

    def add(rule, severity, line, message):
        findings.append(Finding(rule, severity, path, line, message))

    def close_stage():
        if stage and stage["name"]:
            stages[stage["name"]] = stage["user"]

    for number, text_line in _logical_lines(text):
        parts = text_line.split(None, 1)
        instruction = parts[0].upper()
        args = parts[1] if len(parts) > 1 else ""

        if instruction == "FROM":
            close_stage()
            words = [w for w in _tokens(args) if not w.startswith("--")]
            image = words[0] if words else ""
            name = words[2].lower() if len(words) >= 3 and words[1].upper() == "AS" else None
            issue = _image_issue(image, stages) if image else None
            if issue:
                add("DOCK001", "medium", number, f"Image de base {issue} : « {image[:80]} »")
            stage = {"line": number, "name": name, "user": stages.get(image.lower())}
        elif stage is None:
            continue
        elif instruction == "USER":
            stage["user"] = args.strip()
            stage["user_line"] = number
        elif instruction in ("ENV", "ARG"):
            pairs = _env_pairs(args) if instruction == "ENV" else (
                [p.split("=", 1) for p in _tokens(args) if "=" in p])
            for key, value in pairs:
                if key in ("PWD", "OLDPWD"):  # shell working directory, not a password
                    continue
                if SECRET_NAME.search(key) and value and not value.startswith("$"):
                    add("DOCK003", "high", number,
                        f"Secret probable dans {instruction} « {key[:40]} »")
        elif instruction == "ADD":
            sources = [w for w in _tokens(args) if not w.startswith("--")][:-1]
            if any(URL.match(s) for s in sources):
                add("DOCK004", "medium", number, "ADD avec une URL : préférer curl avec vérification ou COPY")
        elif instruction == "RUN":
            if CURL_PIPE.search(args) or CURL_SUBST.search(args):
                add("DOCK005", "high", number, "Téléchargement (curl/wget) exécuté directement par un shell")

    close_stage()
    if stage is not None:
        user = stage["user"]
        if user is None or not user.strip():
            add("DOCK002", "medium", stage["line"], "Image finale sans instruction USER (exécutée en root)")
        elif _is_root(user):
            add("DOCK002", "medium", stage.get("user_line", stage["line"]), "Image finale exécutée en root (USER root)")
    return findings
