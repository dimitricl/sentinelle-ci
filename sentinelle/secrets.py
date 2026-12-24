import math
import re
from collections import Counter

from .models import Finding

AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
GITHUB_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b")
PEM_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
GENERIC = re.compile(
    r"""(?ix)
    (?P<key>[A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key)[A-Za-z0-9_.-]*)
    ["']?\s*[:=]\s*
    (?:(?P<q>["'])(?P<qval>[^"'\r\n]{8,})(?P=q)|(?P<val>[^\s"'#,;]{8,}))
    """
)
# URL carrying a user and a password before the host
URL_CREDENTIALS = re.compile(
    r"""(?i)\b(?P<scheme>[a-z][a-z0-9+.-]{1,30})://[^\s/:@'"?#]*:(?P<password>[^\s/'"?#]+)@[^\s/'"]""")
PLACEHOLDERS = ("example", "changeme", "placeholder", "xxxx", "your", "dummy", "redacted", "<", "${", "{{", "%(")
MIN_ENTROPY = 3.0
MAX_LINE = 2000


def entropy(value):
    counts = Counter(value)
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def mask(value):
    """At most the first 4 characters; callers pass nothing for values that must stay hidden."""
    return value[:4] + "…"


def _plausible_generic(value, quoted):
    low = value.lower()
    if any(p in low for p in PLACEHOLDERS) or value[0] in "$@%=":
        return False
    # unquoted brackets mean code (os.getenv(...)); a quoted password may hold parentheses
    if any(c in value for c in ("[]{}" if quoted else "()[]{}")):
        return False  # code, not a literal
    if not quoted and not (re.search(r"\d", value) and re.search(r"[A-Za-z]", value)):
        return False  # bare identifier
    return entropy(value) >= MIN_ENTROPY


def scan(path, text):
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line[:MAX_LINE]
        for match in AWS_KEY.finditer(line):
            findings.append(Finding(
                "SEC001", "high", path, number,
                f"Clé d'accès AWS détectée ({mask(match.group())})"))
        for match in GITHUB_TOKEN.finditer(line):
            findings.append(Finding(
                "SEC002", "high", path, number,
                f"Jeton GitHub détecté ({mask(match.group())})"))
        if PEM_KEY.search(line):
            findings.append(Finding(
                "SEC003", "critical", path, number, "Clé privée PEM détectée"))
        for match in URL_CREDENTIALS.finditer(line):
            password = match.group("password")
            # variables, templates and masks are not secrets
            if password[0] in "${<%*" or any(p in password.lower() for p in PLACEHOLDERS):
                continue
            findings.append(Finding(
                "SEC005", "high", path, number,
                f"Identifiants avec mot de passe dans une URL ({match.group('scheme')[:20]}://)"))
        for match in GENERIC.finditer(line):
            value = match.group("qval") or match.group("val")
            if _plausible_generic(value, bool(match.group("qval"))):
                findings.append(Finding(
                    # spaces suggest a sentence (UI label) rather than a password
                    "SEC004", "medium" if re.search(r"\s", value) else "high", path, number,
                    f"Valeur secrète probable affectée à « {match.group('key')[:40]} »"))
    return findings
