from dataclasses import dataclass, field

SEVERITIES = ("unknown", "low", "medium", "high", "critical")
RANK = {name: index for index, name in enumerate(SEVERITIES)}
THRESHOLDS = ("none", "low", "medium", "high", "critical")


def reaches(severity, fail_on):
    """True if a finding of this severity must fail the run.

    "unknown" only reaches the lowest threshold: it is shown but not blocking otherwise.
    """
    if fail_on == "none":
        return False
    if severity == "unknown":
        return fail_on == "low"
    return RANK[severity] >= RANK[fail_on]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    message: str  # never contains a full secret


@dataclass
class Scan:
    findings: list = field(default_factory=list)
    incomplete_reasons: list = field(default_factory=list)
    ignored: int = 0
    verified: int = 0       # dependency versions checked against OSV
    unverifiable: int = 0   # dependency entries that could not be checked
    too_big: int = 0
    binary: int = 0

    @property
    def incomplete(self):
        return bool(self.incomplete_reasons)
