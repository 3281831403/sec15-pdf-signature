"""PDF signature gate: byte ranges, revision chain and DocMDP permissions."""

from __future__ import annotations

ERROR = "invalid signed pdf"
STAGES = ("structure", "coverage", "revision", "certification", "permission")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
SUBFILTERS = ("adbe.pkcs7.detached", "adbe.pkcs7.sha1", "ETSI.CAdES.detached")
KINDS = ("original", "form_fill", "annotation", "signature", "other")
LEVELS = (1, 2, 3)
ALLOWED = {
    1: {"signature"},
    2: {"signature", "form_fill"},
    3: {"signature", "form_fill", "annotation"},
}
RELAXED_EXTRA = {"form_fill", "annotation"}
TOKEN = frozenset("abcdefghijklmnopqrstuvwxyz0123456789._-")
MAX_SIZE = 1000000
MAX_REVISIONS = 4
MAX_CONTENTS = 65536
MAX_FIELD = 16


class Reject(ValueError):
    """Validation failure that remembers the stage which rejected the input."""

    def __init__(self, stage):
        super().__init__(ERROR)
        self.stage = stage


def _count(value, low, high, stage):
    if not isinstance(value, int) or isinstance(value, bool):
        raise Reject(stage)
    if not low <= value <= high:
        raise Reject(stage)
    return value


def _token(value, stage):
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_FIELD:
        raise Reject(stage)
    if any(char not in TOKEN for char in value):
        raise Reject(stage)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the vocabulary, the stage order and the signature budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "subfilters": list(SUBFILTERS),
        "levels": list(LEVELS),
        "kinds": list(KINDS),
        "allowed": {level: sorted(ALLOWED[level]) for level in LEVELS},
        "max_size": MAX_SIZE,
        "max_revisions": MAX_REVISIONS,
    }


def parse_document(document):
    """Validate the trailer, the signature dictionary and the revision rows."""
    if not isinstance(document, dict):
        raise Reject("structure")
    if set(document) != {"size", "signature", "revisions", "certification"}:
        raise Reject("structure")
    size = _count(document["size"], 1, MAX_SIZE, "structure")
    signature = document["signature"]
    if not isinstance(signature, dict):
        raise Reject("structure")
    if set(signature) != {"field", "byte_range", "subfilter", "contents_len"}:
        raise Reject("structure")
    field = _token(signature["field"], "structure")
    subfilter = signature["subfilter"]
    if subfilter not in SUBFILTERS:
        raise Reject("structure")
    contents = _count(signature["contents_len"], 2, MAX_CONTENTS, "structure")
    if contents % 2:
        raise Reject("structure")
    byte_range = signature["byte_range"]
    if not isinstance(byte_range, list) or len(byte_range) != 4:
        raise Reject("structure")
    numbers = []
    for value in byte_range:
        numbers.append(_count(value, 0, size, "structure"))

    revisions = document["revisions"]
    if not isinstance(revisions, list) or not 1 <= len(revisions) <= MAX_REVISIONS:
        raise Reject("revision")
    rows = []
    for position, raw in enumerate(revisions):
        if not isinstance(raw, dict):
            raise Reject("revision")
        if set(raw) != {"id", "start", "end", "kind"}:
            raise Reject("revision")
        identifier = _count(raw["id"], 1, MAX_REVISIONS, "revision")
        if identifier != position + 1:
            raise Reject("revision")
        if raw["kind"] not in KINDS:
            raise Reject("revision")
        start = _count(raw["start"], 0, size, "revision")
        end = _count(raw["end"], 0, size, "revision")
        if start >= end:
            raise Reject("revision")
        rows.append({"id": identifier, "start": start, "end": end, "kind": raw["kind"]})

    certification = document["certification"]
    if not isinstance(certification, dict) or set(certification) != {"level"}:
        raise Reject("certification")
    level = certification["level"]
    if level is not None and (
        isinstance(level, bool) or not isinstance(level, int) or level not in LEVELS
    ):
        raise Reject("certification")
    return {
        "size": size,
        "field": field,
        "subfilter": subfilter,
        "contents_len": contents,
        "byte_range": numbers,
        "revisions": rows,
        "level": level,
    }


def coverage(document):
    """Check that the two byte ranges tile the file around one contents gap."""
    state = parse_document(document)
    offset, first_len, second_offset, second_len = state["byte_range"]
    size = state["size"]
    if offset != 0:
        raise Reject("coverage")
    if first_len < 1 or second_len < 1:
        raise Reject("coverage")
    gap = second_offset - offset - first_len
    if gap != state["contents_len"]:
        raise Reject("coverage")
    if second_offset + second_len != size:
        raise Reject("coverage")
    return {"covered": first_len + second_len, "gap": gap, "total": size}


def revision_chain(document):
    """Check that the revisions tile the file from zero to the file size."""
    state = parse_document(document)
    rows = state["revisions"]
    if rows[0]["start"] != 0:
        raise Reject("revision")
    for previous, current in zip(rows, rows[1:]):
        if previous["end"] != current["start"]:
            raise Reject("revision")
    if rows[-1]["end"] != state["size"]:
        raise Reject("revision")
    return rows


def signed_revision(document):
    """Revision containing the end position of the first covered range."""
    state = parse_document(document)
    rows = revision_chain(document)
    point = state["byte_range"][1]
    for row in rows:
        if row["start"] <= point < row["end"]:
            return dict(row)
    raise Reject("revision")


def post_signing(document):
    """Kinds of the revisions appended after the signed revision."""
    revision = signed_revision(document)
    rows = revision_chain(document)
    return [row["kind"] for row in rows if row["id"] > revision["id"]]


def allowed_changes(level, policy=DEFAULT_POLICY):
    """Change kinds a DocMDP level permits under one policy."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if level is None:
        return sorted(KINDS)
    if isinstance(level, bool) or not isinstance(level, int) or level not in LEVELS:
        raise ValueError(ERROR)
    kinds = set(ALLOWED[level])
    if policy == "relaxed":
        kinds |= RELAXED_EXTRA
    return sorted(kinds)


def _reject(stage, reason, policy):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "policy": policy,
        "covered": 0,
        "gap": 0,
        "revisions": 0,
        "post_signing": [],
        "level": None,
    }


def check_signature(document, policy=DEFAULT_POLICY):
    """Run structure, coverage, revision, certification and permission."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    reasons = {
        "structure": "document_shape",
        "coverage": "coverage_gap",
        "revision": "revision_chain",
        "certification": "certification_level",
        "permission": "permission_denied",
    }
    try:
        state = parse_document(document)
    except Reject as exc:
        return _reject(exc.stage, reasons.get(exc.stage, exc.stage), policy)
    try:
        window = coverage(document)
        revision_chain(document)
        signed_revision(document)
        appended = post_signing(document)
    except Reject as exc:
        return _reject(exc.stage, reasons.get(exc.stage, exc.stage), policy)
    level = state["level"]
    try:
        permitted = set(allowed_changes(level, policy))
    except ValueError:
        return _reject("certification", reasons["certification"], policy)
    for kind in appended:
        if kind not in permitted:
            return _reject("permission", reasons["permission"], policy)
    return {
        "state": "valid",
        "stage": STAGES[-1],
        "reason": "",
        "stages": list(STAGES),
        "policy": policy,
        "covered": window["covered"],
        "gap": window["gap"],
        "revisions": len(state["revisions"]),
        "post_signing": appended,
        "level": level,
    }