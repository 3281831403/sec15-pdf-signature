"""Public smoke tests for the PDF signature coverage exercise."""

from __future__ import annotations

import pytest

from pdfsignoff import (
    STAGES,
    allowed_changes,
    check_signature,
    coverage,
    parse_document,
    post_signing,
    profile,
    revision_chain,
    signed_revision,
)


def revision(identifier, start, end, kind="original"):
    return {"id": identifier, "start": start, "end": end, "kind": kind}


def pdf(size=2000, byte_range=(0, 800, 900, 1100), subfilter="adbe.pkcs7.detached",
        contents=100, field="sig1", revisions=None, level=2):
    return {
        "size": size,
        "signature": {
            "field": field,
            "byte_range": list(byte_range),
            "subfilter": subfilter,
            "contents_len": contents,
        },
        "revisions": list(
            revisions
            if revisions is not None
            else [revision(1, 0, 1000), revision(2, 1000, 2000, "form_fill")]
        ),
        "certification": {"level": level},
    }


def test_profile_and_structure_gate():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["max_size"] == 1000000
    assert prof["allowed"] == {
        1: ["signature"],
        2: ["form_fill", "signature"],
        3: ["annotation", "form_fill", "signature"],
    }
    assert parse_document(pdf(subfilter="ETSI.CAdES.detached"))["subfilter"] == (
        "ETSI.CAdES.detached"
    )
    assert parse_document(pdf(size=1000000, byte_range=(0, 400000, 400100, 599900),
                              revisions=[revision(1, 0, 500000),
                                         revision(2, 500000, 1000000)],
                              contents=100))["size"] == 1000000
    with pytest.raises(ValueError):
        parse_document(pdf(contents=101))
    with pytest.raises(ValueError):
        profile("loose")


def test_coverage_must_match_the_file():
    assert coverage(pdf()) == {"covered": 1900, "gap": 100, "total": 2000}
    short = pdf(byte_range=(0, 800, 900, 1000))
    with pytest.raises(ValueError):
        coverage(short)
    out = check_signature(short)
    assert out["state"] == "rejected" and out["stage"] == "coverage"
    assert out["stages"] == list(STAGES[:2])


def test_revision_chain_must_be_contiguous():
    assert [row["id"] for row in revision_chain(pdf())] == [1, 2]
    gap = pdf(revisions=[revision(1, 0, 900), revision(2, 950, 2000)])
    with pytest.raises(ValueError):
        revision_chain(gap)
    short = pdf(revisions=[revision(1, 0, 1000), revision(2, 1000, 1990)])
    with pytest.raises(ValueError):
        revision_chain(short)
    assert check_signature(short)["stage"] == "revision"


def test_signed_revision_and_changes_after():
    document = pdf()
    assert signed_revision(document)["id"] == 1
    assert post_signing(document) == ["form_fill"]
    deep = pdf(
        revisions=[
            revision(1, 0, 1000),
            revision(2, 1000, 1500, "signature"),
            revision(3, 1500, 2000, "annotation"),
        ]
    )
    assert signed_revision(deep)["id"] == 1
    assert post_signing(deep) == ["signature", "annotation"]
    assert [row["kind"] for row in revision_chain(deep)] == [
        "original",
        "signature",
        "annotation",
    ]


def test_permission_matrix_and_policy():
    assert allowed_changes(1) == ["signature"]
    assert allowed_changes(2) == ["form_fill", "signature"]
    assert allowed_changes(3) == ["annotation", "form_fill", "signature"]
    assert "annotation" not in allowed_changes(1)
    annotated = pdf(revisions=[revision(1, 0, 1000),
                               revision(2, 1000, 2000, "annotation")])
    assert check_signature(annotated)["stage"] == "permission"
    assert check_signature(annotated)["stages"] == list(STAGES[:5])
    assert check_signature(annotated, "relaxed")["state"] == "valid"
    assert check_signature(pdf())["state"] == "valid"