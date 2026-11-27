from app.risk import score_device


def test_unknown_device_scores_higher():
    known = score_device(is_trusted=True, is_known=True, severities=["info"])
    unknown = score_device(is_trusted=False, is_known=False, severities=["info"])
    assert unknown > known


def test_critical_exposure_increases_score():
    mild = score_device(is_trusted=True, is_known=True, severities=["low"])
    harsh = score_device(is_trusted=True, is_known=True, severities=["critical"])
    assert harsh > mild
