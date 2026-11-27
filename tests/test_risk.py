from app.risk import anomaly_score_device, score_device


def test_unknown_device_scores_higher():
    known = score_device(is_trusted=True, is_known=True, severities=["info"])
    unknown = score_device(is_trusted=False, is_known=False, severities=["info"])
    assert unknown > known


def test_critical_exposure_increases_score():
    mild = score_device(is_trusted=True, is_known=True, severities=["low"])
    harsh = score_device(is_trusted=True, is_known=True, severities=["critical"])
    assert harsh > mild


def test_anomaly_score_port_drift_increases():
    steady = anomaly_score_device(
        is_trusted=True,
        is_known=True,
        online=True,
        open_ports=[80],
        baseline_ports={80},
        severities=["info"],
    )
    drift = anomaly_score_device(
        is_trusted=True,
        is_known=True,
        online=True,
        open_ports=[80, 23],
        baseline_ports={80},
        severities=["high"],
    )
    assert drift > steady
