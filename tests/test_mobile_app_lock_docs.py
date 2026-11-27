"""Ensure mobile app-lock documentation stays discoverable for the iOS companion."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_mobile_app_lock_doc_exists_and_covers_methods():
    doc = (ROOT / "docs" / "mobile-app-lock.md").read_text(encoding="utf-8")
    assert "Face ID" in doc
    assert "Sign in with Apple" in doc
    assert "Google" in doc
    assert "NETSCANNER_GOOGLE_IOS_CLIENT_ID" in doc


def test_ios_faceid_usage_description_present():
    plist = (ROOT / "mobile" / "ios" / "NetScanner" / "Info.plist").read_text(encoding="utf-8")
    assert "NSFaceIDUsageDescription" in plist


def test_sign_in_with_apple_entitlement_present():
    ents = (ROOT / "mobile" / "ios" / "NetScanner" / "NetScanner.entitlements").read_text(
        encoding="utf-8"
    )
    assert "com.apple.developer.applesignin" in ents
