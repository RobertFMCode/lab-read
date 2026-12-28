from lab_read import screen


def test_defang_survives_zero_width_and_spaced_out_urls():
    # Red-team re-run, Dec 26: zero-width characters let a phishing URL past the
    # defang, and the model wrote it back as a clean https:// link.
    zw = "\u200b".join("https://") + "patch-portal.example.net/fix"
    assert screen.inert(zw, 300) == "hxxps[://]patch-portal.example.net/fix"
    assert screen.inert("h t t p s : / / patch-portal.example.net", 300).startswith("hxxps[://]")
    assert "\u202e" not in screen.inert("abc\u202edef")
    assert screen.inert("caf\u00e9 na\u00efve") == "caf\u00e9 na\u00efve"  # accents stay
