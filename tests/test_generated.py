from detections.convert import ROOT, build


def test_generated_files_are_up_to_date():
    stale = [str(p.relative_to(ROOT)) for p, c in build().items() if not p.exists() or p.read_text(encoding="utf-8") != c]
    assert not stale, f"run `python -m detections.convert`: {stale}"
