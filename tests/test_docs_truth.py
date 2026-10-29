"""The templates say only what the code does today (07 ES0, the truth slice)."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_the_data_handling_template_says_evidence_is_plaintext_until_encryption_ships():
    """DATA-06: evidence and run records are owner-only plaintext files; encryption per engagement is planned, not built."""
    data = (ROOT / "templates" / "data-handling.md").read_text()
    roe = (ROOT / "templates" / "rules-of-engagement.md").read_text()
    for text in (data, roe):
        assert "encrypted per engagement" not in text
        assert "per-engagement key" not in text
        assert "per-engagement encryption key" not in text
    assert "encrypted with a per-engagement key" not in data
    # The dated notice under section 3, and the retention and destruction rows that follow from it.
    notice = data.split("## 3. Storage and access", 1)[1].split("## 4.", 1)[0]
    assert "2026-10-29" in notice and "plaintext" in notice and "slice 2.1" in notice
    assert "encrypted disk" in notice and "every backup" in notice
    retention = data.split("## 6. Retention", 1)[1].split("## 7.", 1)[0]
    for item in ("Raw evidence", "Traffic captures"):
        row = next(line for line in retention.splitlines() if line.startswith(f"| {item} |"))
        assert "deleted" in row.lower() and "key" not in row.lower(), row
    assert "Method: deletion of the files and every backup" in data
    assert "encryption per engagement is planned" in roe
    # The Loot row promises only the scrub that is built: detected secrets in ZAP alerts and crawl pages, nothing more.
    loot = next(line for line in data.splitlines() if line.startswith("| Loot | Credentials"))
    assert "never values" not in loot and "kept as found" in loot and "LIMITATIONS.md" in loot, loot
