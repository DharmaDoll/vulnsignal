from unittest.mock import patch

from sync import hot_intel, zero_wire


def test_review_round_trip(tmp_path, monkeypatch):
    xml = """<rss xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel>
    <item><title>PHP briefing</title><link>https://radar.cloudflare.com/php</link>
    <description>Priority update</description>
    <content:encoded>CVE-2026-12345 fixed. Previously CVE-2025-12345.</content:encoded>
    </item><item><title>Unassigned</title><link>https://radar.cloudflare.com/unknown</link></item>
    </channel></rss>"""
    monkeypatch.setattr(zero_wire, "DIRECTORY", tmp_path)
    with patch.object(hot_intel, "fetch_text", return_value=xml), patch.object(hot_intel, "add_article_metadata") as follow:
        def read():
            return hot_intel.fetch_rss_feed_items(zero_wire.FEED, zero_wire.URL)

        assert [r["cve_ids"] for r in read()] == [[], []]
        articles = list((tmp_path / "articles").glob("*.json"))
        assert len(articles) == 2
        key = next(p.stem for p in articles if "CVE-2026-12345" in p.read_text())
        monkeypatch.setattr("sys.argv", ["review", "--key", key, "--subjects", "CVE-2026-12345"])
        zero_wire.main()
        assert [r["cve_ids"] for r in read()] == [["CVE-2026-12345"], []]
        follow.assert_not_called()
