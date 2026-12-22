from kvant import datastore


def test_every_entry_sourced():
    assert datastore.validate_all() == []


def test_sources_have_url_and_date():
    for sid, s in datastore.sources().items():
        assert s["url"].startswith("https://"), sid
        assert len(str(s["retrieved"])) == 10, sid
