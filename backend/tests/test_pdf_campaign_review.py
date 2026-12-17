import threading
import time

from aegisav.file_formats import pdf_prominent_link
from aegisav.scan_process import ProcessScanner
from experiments.pdf_campaign_review import directory_key, review_counts


def test_pdf_link_area_requires_related_annotations_and_stays_review_only():
    first = b"%PDF-1.7\n/Rect [0 0 300 150] /A << /URI (https://event.example/start?id=demo) >>"
    docs = b"".join(b"/Rect [0 0 120 14] /A << /URI (%s://host%d.example/a.pdf) >>"
                    % (b"http" if i % 2 else b"https", i) for i in range(12))
    data = first + docs
    for other in (first.replace(b"150", b"14"), first.replace(b"300", b"NaN"),
                  first.replace(b"event", b"host1"), first.replace(b"/A", b"endobj /A"),
                  first.replace(b"event.example", b"[bad")):
        assert not pdf_prominent_link(other + docs)
    assert not pdf_prominent_link(data.replace(b"http:", b"https:"))
    assert not pdf_prominent_link(data + bytes(1024**2))
    report = ProcessScanner.for_static_service().scan(data, threading.Event(), time.monotonic() + 15)
    assert report["review_signals"] == ["pdf_prominent_external_link"]
    assert report["verdict"] == "undetermined"
    assert "event.example" not in str(report)


def test_directory_overlap_needs_distinct_prior_alerts_and_a_new_file():
    docs = b"".join(b"/URI(https://notes-%d.example/guide.pdf)" % i for i in range(12))
    data = b"%PDF-1.7\n" + docs + b"/URI(https://library.example/find?course=math)"
    key = directory_key(data)
    assert key and key == directory_key(data.replace(b"math", b"music"))
    assert key != directory_key(data.replace(b"course=", b"term="))
    assert directory_key(data.replace(b"library.example", b"notes-0.example")) is None
    assert directory_key(data + b"/URI(https://other.example/)") is None
    assert directory_key(data + bytes(1024**2)) is None
    old = [("a", "suspicious", key), ("b", "suspicious", key)]
    new = ("d", "undetermined", key)
    assert review_counts(old + old + [("c", "benign", key)], [new]) == [0]
    old += [("c", "malicious", key), ("seen", "undetermined", key)]
    assert review_counts(old, [new, new, old[-1], ("e", "suspicious", key)]) == [3, 0, 0, 0]
