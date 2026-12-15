from experiments.pdf_campaign_review import directory_key, review_counts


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
