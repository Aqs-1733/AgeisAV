"""Inert PDF controls for exact bytes, action counts and independent Sigma."""
from pathlib import Path
import pytest
from aegisav import static_sigma
from aegisav.yara_engine import load_yara_engine
from experiments.build_archive2025_r13 import SPECS, NAMES

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope='module')
def assets():
    base = ROOT / 'rules/yara/archive2025_candidates'
    return load_yara_engine(base, base / 'metadata.json'), static_sigma.load_assets(ROOT / 'rules/sigma/archive2025_static')


def control(spec, omit=None, count=8):
    chunks = {'producer': 'wkhtmltopdf'.encode('utf-16be'), 'route': spec['route'].encode(),
              'image': b'/Subtype /Image', 'link': b'/Subtype /Link\n' * count,
              'action': b'/S /URI\n' * count, 'uri': b'/URI (https://example.invalid/)\n' * count}
    if spec['extra'] == 'cms':
        chunks['extra'] = b'/wp-content/plugins/formcraft/file-upload/server/content/files/'
    elif spec['extra'] == 'qt':
        chunks['extra'] = 'Qt 4.8.7'.encode('utf-16be')
    else:
        chunks['extra'] = b'feedproxy.google.com/~r/INERT/~3/INERT'
    return b'%PDF-1.4\n' + b' ' * 256 + b'\n'.join(value for key, value in chunks.items() if key != omit)


def both(assets, raw):
    y = {r['rule_id'] for r in assets[0].scan(raw)['evidence']} & NAMES
    s = {r['feature_set'] for r in static_sigma.analyze(raw, assets[1])['matches']} & NAMES
    assert y == s
    return y


@pytest.mark.parametrize('spec', SPECS, ids=lambda s: s['name'])
def test_pdf_conjunctions_and_threshold_boundaries(assets, spec):
    assert spec['name'] in both(assets, control(spec))
    assert spec['name'] not in both(assets, control(spec, count=7))
    for omit in ('producer', 'route', 'image', 'link', 'action', 'uri', 'extra'):
        assert spec['name'] not in both(assets, control(spec, omit=omit))
    assert spec['name'] not in both(assets, control(spec).replace(b'%PDF-', b'INERT'))
    assert spec['name'] not in both(assets, control(spec).replace('wkhtmltopdf'.encode('utf-16be'), b'wkhtmltopdf'))


def test_cms_alternative_and_no_generic_cdn_or_producer_alert(assets):
    spec = SPECS[0]
    raw = control(spec).replace(b'/wp-content/plugins/formcraft/file-upload/server/content/files/',
                                b'/wp-content/plugins/super-forms/uploads/php/files/')
    assert spec['name'] in both(assets, raw)
    raw = b'%PDF-1.4\n' + 'wkhtmltopdf Qt 4.8.7'.encode('utf-16be') + b' ' * 256
    raw += b'/Subtype /Image\n' + b'/Subtype /Link\n/S /URI\n/URI (https://cdn.s123-cdn-static.com/manual.pdf)\n' * 30
    assert not both(assets, raw)


def test_pdf_static_sigma_does_not_call_yara(assets, monkeypatch):
    monkeypatch.setattr('aegisav.yara_engine.YaraEngine.scan', lambda *a, **k: pytest.fail('independent Sigma required'))
    for spec in SPECS:
        assert spec['name'] in {r['feature_set'] for r in static_sigma.analyze(control(spec), assets[1])['matches']}
