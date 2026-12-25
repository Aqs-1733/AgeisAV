"""Combine static parent/member evidence without inventing cross-member matches."""
from vm.static_views import inspect
from vm.pdf_static_views import normalize as normalize_pdf


def scan(data, scan_view):
    """scan_view returns real YARA and independent static Sigma evidence.

    Every view is scanned separately: strings in unrelated members are never
    concatenated into a synthetic positive. Parent file counting stays with the
    caller, regardless of how many rules or children match.
    """
    parent=scan_view(data)
    out={**parent,'yara_evidence':[dict(r) for r in parent['yara_evidence']],
         'sigma_matches':[dict(r) for r in parent['sigma_matches']]}
    expanded=inspect(data)
    gaps=list(expanded['gaps']);statuses=[]
    pdf_streams=[];pdf_bytes=0
    def pdf_view(raw,chain):
        nonlocal pdf_bytes
        if not raw.startswith(b'%PDF-'):return
        remaining=min(16*1024**2-pdf_bytes,48*1024**2-len(raw)-4096)
        provenance={'container':'pdf_flate_normalized','member_chain':list(chain)}
        if remaining<=0:
            gaps.append({**provenance,'reason':'pdf_expanded_byte_limit'});return
        pdf=normalize_pdf(raw,max_expanded=remaining)
        gaps.extend({**g,**provenance} for g in pdf['gaps'])
        pdf_bytes+=sum(s['decoded_bytes'] for s in pdf['streams'])
        pdf_streams.extend({**s,'member_chain':list(chain)} for s in pdf['streams'])
        if pdf['data'] is not None:
            result=scan_view(pdf['data'])
            statuses.append({**provenance,'completed':result['processing_status']=='completed'})
            if result['processing_status']!='completed':gaps.append({**provenance,'reason':'pdf_normalized_engine_scan_gap'})
            out['yara_evidence'].extend({**r,**provenance} for r in result['yara_evidence'])
            out['sigma_matches'].extend({**r,**provenance} for r in result['sigma_matches'])
    pdf_view(data,())
    for view in expanded['views']:
        result=scan_view(view.data)
        provenance={'container':view.container,'member_chain':list(view.chain)}
        statuses.append({**provenance,'completed':result['processing_status']=='completed'})
        if result['processing_status']!='completed':
            gaps.append({**provenance,'reason':'container_engine_scan_gap'})
        out['yara_evidence'].extend({**r,**provenance} for r in result['yara_evidence'])
        out['sigma_matches'].extend({**r,**provenance} for r in result['sigma_matches'])
        pdf_view(view.data,view.chain)
    if out['yara_evidence'] and out['yara_status']=='no_match':out['yara_status']='matched'
    if out['sigma_matches'] and out['sigma_status']=='no_match':out['sigma_status']='matched'
    out['container_inspection']={'views_scanned':len(statuses),'expanded_bytes':expanded['expanded_bytes'],
        'gaps':gaps,'view_statuses':statuses,'sample_execution':False,
        'password_attempts':0,'members_written':False,'pdf_flate_streams':pdf_streams,'pdf_expanded_bytes':pdf_bytes}
    if gaps and out['processing_status']=='completed':out['processing_status']='container_inspection_gap'
    return out
