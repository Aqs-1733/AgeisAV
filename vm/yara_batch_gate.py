"""Small-batch progression gate; matching is not automatic malware-label admission."""


def decide(rows, *, expected_indices, approved_rule_ids, controls, blocked_rule_ids=()):
    expected = list(expected_indices)
    if not expected or len(expected) > 16 or expected != list(range(expected[0], expected[0]+len(expected))):
        raise ValueError('Expected one contiguous batch of at most 16 archive entries')
    required = {'sha256', 'fuzzy', 'yara_x', 'clamav', 'lightgbm'}
    seen=set(); blockers=[]; matches=[]; versions=set()
    for row in rows:
        index=row['index']
        if index in seen or index not in expected:
            raise ValueError('Unexpected or repeated batch index')
        seen.add(index)
        report=row.get('report',{}); engines=report.get('engines',{})
        complete=(row.get('status')=='completed' and report.get('sha256')==row.get('sha256')
                  and set(engines)==required and all(e.get('status') in
                      ('matched','no_match','not_applicable') for e in engines.values()))
        if not complete:
            blockers.append('incomplete_file:'+str(index))
        yara=engines.get('yara_x',{})
        if yara.get('artifact_version'):versions.add(yara['artifact_version'])
        for hit in yara.get('evidence',[]):
            rule=hit.get('rule_id')
            if rule in blocked_rule_ids:
                blockers.append('blocked_rule_loaded:'+str(rule))
            if (complete and rule in approved_rule_ids and hit.get('rule_origin') in ('course','feedback_candidate')
                    and hit.get('informational') is not True):
                matches.append({'index':index,'sha256':row['sha256'],'rule_id':rule})
    if seen != set(expected):blockers.append('missing_batch_results')
    if len(versions)!=1:blockers.append('missing_or_mixed_rule_versions')
    if not controls or any(c.get('status')!='completed' or c.get('self_yara_rule_ids') for c in controls):
        blockers.append('benign_controls_failed_or_incomplete')
    if not matches:blockers.append('no_real_self_authored_yara_match')
    return {'allow_next_batch':not blockers,'blockers':sorted(set(blockers)),
            'self_authored_matches':matches,'self_authored_hit_files':len({m['index'] for m in matches}),
            'batch_indices':expected,'rule_versions':sorted(versions),'benign_controls':len(controls),
            'rule_admission':'not_implied','independent_accuracy':None}
