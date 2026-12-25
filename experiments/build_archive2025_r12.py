"""Build R12 nonhash conjunctions with explicit evidence and source attribution."""
from pathlib import Path
import json
ROOT=Path(__file__).resolve().parents[1]
SPECS=ROOT/'experiments/archive2025_r12_specs.json'

def groups(spec):
    return spec.get('groups') or [[[value,mods]] for value,mods in spec['markers']]

def block(spec):
    parts=[];conditions=[]
    for i,group in enumerate(groups(spec)):
        keys=[]
        for j,(value,mods) in enumerate(group):
            assert set(mods.split())<={'ascii','wide','nocase','fullword'}
            key=f'g{i}p{j}';keys.append(key)
            parts.append(f'        ${key} = {json.dumps(value)} {mods}')
        conditions.append('$'+keys[0] if len(keys)==1 else '1 of ($g'+str(i)+'p*)')
    guard='pe.is_pe' if spec['pe'] else 'uint16(0) != 0x5A4D'
    for dll,api in spec.get('imports',[]):conditions.append(f'pe.imports({json.dumps(dll)}, {json.dumps(api)})')
    author='AegisAV course integration'+('; marker references: '+spec['upstream_author'] if spec.get('upstream_author') else '')
    return ('rule '+spec['name']+' : feedback_candidate heuristic\n{\n    meta:\n'+
     '        author = '+json.dumps(author)+'\n        version = "1.0.0"\n        description = '+json.dumps(spec['description'])+
     '\n    strings:\n'+'\n'.join(parts)+'\n    condition:\n        filesize >= 128 and filesize <= 16MB and '+guard+' and\n        '+
     ' and\n        '.join(conditions)+'\n}\n')

def build():
    specs=json.loads(SPECS.read_bytes());assert len(specs)>=20
    directory=ROOT/'rules/yara/archive2025_candidates'
    old=json.loads((directory/'metadata.json').read_bytes());names={r['name'] for r in specs}
    metadata=[r for r in old if r['rule_id'] not in names]
    files={False:[],True:[]}
    for spec in specs:
        derived=bool(spec.get('source'));files[derived].append(block(spec))
        source='; '.join(f'archive:Malware2025_1/index{i}/r12-structured-feature-review' for i in spec['indices'])
        if derived:source+='; reference:'+spec['source']
        metadata.append({'rule_id':spec['name'],'family':'Archive','feature_type':'Feature','description':spec['description'],
          'author':'AegisAV course integration'+('; attributed public marker references' if derived else ''),
          'source':source,'version':'1.0.0','confidence':'experimental; original/benign proof recorded separately',
          'scope':'Static feature conjunction; not a confirmed malicious label or observed runtime behavior',
          'rule_origin':spec['origin'],'rule_kind':'heuristic','enabled_by_default':False,'automatic_malware_verdict_allowed':False,
          'reference_label':'unknown','admission_status':'awaiting_original_benign_and_independent_confirmation',
          **({'license':'GPL-2.0; preserve per-rule author and referenced source notices'} if derived else {})})
    for derived,blocks in files.items():
        filename='zzzzzzzzz_public_features_r12.yar' if derived else 'zzzzzzzz_reviewed_features_r12.yar'
        note=('/* Attributed marker conjunctions derived from Yara-Rules/rules, GPL-2.0.\n'
              ' * Upstream commit 0f93570194a80d2f2032869055808b0ddcdfb360.\n'
              ' * Original authors are named per rule; original source notices remain in quality/public_candidates.\n'
              ' * Public-derived candidates are not counted as original project-authored rules. */\n\n') if derived else '/* Project-authored static combinations from allowlisted R12 evidence; experimental, not independent labels. */\n\n'
        (directory/filename).write_text(note+'\n'.join(blocks),encoding='utf-8')
    assert len({r['rule_id'] for r in metadata})==len(metadata)
    (directory/'metadata.json').write_text(json.dumps(metadata,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'new_nonhash_yara':len(specs),'project_authored':len(files[False]),'public_derived':len(files[True]),'original_validation':'pending'}))

if __name__=='__main__':build()
