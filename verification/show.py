import json,os,pathlib,subprocess
d=pathlib.Path(__file__).parent
q=subprocess.run([os.environ.get('OCI_GO','go'),'test','-p=2','-mod=readonly','-json','-count=1','./...'],cwd=d/'contract',capture_output=True)
labels={'TestUpperFileOverridesLower':'Upper file overrides lower file','TestWhiteoutDeletesLowerMember':'Whiteout removes lower member','TestWhiteoutBeforeRecreationPreservesUpper':'Whiteout before recreation','TestWhiteoutOrderingDoesNotDeleteSameLayerFile':'Same-layer ordering keeps new content','TestOpaqueMarkerPreservesSameLayerChildren':'Opaque keeps new children','TestDirectoryReplacesFile':'Directory replaces a lower file','TestPathsAreResolvedInVirtualRoot':'Paths stay in virtual root','TestUnresolvedLinkIsNotDeletion':'Unresolved link stays visible','TestProvenanceUsesVisibleContentDigest':'Provenance binds visible content'}
rows=[]
for line in q.stdout.splitlines():
 if not line.startswith(b'{'):continue
 e=json.loads(line)
 if e.get('Test') in labels and e.get('Action') in ['pass','fail']:rows.append((e['Action'],labels[e['Test']]))
print('Local OCI layer checks\nTiny local image layouts; no container required.\n')
for status,label in rows:print(('PASS  ' if status=='pass' else 'FAIL  ')+label)
if len(rows)!=9:print(q.stderr.decode(errors='replace'));raise SystemExit(2)
w=json.loads((d/'contract/ordering-result.json').read_text())
print('\nWhiteout first, content:',repr(w['whiteout_first']))
print('Whiteout last, content:',repr(w['whiteout_last']))
print('Whiteout last, error:',w['whiteout_last_error'])
print('Passed:',sum(s=='pass' for s,_ in rows),' Failed:',sum(s=='fail' for s,_ in rows))
raise SystemExit(q.returncode)
