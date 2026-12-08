import csv,json,pathlib,collections
root=pathlib.Path("D:/FYP/task-evidence/recall-coverage-v3/ui-new-acceptance-sol-2026-10-06")
csv.field_size_limit(32*1024*1024)
results=[]
for folder in ['workspace','repair-workspace','bulk-workspace','real-kilo-workspace']:
 for p in (root/folder).rglob('*.json'):
  if p.parent.name!='.vulsdetector-reports': continue
  data=json.loads(p.read_text(encoding='utf-8-sig'))
  with p.with_suffix('.csv').open(encoding='utf-8-sig',newline='') as f: rows=list(csv.DictReader(f))
  with p.with_suffix('.coverage.csv').open(encoding='utf-8-sig',newline='') as f: coverage_rows=list(csv.DictReader(f))
  assert len([r for r in coverage_rows if r['rowKind']=='outcome'])==len(data['coverage']['engineOutcomes']),'Coverage CSV outcome mismatch'
  summary_row=next(r for r in coverage_rows if r['rowKind']=='summary')
  for field in ['includedFiles','analyzedFiles','completeFiles','partialFiles','failedFiles','skippedFiles','cancelledFiles','unknownFiles']:
   assert int(summary_row[field])==data['coverage']['counts'][field],field
  findings=data['findings']; assert len(rows)==len(findings),(str(p),len(rows),len(findings))
  totals=collections.Counter(f['engine'] for f in findings)
  assert {r['label']:r['count'] for r in data['dashboard']['engineCounts']}==dict(totals),'Engine dashboard mismatch'
  assert sum(r['count'] for r in data['dashboard']['cweCounts'])==len(findings),'CWE dashboard mismatch'
  results.append({'file':str(p),'jsonFindings':len(findings),'csvRows':len(rows),'engines':dict(totals),'fixReady':sum(bool(f['fixReady']) for f in findings),'coverage':data.get('coverage')})
(root/'export-parity.json').write_text(json.dumps(results,indent=2),encoding='utf-8')
print(json.dumps([{'file':r['file'],'alerts':r['jsonFindings'],'csv':r['csvRows'],'fixReady':r['fixReady']} for r in results],indent=2))
