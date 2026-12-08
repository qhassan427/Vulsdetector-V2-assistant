"""Generate a self-contained review page for the blind validation batch.

Reading 37 alerts out of a 190KB markdown file and hand-editing a CSV is slow
and error-prone. This produces a single HTML file with the same content, one
alert per card, keyboard-driven, autosaving to localStorage, and exporting the
CSV the scorer already expects.

The answer key is read only to recover the R-number to record_id mapping. The
labels themselves are never emitted — the page stays blind, which is the whole
point of the exercise.

Run:  python finetune_v2/build_validation_ui.py
Then open validation/batch_v1/review.html in a browser.
"""

from __future__ import annotations

import html
import json
import os
from typing import Any, Iterable

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BATCH = os.path.join(ROOT, "validation", "batch_v1")
CORPUS = os.path.join(ROOT, "corpus")


def read_jsonl(path: str) -> Iterable[dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def main() -> None:
    with open(os.path.join(BATCH, ".answer_key.json"), encoding="utf-8") as handle:
        key = json.load(handle)
    alerts = {a["record_id"]: a for a in read_jsonl(os.path.join(CORPUS, "alerts.jsonl"))}
    labels = {l["record_id"]: l for l in read_jsonl(os.path.join(CORPUS, "labels.jsonl"))}

    cards = []
    for rid in sorted(key):
        record_id = key[rid]["record_id"]
        alert = alerts[record_id]
        evidence = alert.get("reviewer_evidence") or {}
        patch = (evidence.get("patch") or "").strip()
        fixed = (evidence.get("fixed_context") or "").strip()

        extra = ""
        if patch:
            extra = (f'<h4>Patch applied later <span class="hint">(evidence, not proof)</span></h4>'
                     f'<pre class="diff">{html.escape(patch[:3000])}</pre>')
        elif fixed:
            extra = (f'<h4>Fixed revision of this function</h4>'
                     f'<pre>{html.escape(fixed[:3000])}</pre>')

        cards.append(f"""
<section class="card" id="{rid}" data-id="{rid}">
  <header>
    <span class="rid">{rid}</span>
    <span class="meta">{html.escape(alert['engine'])} &middot;
      <code>{html.escape(alert['rule_id'])}</code> &middot;
      {html.escape(', '.join(alert.get('reported_cwes') or []) or 'CWE unspecified')} &middot;
      {html.escape(str(labels[record_id].get('repo_name') or 'n/a'))}</span>
  </header>
  <h4>Analyzer message</h4>
  <pre class="msg">{html.escape((alert.get('message') or '').strip())}</pre>
  <h4>Flagged line</h4>
  <pre class="flagged">{html.escape(alert['flagged_line'])}</pre>
  <h4>Function (vulnerable revision)</h4>
  <pre>{html.escape(alert['context'][:9000])}</pre>
  {extra}
  <div class="verdict">
    <label><input type="radio" name="v_{rid}" value="true_positive"> real defect <kbd>1</kbd></label>
    <label><input type="radio" name="v_{rid}" value="false_positive"> not a defect <kbd>2</kbd></label>
    <label><input type="radio" name="v_{rid}" value="uncertain"> uncertain <kbd>3</kbd></label>
    <input type="text" class="note" name="n_{rid}" placeholder="note (optional)">
  </div>
</section>""")

    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>VulsDetector — blind validation batch v1</title>
<style>
 :root {{ color-scheme: light dark; }}
 body {{ font: 15px/1.55 system-ui, sans-serif; margin: 0; padding: 0 0 120px;
        background: Canvas; color: CanvasText; }}
 .bar {{ position: sticky; top: 0; z-index: 10; padding: 10px 20px;
        background: Canvas; border-bottom: 1px solid rgba(128,128,128,.35);
        display: flex; gap: 16px; align-items: center; flex-wrap: wrap; }}
 .bar strong {{ font-size: 16px; }}
 progress {{ width: 220px; }}
 button {{ font: inherit; padding: 6px 14px; border-radius: 6px; cursor: pointer;
          border: 1px solid rgba(128,128,128,.5); background: transparent; color: inherit; }}
 button.primary {{ background: #2563eb; color: #fff; border-color: #2563eb; }}
 main {{ max-width: 1000px; margin: 0 auto; padding: 20px; }}
 .card {{ border: 1px solid rgba(128,128,128,.35); border-radius: 10px;
         padding: 16px 20px; margin: 0 0 28px; }}
 .card.done {{ border-color: #16a34a; }}
 header {{ display: flex; gap: 12px; align-items: baseline; flex-wrap: wrap;
          margin-bottom: 10px; }}
 .rid {{ font-weight: 700; font-size: 19px; }}
 .meta {{ opacity: .75; font-size: 13px; }}
 h4 {{ margin: 14px 0 4px; font-size: 12px; text-transform: uppercase;
      letter-spacing: .06em; opacity: .65; }}
 .hint {{ text-transform: none; letter-spacing: 0; font-weight: 400; }}
 pre {{ background: rgba(128,128,128,.12); padding: 10px 12px; border-radius: 6px;
       overflow-x: auto; font: 12.5px/1.5 ui-monospace, monospace; margin: 0; }}
 pre.flagged {{ background: rgba(220,38,38,.14); }}
 pre.msg {{ white-space: pre-wrap; }}
 pre.diff {{ background: rgba(37,99,235,.10); }}
 .verdict {{ margin-top: 16px; padding-top: 14px;
            border-top: 1px solid rgba(128,128,128,.3);
            display: flex; gap: 18px; align-items: center; flex-wrap: wrap; }}
 .verdict label {{ cursor: pointer; }}
 kbd {{ font: 11px ui-monospace, monospace; opacity: .5; border: 1px solid;
       border-radius: 3px; padding: 0 4px; }}
 .note {{ flex: 1; min-width: 220px; font: inherit; padding: 5px 8px;
         border-radius: 5px; border: 1px solid rgba(128,128,128,.45);
         background: transparent; color: inherit; }}
</style></head><body>
<div class="bar">
  <strong>Blind validation batch v1</strong>
  <progress id="prog" max="{len(key)}" value="0"></progress>
  <span id="count">0 / {len(key)}</span>
  <button id="next">Next unanswered</button>
  <button id="export" class="primary">Download answers.csv</button>
  <span class="meta">answers autosave in this browser</span>
</div>
<main>
  <p class="meta">Decide whether each <strong>alert</strong> reports a real defect at that
  location — not whether the code is good overall. Answer the question the rule asks.
  <strong>Use “uncertain” freely</strong>; it is excluded from the agreement score, and
  forcing a verdict you do not believe makes the result meaningless. The patch shown is
  evidence, not proof — code is often changed for unrelated reasons.</p>
  {''.join(cards)}
</main>
<script>
 const KEY = 'vulsdetector-validation-v1';
 const store = JSON.parse(localStorage.getItem(KEY) || '{{}}');

 function apply() {{
   for (const [id, v] of Object.entries(store)) {{
     const radio = document.querySelector(`input[name="v_${{id}}"][value="${{v.verdict}}"]`);
     if (radio) radio.checked = true;
     const note = document.querySelector(`input[name="n_${{id}}"]`);
     if (note && v.note) note.value = v.note;
   }}
   refresh();
 }}
 function refresh() {{
   let done = 0;
   document.querySelectorAll('.card').forEach(card => {{
     const id = card.dataset.id;
     const has = store[id] && store[id].verdict;
     card.classList.toggle('done', !!has);
     if (has) done++;
   }});
   document.getElementById('prog').value = done;
   document.getElementById('count').textContent = done + ' / {len(key)}';
 }}
 function save() {{ localStorage.setItem(KEY, JSON.stringify(store)); refresh(); }}

 document.addEventListener('change', e => {{
   const m = /^([vn])_(R\\d+)$/.exec(e.target.name || '');
   if (!m) return;
   const id = m[2];
   store[id] = store[id] || {{}};
   if (m[1] === 'v') store[id].verdict = e.target.value;
   else store[id].note = e.target.value;
   save();
 }});
 document.addEventListener('input', e => {{
   if ((e.target.name || '').startsWith('n_')) {{
     const id = e.target.name.slice(2);
     store[id] = store[id] || {{}};
     store[id].note = e.target.value;
     localStorage.setItem(KEY, JSON.stringify(store));
   }}
 }});

 // 1/2/3 set the verdict for whichever card is nearest the top of the viewport.
 document.addEventListener('keydown', e => {{
   if (!['1','2','3'].includes(e.key)) return;
   if (['INPUT','TEXTAREA'].includes(document.activeElement.tagName)) return;
   const verdict = {{'1':'true_positive','2':'false_positive','3':'uncertain'}}[e.key];
   let best = null, bestTop = Infinity;
   document.querySelectorAll('.card').forEach(c => {{
     const top = Math.abs(c.getBoundingClientRect().top - 90);
     if (top < bestTop) {{ bestTop = top; best = c; }}
   }});
   if (!best) return;
   const radio = best.querySelector(`input[value="${{verdict}}"]`);
   radio.checked = true;
   store[best.dataset.id] = Object.assign(store[best.dataset.id] || {{}}, {{verdict}});
   save();
 }});

 document.getElementById('next').onclick = () => {{
   const pending = [...document.querySelectorAll('.card')]
     .find(c => !(store[c.dataset.id] && store[c.dataset.id].verdict));
   (pending || document.body).scrollIntoView({{behavior:'smooth', block:'start'}});
 }};

 document.getElementById('export').onclick = () => {{
   const ids = [...document.querySelectorAll('.card')].map(c => c.dataset.id);
   const esc = s => `"${{String(s||'').replace(/"/g,'""')}}"`;
   const rows = ['id,verdict,confidence,note'].concat(
     ids.map(id => [id, (store[id]||{{}}).verdict || '', '', esc((store[id]||{{}}).note || '')].join(',')));
   const blob = new Blob([rows.join('\\n') + '\\n'], {{type:'text/csv'}});
   const a = document.createElement('a');
   a.href = URL.createObjectURL(blob);
   a.download = 'answers.csv';
   a.click();
 }};

 apply();
</script></body></html>"""

    out = os.path.join(BATCH, "review.html")
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(page)

    assert "codex_label" not in page and "true_positive\"," not in page.split("verdict")[0]
    print(f"wrote {out}  ({len(page)//1024} KB, {len(key)} alerts, labels not included)")


if __name__ == "__main__":
    main()
