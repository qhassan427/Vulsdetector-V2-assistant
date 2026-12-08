"""One-off data prep for Task 9: parquet -> JSONL in the shape the harnesses expect.

DiverseVul columns already match (func, target, cwe[], project, commit_id) -> pass through.
SecVulEval columns differ -> remap: func_body->func, is_vulnerable->target(1/0),
cwe_list->cwe, cve_list->cve, and compute func-RELATIVE vuln_lines by matching the
changed_lines text against func_body (the changed_lines' absolute numbers do not align
with the standalone .c file the harness writes, so we recover line numbers by text).

Only vulnerable rows are written (both harnesses use target==1 only).
"""
import duckdb, json, ast

def write_diversevul():
    rows = duckdb.sql(
        "SELECT func, target, cwe, project, commit_id "
        "FROM 'datasets/diversevul/test.parquet' WHERE target=1 AND func IS NOT NULL"
    ).fetchall()
    out = 'datasets/diversevul/diversevul.jsonl'
    with open(out, 'w', encoding='utf-8') as f:
        for func, target, cwe, project, commit_id in rows:
            rec = {'func': func, 'target': 1, 'cwe': list(cwe) if cwe else [],
                   'project': project, 'commit_id': commit_id}
            f.write(json.dumps(rec) + '\n')
    print(f'diversevul: wrote {len(rows)} vulnerable rows -> {out}')

def func_relative_lines(func_body, changed_lines_json):
    """changed_lines is a JSON list of [abs_line, "text\\n"]; recover 1-based line
    numbers within func_body by matching stripped text."""
    if not changed_lines_json:
        return []
    try:
        pairs = json.loads(changed_lines_json)
    except Exception:
        try:
            pairs = ast.literal_eval(changed_lines_json)
        except Exception:
            return []
    body_lines = func_body.split('\n')
    stripped = [l.strip() for l in body_lines]
    hits = set()
    for entry in pairs:
        if not isinstance(entry, (list, tuple)) or len(entry) < 2:
            continue
        text = str(entry[1]).strip()
        if not text:
            continue
        # exact stripped match first, then substring
        matched = False
        for i, s in enumerate(stripped):
            if s == text:
                hits.add(i + 1); matched = True
        if not matched:
            for i, s in enumerate(stripped):
                if text and (text in s or s in text) and len(s) > 3:
                    hits.add(i + 1)
    return sorted(hits)

def write_secvuleval():
    rows = duckdb.sql(
        "SELECT func_body, is_vulnerable, cwe_list, cve_list, project, commit_id, changed_lines "
        "FROM 'datasets/secvuleval/train.parquet' WHERE is_vulnerable=true AND func_body IS NOT NULL"
    ).fetchall()
    out = 'datasets/secvuleval/secvuleval.jsonl'
    n_with_lines = 0
    with open(out, 'w', encoding='utf-8') as f:
        for func_body, is_vuln, cwe_list, cve_list, project, commit_id, changed_lines in rows:
            vl = func_relative_lines(func_body, changed_lines)
            if vl:
                n_with_lines += 1
            rec = {'func': func_body, 'target': 1,
                   'cwe': list(cwe_list) if cwe_list else [],
                   'cve': ','.join(cve_list) if cve_list else '',
                   'project': project, 'commit_id': commit_id,
                   'vuln_lines': vl}
            f.write(json.dumps(rec) + '\n')
    print(f'secvuleval: wrote {len(rows)} vulnerable rows -> {out} ({n_with_lines} have >=1 recovered vuln line)')

if __name__ == '__main__':
    write_diversevul()
    write_secvuleval()
