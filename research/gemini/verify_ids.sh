#!/usr/bin/env bash
# Resolve every identifier in the Gemini dossier against an authoritative registry:
# arXiv IDs via the arXiv API (batched), DOIs via the CrossRef REST API.
cd "$(dirname "$0")" || exit 1
IDS=$(node -e "require('./_ids.json').filter(r=>r.key.startsWith('arXiv')).forEach(r=>console.log(r.key.slice(6)))" | paste -sd, -)
echo "=== ARXIV (batched) ==="
curl -s "http://export.arxiv.org/api/query?id_list=${IDS}&max_results=60" \
 | tr '\n' ' ' \
 | sed 's/<entry>/\n<entry>/g' \
 | grep '<entry>' \
 | sed -E 's#.*<id>http://arxiv.org/abs/([^<]*)</id>.*#\1|&#' \
 | sed -E 's#\|.*<title>([^<]*)</title>.*#|\1#' \
 | sed -E 's/[[:space:]]+/ /g'

echo
echo "=== CROSSREF ==="
node -e "require('./_ids.json').filter(r=>r.key.startsWith('doi')).forEach(r=>console.log(r.key.slice(4)))" | while read -r d; do
  t=$(curl -s -H "User-Agent: fyp-citation-check/1.0 (mailto:sfaiq19@gmail.com)" \
        "https://api.crossref.org/works/${d}" \
      | node -e "let s='';process.stdin.on('data',c=>s+=c).on('end',()=>{try{const j=JSON.parse(s);const m=j.message;console.log((m.title&&m.title[0]||'(no title)')+' :: '+((m['container-title']||[])[0]||'')+' :: '+(((m.issued||{})['date-parts']||[[]])[0][0]||''))}catch(e){console.log('NOT_FOUND')}})")
  echo "${d} | ${t}"
done
