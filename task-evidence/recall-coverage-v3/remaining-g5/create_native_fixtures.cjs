const fs = require('node:fs');
const path = require('node:path');
const root = process.argv[2];
function put(rel, body) { const file = path.join(root, rel); fs.mkdirSync(path.dirname(file), {recursive:true}); fs.writeFileSync(file, body, 'utf8'); }
const safe = 'int main(void) { return 0; }\n';
put('fixtures/empty-complete/main.c', safe);
const repeated = ['#include <string.h>', 'void many(void) {', '  char dst[8];', '  const char *src =  x;'];
for (let i = 0; i < 200; i++) repeated.push('  strcpy(dst, src); /* case ' + (i + 1) + ' */');
repeated.push('}', '');
put('fixtures/one-file-200/alerts.c', repeated.join('\n'));
put('fixtures/partial-missing-header/partial.c', '#include generated_config.h\n#include <string.h>\nvoid partial(void) { char dst[4]; const char *src=source; strcpy(dst, src); }\n');
put('fixtures/multi-root-a/a.c', safe);
put('fixtures/multi-root-b/b.c', '#include <string.h>\nvoid b(void) { char d[2]; strcpy(d, long); }\n');
const ws = {folders:[{path:'../multi-root-a'},{path:'../multi-root-b'}],settings:{'security.workspace.trust.enabled':false}};
put('fixtures/multi-root.code-workspace', JSON.stringify(ws, null, 2));
const large = path.join(root, 'fixtures/large-discovery'); fs.mkdirSync(large, {recursive:true});
for (let i = 0; i < 2001; i++) fs.writeFileSync(path.join(large, 'f' + String(i).padStart(4,'0') + '.c'), safe);
