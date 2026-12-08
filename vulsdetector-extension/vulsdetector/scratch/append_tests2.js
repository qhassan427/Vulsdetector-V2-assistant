const fs = require('fs');

fs.appendFileSync('tests/corpus/integer_allocation_size.cpp', '\n#include <stdint.h>\nsize_t read_untrusted_size();\nvoid io_vuln_stale(size_t n) { if (n <= SIZE_MAX / 4) { n = read_untrusted_size(); void* p = malloc(n * 4); } }\n');

fs.appendFileSync('tests/corpus/lifetime_use_after_free.cpp', '\nvoid uaf_vuln_read() { char* p = (char*)malloc(10); free(p); printf("%c", p[0]); }\n');
