'use strict';
/*
 * Cycle 12 prototype — five hand-written harnesses over real toybox/libpng code.
 *
 * Question declared in CYCLE12_PLAN.md before running: does execution REACH the
 * sink? Fewer than 2 of 5 and the cycle declines. A guard-page fault is a
 * violation; a clean exit proves nothing (witnessHarness.ts's asymmetry).
 *
 * Compiles and runs through os.tmpdir() exactly as src/witnessHarness.ts does.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const PRELUDE = `#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <windows.h>
#define VD_REACHED() do { puts("REACHED"); fflush(stdout); } while (0)
static char *vd_guarded(size_t size) {
    SYSTEM_INFO si; GetSystemInfo(&si);
    size_t page = si.dwPageSize, pages = (size + page - 1) / page;
    char *base = (char *)VirtualAlloc(NULL, (pages + 1) * page, MEM_RESERVE, PAGE_NOACCESS);
    if (!base) return NULL;
    if (!VirtualAlloc(base, pages * page, MEM_COMMIT, PAGE_READWRITE)) return NULL;
    return base + (pages * page) - size;   /* flush against the guard */
}
`;

const CASES = [
{ id: '1 toybox lib/lib.c:1206 human_readable_long', body: `
#define HR_SPACE 1
#define HR_B 2
#define HR_1000 4
#define HR_NODOT 8
#define CFG_TOYBOX_DEBUG 0
int human_readable_long(char *buf, unsigned long long num, int dgt, int unit, int style)
{
  unsigned long long snap = 0;
  int len, divisor = (style&HR_1000) ? 1000 : 1024;
  for (;;unit++) {
    if ((len = snprintf(0, 0, "%llu", num))<=dgt) break;
    num = ((snap = num)+(divisor/2))/divisor;
  }
  if (CFG_TOYBOX_DEBUG && unit>8) return sprintf(buf, "%.*s", dgt, "TILT");
  VD_REACHED();
  len = sprintf(buf, "%llu", num);
  if (!(style & HR_NODOT) && unit && len == 1) {
    num = snap/divisor; snap -= num*divisor; snap = ((snap*100)+50)/divisor; snap /= 10;
    len = sprintf(buf, "%llu.%llu", num, snap);
  }
  if (style & HR_SPACE) buf[len++] = ' ';
  if (unit) { unit = " kMGTPEZY"[unit]; if (!(style&HR_1000)) unit = toupper(unit); buf[len++] = unit; }
  else if (style & HR_B) buf[len++] = 'B';
  buf[len] = 0;
  return len;
}
int main(void) {
  char *buf = vd_guarded(4);            /* caller-owned capacity: 4 bytes */
  if (!buf) { puts("GUARD_ALLOC_FAILED"); return 2; }
  int n = human_readable_long(buf, 18446744073709551615ULL, 20, 0, 0);
  printf("RETURNED len=%d\\n", n);
  return 0;
}` },

{ id: '2 toybox scripts/kconfig.c:45 trim', body: `
char *trim(char *s)
{
  int len, in, out;
  while (isspace(*s)) s++;
  len = strlen(s);
  if (*s=='"' && s[len-1]=='"') {
    s[--len]=0;
    s++;
    for (in = out = 0; in<len; in++) {
      if (s[in]=='\\\\') in++;
      VD_REACHED();
      s[out++] = s[in];
    }
    s[out] = 0;
  }
  return s;
}
int main(void) {
  const char *lit = "\\"a\\\\b\\"";        /* quoted, with an escape inside */
  size_t n = strlen(lit);
  char *s = vd_guarded(n + 1);
  if (!s) { puts("GUARD_ALLOC_FAILED"); return 2; }
  memcpy(s, lit, n + 1);
  char *r = trim(s);
  printf("RETURNED %s\\n", r);
  return 0;
}` },

{ id: '3 toybox lib/lib.c:1517 octal_deslash', body: `
void octal_deslash(char *s)
{
  char *o = s;
  while (*s) {
    if (*s == '\\\\') {
      int i, oct = 0;
      for (i = 1; i < 4; i++) {
        if (!isdigit(s[i])) break;
        oct = (oct<<3)+s[i]-'0';
      }
      if (i == 4) { VD_REACHED(); *o++ = oct; s += i; continue; }
    }
    VD_REACHED();
    *o++ = *s++;
  }
  *o = 0;
}
int main(void) {
  const char *lit = "\\\\101\\\\102x";
  size_t n = strlen(lit);
  char *s = vd_guarded(n + 1);
  if (!s) { puts("GUARD_ALLOC_FAILED"); return 2; }
  memcpy(s, lit, n + 1);
  octal_deslash(s);
  printf("RETURNED %s\\n", s);
  return 0;
}` },

{ id: '4 toybox toys/*/sysctl.c:34 split_key', body: `
static char *split_key(char *key)
{
  char *value = strchr(key, '=');
  if (value) { VD_REACHED(); *(value++)=0; }
  return value;
}
int main(void) {
  const char *lit = "a=b";
  size_t n = strlen(lit);
  char *s = vd_guarded(n + 1);
  if (!s) { puts("GUARD_ALLOC_FAILED"); return 2; }
  memcpy(s, lit, n + 1);
  char *v = split_key(s);
  printf("RETURNED %s\\n", v ? v : "(null)");
  return 0;
}` },

{ id: '5 toybox lib/lib.c:864 base64_init', body: `
void base64_init(char *p)
{
  int i;
  for (i = 'A'; i != ':'; i++) {
    if (i == 'Z'+1) i = 'a';
    if (i == 'z'+1) i = '0';
    VD_REACHED();
    *(p++) = i;
  }
  *(p++) = '+';
  *(p++) = '/';
}
int main(void) {
  char *p = vd_guarded(64);      /* the table needs exactly 64 bytes */
  if (!p) { puts("GUARD_ALLOC_FAILED"); return 2; }
  base64_init(p);
  puts("RETURNED (fits exactly)");
  return 0;
}` }
];

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-proto-'));
const results = [];
for (const c of CASES) {
    const src = path.join(dir, `c${results.length}.c`);
    const bin = path.join(dir, `c${results.length}.exe`);
    fs.writeFileSync(src, PRELUDE + c.body, 'utf8');
    let compiled = false, reached = false, faulted = false, note = '';
    try {
        execFileSync('gcc', ['-O0', '-g', '-o', bin, src], { timeout: 60000, stdio: 'pipe' });
        compiled = true;
    } catch (e) {
        note = 'compile: ' + String(e.stderr || e.message).split('\n')[0].slice(0, 120);
    }
    if (compiled) {
        try {
            const out = execFileSync(bin, [], { timeout: 20000, encoding: 'utf8', windowsHide: true });
            reached = /REACHED/.test(out);
            note = (out.split('\n').filter(Boolean).pop() || '').slice(0, 80);
        } catch (e) {
            const out = String(e.stdout || '');
            reached = /REACHED/.test(out);
            faulted = true;
            note = `signal/status=${e.status === undefined ? e.signal : '0x' + (e.status >>> 0).toString(16)}`;
        }
    }
    results.push({ id: c.id, compiled, reached, faulted, note });
}

console.log('\n=== CYCLE 12 PROTOTYPE — 5 hand-written harnesses ===\n');
for (const r of results) {
    console.log(`${r.compiled ? 'COMPILED' : 'NO-BUILD'}  ${r.reached ? 'REACHED ' : 'not-reached'}  ${r.faulted ? 'FAULT   ' : 'clean   '}  ${r.id}`);
    if (r.note) console.log(`          ${r.note}`);
}
const reached = results.filter(r => r.reached).length;
const faulted = results.filter(r => r.faulted).length;
console.log(`\ncompiled ${results.filter(r => r.compiled).length}/5   reached sink ${reached}/5   faulted ${faulted}/5`);
console.log(`decline rule was: fewer than 2 of 5 reaching the sink -> DECLINE. Result: ${reached >= 2 ? 'CLEARS' : 'DECLINES'}`);
console.log('artifacts in', dir);
