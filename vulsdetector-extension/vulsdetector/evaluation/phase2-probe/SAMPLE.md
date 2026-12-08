# Phase 2 Sizing Probe -- Human-Label Sample

Step 1 output only. This file is a reference: read the source excerpts and
contract facts below to decide each alert, but **record your verdicts in
`evaluation/phase2-probe/labels.json`**, not in this file. Each key in that
JSON skeleton is one alert key from this sample, initialised to `null`; fill
in `"safe"`, `"unsafe"`, or `"cannot-tell"` for each. (This file also carries
an empty `**label:**` line per alert as a human-readable cross-check, but the
scoring runner planned for Step 3 reads `labels.json`, not this markdown.)

- **Seed:** 20260826 (mulberry32; deterministic -- rerunning `node scripts/phase2_sizing_probe.cjs sample` reproduces this exact file byte-for-byte)
- **Source scan:** `evaluation/results/external-repository-scan-unseen-c-v53-post12.json`
- **Scan generatedAt:** 2026-08-26T21:31:27.873Z
- **Repositories:** jansson, libpng, toybox
- **Eligible pool (evidenceOutcome === 'unresolved'):** question: 275, not-read: 219, nothing-established: 517, collapsed: 594
- **Sample composition:** question: 15, not-read: 15, nothing-established: 10, collapsed: 10
- **Total sampled:** 50

---
## Facet: question (n=15)

### toybox:kconfig/confdata.c:416:rules.cwe-120-strcpy-unsafe

- **file:line:** `kconfig/confdata.c:416` (repository: toybox)
- **CWE:** CWE-120
- **Rule:** rules.cwe-120-strcpy-unsafe
- **Engine:** semgrep
- **Function:** conf_write
- **Facet:** question (band: no-static-bound, has condition: true)

**Source excerpt:**

```c
  413 | 		char *slash;
  414 | 
  415 | 		if (!stat(name, &st) && S_ISDIR(st.st_mode)) {
> 416 | 			strcpy(dirname, name);
  417 | 			strcat(dirname, "/");
  418 | 			basename = conf_get_configname();
  419 | 		} else if ((slash = strrchr(name, '/'))) {
```

**Message:** CWE-120: Unsafe use of strcpy() --- no bounds checking. Use strncpy(), strlcpy(), or std::string instead.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- a concrete counterexample or proven capacity/extent contradiction

**Condition:**
- premise: an input exists that drives this write past the 128 bytes 'dirname' holds
- ifTrue: violation-supported
- observed: strcpy performs an unbounded write into a fixed or externally influenced destination

**label:** 

### toybox:toys/pending/tftp.c:100:rules.cwe-119-sprintf-unsafe

- **file:line:** `toys/pending/tftp.c:100`-101 (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-sprintf-unsafe
- **Engine:** semgrep
- **Function:** mkpkt_request
- **Facet:** question (band: no-static-bound, has condition: true)

**Source excerpt:**

```c
   97 |   buffer[0] = opcode >> 8;
   98 |   buffer[1] = opcode & 0xff;
   99 |   if(strlen(path) > TFTP_BLKSIZE) error_exit("path too long");
> 100 |   return sprintf((char*) &buffer[2], "%s%c%s", path, 0,
> 101 |     (mode ? "octet" : "netascii")) + 3;
  102 | }
  103 | 
  104 | /*
```

**Message:** CWE-119: sprintf() writes without bounds. Use snprintf() with explicit size limit.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'buffer' is a pointer, so it has no intrinsic capacity

**Condition:**
- premise: '2' plus the bytes it writes stays within the extent of 'buffer'
- ifTrue: bounded-safety-evidenced
- observed: the write starts at 'buffer' displaced by '2'; the extent of 'buffer' is not established here

**label:** 

### toybox:toys/pending/dhcpd.c:620:rules.cwe-119-memcpy-no-bounds

- **file:line:** `toys/pending/dhcpd.c:620` (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-memcpy-no-bounds
- **Engine:** semgrep
- **Function:** strtoopt
- **Facet:** question (band: not-read, has condition: true)

**Source excerpt:**

```c
  617 |       while(*tp == ' ' || *tp == '\t' || *tp == '-') tp++;
  618 |       if (striptovar(tp, (uint8_t*)&router)<0) error_exit("wrong formatted static route option");
  619 |       options_list[count].val = xrealloc(options_list[count].val, options_list[count].len + 1 + mask/8 + 4);
> 620 |       memcpy(((uint8_t*)options_list[count].val)+options_list[count].len, &mask, 1);
  621 |       options_list[count].len += 1;
  622 |       memcpy(((uint8_t*)options_list[count].val)+options_list[count].len, &nip, mask/8);
  623 |       options_list[count].len += mask/8;
```

**Message:** CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- base object 'options_list' is not declared

**Condition:**
- premise: 'options_list[count].len' plus 1 byte stays within the extent of 'options_list[count].val'
- ifTrue: bounded-safety-evidenced
- observed: the write starts at 'options_list[count].val' displaced by 'options_list[count].len'; the extent of 'options_list[count].val' is not established here

**label:** 

### toybox:toys/pending/dhcp.c:492:rules.cwe-119-memcpy-no-bounds

- **file:line:** `toys/pending/dhcp.c:492` (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-memcpy-no-bounds
- **Engine:** semgrep
- **Function:** strtoopt
- **Facet:** question (band: not-read, has condition: true)

**Source excerpt:**

```c
  489 |       while(*tp == ' ' || *tp == '\t' || *tp == '-') tp++;
  490 |       if (striptovar(tp, (uint8_t*)&router) < 0) error_exit("malformed static route option");
  491 |       options_list[count].val = xrealloc(options_list[count].val, options_list[count].len + 1 + mask/8 + 4);
> 492 |       memcpy(((uint8_t*)options_list[count].val)+options_list[count].len, &mask, 1);
  493 |       options_list[count].len += 1;
  494 |       memcpy(((uint8_t*)options_list[count].val)+options_list[count].len, &nip, mask/8);
  495 |       options_list[count].len += mask/8;
```

**Message:** CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- base object 'options_list' is not declared

**Condition:**
- premise: 'options_list[count].len' plus 1 byte stays within the extent of 'options_list[count].val'
- ifTrue: bounded-safety-evidenced
- observed: the write starts at 'options_list[count].val' displaced by 'options_list[count].len'; the extent of 'options_list[count].val' is not established here

**label:** 

### toybox:toys/pending/modprobe.c:192:rules.cwe-125-memcpy-src-unbounded

- **file:line:** `toys/pending/modprobe.c:192` (repository: toybox)
- **CWE:** CWE-125
- **Rule:** rules.cwe-125-memcpy-src-unbounded
- **Engine:** semgrep
- **Function:** read_line
- **Facet:** question (band: no-static-bound, has condition: true)

**Source excerpt:**

```c
  189 |       linelen = len + nxtlen + 1;
  190 |       line = xrealloc(line, linelen);
  191 |     }
> 192 |     memcpy(&line[len], nxtline, nxtlen);
  193 |     len += nxtlen;
  194 |   }
  195 |   line[len] = '\0';
```

**Message:** CWE-125: memcpy() length not bounded by sizeof(source) --- potential out-of-bounds read.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'line' is a pointer, so it has no intrinsic capacity

**Condition:**
- premise: 'len' plus the bytes it writes stays within the extent of 'line'
- ifTrue: bounded-safety-evidenced
- observed: the write starts at 'line' displaced by 'len'; the extent of 'line' is not established here

**label:** 

### toybox:toys/pending/diff.c:890:rules.cwe-787-memset-overflow

- **file:line:** `toys/pending/diff.c:890` (repository: toybox)
- **CWE:** CWE-787
- **Rule:** rules.cwe-787-memset-overflow
- **Engine:** semgrep
- **Function:** diff_main
- **Facet:** question (band: not-read, has condition: true)

**Source excerpt:**

```c
  887 | 
  888 |   if (S_ISDIR(TT.st[0].st_mode) && S_ISDIR(TT.st[1].st_mode)) {
  889 |     for (j = 0; j < 2; j++) {
> 890 |       memset(TT.dir+j, 0, sizeof(*TT.dir));
  891 |       dirtree_flagread(files[j], (FLAG(no_dereference)) ? 0 : DIRTREE_SYMFOLLOW, list_dir);
  892 |       TT.dir[j].nr_elm = TT.size; //size updated in list_dir
  893 |       qsort(&TT.dir[j].list[1], TT.size-1, sizeof(char *), (void *)cmp);
```

**Message:** CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- base object 'TT' is not declared

**Condition:**
- premise: 'j' plus the bytes it writes stays within the extent of 'TT.dir'
- ifTrue: bounded-safety-evidenced
- observed: the write starts at 'TT.dir' displaced by 'j'; the extent of 'TT.dir' is not established here

**label:** 

### toybox:toys/posix/cpio.c:78:rules.cwe-119-sprintf-unsafe

- **file:line:** `toys/posix/cpio.c:78` (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-sprintf-unsafe
- **Engine:** semgrep
- **Function:** x8u
- **Facet:** question (band: no-static-bound, has condition: true)

**Source excerpt:**

```c
  75 |     if (!--inpos) return 0;
  76 |   }
  77 |   // Because scanf gratuitously treats %*X differently than printf does.
> 78 |   sprintf(pattern, "%%%dX%%n", inpos);
  79 |   sscanf(hex, pattern, &val, &outpos);
  80 |   if (inpos != outpos) error_exit("bad hex");
  81 | 
```

**Message:** CWE-119: sprintf() writes without bounds. Use snprintf() with explicit size limit.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- whether the write actually reaches the 16-byte ceiling that exceeds the resolved capacity 6
- a concrete counterexample or proven capacity/extent contradiction

**Condition:**
- premise: a write of more than 6 bytes reaches 'pattern'
- ifTrue: violation-supported
- observed: sprintf writes at most 15 characters plus a terminating NUL, so the write cannot exceed 16 bytes

**label:** 

### toybox:toys/pending/git.c:284:rules.cwe-125-memmove-unbounded

- **file:line:** `toys/pending/git.c:284` (repository: toybox)
- **CWE:** CWE-125
- **Rule:** rules.cwe-125-memmove-unbounded
- **Engine:** semgrep
- **Function:** set_object
- **Facet:** question (band: no-static-bound, has condition: true)

**Source excerpt:**

```c
  281 |   printf("Resize offset\n");
  282 |   idx->offset = realloc(idx->offset, (idx->fot[255]+1)*sizeof(unsigned));
  283 |   printf("Mem copy offset\n");
> 284 |   memmove(&idx->offset[pos+1], &idx->offset[pos], sizeof(unsigned)*(idx->fot[255]-pos));
  285 |   printf("Set offset value\n");
  286 |   memcpy(&idx->sha1[pos], h, 20); //insert SHA1
  287 |   idx->offset[pos] = ofs; //insert offset of SHA1
```

**Message:** CWE-125 / CWE-787: memmove() length not bounded by buffer size --- potential OOB read or write.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'IndexV2.offset' is a pointer, so it has no intrinsic capacity

**Condition:**
- premise: 'pos+1' plus the bytes it writes stays within the extent of 'idx->offset'
- ifTrue: bounded-safety-evidenced
- observed: the write starts at 'idx->offset' displaced by 'pos+1'; the extent of 'idx->offset' is not established here

**label:** 

### libpng:pngwutil.c:1892:rules.cwe-119-memcpy-no-bounds

- **file:line:** `pngwutil.c:1892` (repository: libpng)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-memcpy-no-bounds
- **Engine:** semgrep
- **Function:** png_write_sCAL_s
- **Facet:** question (band: not-read, has condition: true)

**Source excerpt:**

```c
  1889 |    }
  1890 | 
  1891 |    buf[0] = (png_byte)unit;
> 1892 |    memcpy(buf + 1, width, wlen + 1);      /* Append the '\0' here */
  1893 |    memcpy(buf + wlen + 2, height, hlen);  /* Do NOT append the '\0' here */
  1894 | 
  1895 |    png_debug1(3, "sCAL total length = %u", (unsigned int)total_len);
```

**Message:** CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'buf' has 47 declarations in the indexed workspace that disagree about extent or pointer depth

**Condition:**
- premise: '1' plus the bytes it writes stays within the extent of 'buf'
- ifTrue: bounded-safety-evidenced
- observed: the write starts at 'buf' displaced by '1'; the extent of 'buf' is not established here

**label:** 

### toybox:toys/pending/bc.c:985:rules.cwe-125-memcpy-src-unbounded

- **file:line:** `toys/pending/bc.c:985` (repository: toybox)
- **CWE:** CWE-125
- **Rule:** rules.cwe-125-memcpy-src-unbounded
- **Engine:** semgrep
- **Function:** bc_vec_npush
- **Facet:** question (band: no-static-bound, has condition: true)

**Source excerpt:**

```c
  982 | 
  983 | void bc_vec_npush(BcVec *v, size_t n, void *data) {
  984 |   bc_vec_grow(v, n);
> 985 |   memcpy(v->v + (v->size * v->len), data, v->size * n);
  986 |   v->len += n;
  987 | }
  988 | 
```

**Message:** CWE-125: memcpy() length not bounded by sizeof(source) --- potential out-of-bounds read.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'BcVec.v' is a pointer, so it has no intrinsic capacity

**Condition:**
- premise: '(v->size * v->len)' plus the bytes it writes stays within the extent of 'v->v'
- ifTrue: bounded-safety-evidenced
- observed: the write starts at 'v->v' displaced by '(v->size * v->len)'; the extent of 'v->v' is not established here

**label:** 

### toybox:toys/pending/vi.c:627:rules.cwe-119-sprintf-unsafe

- **file:line:** `toys/pending/vi.c:627` (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-sprintf-unsafe
- **Engine:** semgrep
- **Function:** write_file
- **Facet:** question (band: no-static-bound, has condition: true)

**Source excerpt:**

```c
  624 | 
  625 |   if (stat(filename, &st) == -1) st.st_mode = 0644;
  626 | 
> 627 |   sprintf(toybuf, "%s.swp", filename);
  628 | 
  629 |   if ((fd = open(toybuf, O_WRONLY | O_CREAT | O_TRUNC, st.st_mode)) == -1) {
  630 |     show_error("Couldn't open \"%s\" for writing: %s", toybuf, strerror(errno));
```

**Message:** CWE-119: sprintf() writes without bounds. Use snprintf() with explicit size limit.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- a concrete counterexample or proven capacity/extent contradiction

**Condition:**
- premise: an input exists that drives this write past the 4096 bytes 'toybuf' holds
- ifTrue: violation-supported
- observed: sprintf performs an unbounded write into a fixed or externally influenced destination

**label:** 

### toybox:toys/net/host.c:93:rules.cwe-120-strcpy-unsafe

- **file:line:** `toys/net/host.c:93` (repository: toybox)
- **CWE:** CWE-120
- **Rule:** rules.cwe-120-strcpy-unsafe
- **Engine:** semgrep
- **Function:** host_main
- **Facet:** question (band: not-read, has condition: true)

**Source excerpt:**

```c
  90 |       p = (void *)&((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr;
  91 |       for (j = 0, i = 15; i>=0; i--)
  92 |         j += sprintf(name+j, "%x.%x.", p[i]&15, p[i]>>4);
> 93 |       strcpy(name+j, "ip6.arpa");
  94 |     }
  95 |     if (!TT.t) TT.t = "12";
  96 |   } else if (!TT.t) TT.t = "1";
```

**Message:** CWE-120: Unsafe use of strcpy() --- no bounds checking. Use strncpy(), strlcpy(), or std::string instead.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'name' has 34 declarations in the indexed workspace that disagree about extent or pointer depth

**Condition:**
- premise: 'j' plus 9 bytes stays within the extent of 'name'
- ifTrue: bounded-safety-evidenced
- observed: the write starts at 'name' displaced by 'j'; the extent of 'name' is not established here

**label:** 

### toybox:toys/posix/find.c:630:rules.cwe-120-strcpy-unsafe

- **file:line:** `toys/posix/find.c:630` (repository: toybox)
- **CWE:** CWE-120
- **Rule:** rules.cwe-120-strcpy-unsafe
- **Engine:** semgrep
- **Function:** do_find
- **Facet:** question (band: not-read, has condition: true)

**Source excerpt:**

```c
  627 |             } else {
  628 | 
  629 |               // LP64 says these are all a single "long" argument to printf
> 630 |               strcpy(next+len, "s");
  631 |               if (ch == 'G') next[len] = 'd', ll = new->st.st_gid;
  632 |               else if (ch == 'm') next[len] = 'o', ll = new->st.st_mode&~S_IFMT;
  633 |               else if (ch == 'U') next[len] = 'd', ll = new->st.st_uid;
```

**Message:** CWE-120: Unsafe use of strcpy() --- no bounds checking. Use strncpy(), strlcpy(), or std::string instead.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'next' has 2 declarations in the indexed workspace that disagree about extent or pointer depth
- structured control-flow coverage up to the sink (non-structured control flow)

**Condition:**
- premise: 'len' plus 2 bytes stays within the extent of 'next'
- ifTrue: bounded-safety-evidenced
- observed: the write starts at 'next' displaced by 'len'; the extent of 'next' is not established here

**label:** 

### toybox:toys/net/netcat.c:114:rules.cwe-119-memcpy-no-bounds

- **file:line:** `toys/net/netcat.c:114` (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-memcpy-no-bounds
- **Engine:** semgrep
- **Function:** ohexwrite
- **Facet:** question (band: not-read, has condition: true)

**Source excerpt:**

```c
  111 | 
  112 |     while (i<len) {
  113 |       j = minof(16-TT.opos, len-i);
> 114 |       memcpy(TT.obuf+TT.opos, buf+i, j);
  115 |       TT.opos += j;
  116 |       i += j;
  117 |       if (TT.opos==16 || !TT.O) oflush();
```

**Message:** CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- base object 'TT' is not declared

**Condition:**
- premise: 'TT.opos' plus the bytes it writes stays within the extent of 'TT.obuf'
- ifTrue: bounded-safety-evidenced
- observed: the write starts at 'TT.obuf' displaced by 'TT.opos'; the extent of 'TT.obuf' is not established here

**label:** 

### toybox:toys/other/sha3sum.c:72:rules.cwe-125-memcpy-src-unbounded

- **file:line:** `toys/other/sha3sum.c:72` (repository: toybox)
- **CWE:** CWE-125
- **Rule:** rules.cwe-125-memcpy-src-unbounded
- **Engine:** semgrep
- **Function:** do_sha3sum
- **Facet:** question (band: no-static-bound, has condition: true)

**Source excerpt:**

```c
  69 |   memset(buf, 0, sizeof(buf));
  70 |   for (len = 0;; ss += rate) {
  71 |     if ((span = len-(ss-toybuf))<rate) {
> 72 |       memcpy(toybuf, ss, span);
  73 |       len = span += readall(fd, (ss = toybuf)+span, sizeof(toybuf)-span);
  74 |     }
  75 |     if (span>rate) span = rate;
```

**Message:** CWE-125: memcpy() length not bounded by sizeof(source) --- potential out-of-bounds read.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- the reported claim is about reading past the end of 'ss', which the destination's capacity does not establish
- the length argument of memcpy is not a constant — 'span' is not a literal

**Condition:**
- premise: a write of more than 4096 bytes reaches 'ss'
- ifTrue: violation-supported
- observed: 'ss' holds 4096 bytes (D:\FYP\unseen_evaluation\repos_c\toybox\toys\other\sha3sum.c:72)

**label:** 

## Facet: not-read (n=15)

### toybox:toys/pending/sh.c:3854:rules.cwe-119-sprintf-unsafe

- **file:line:** `toys/pending/sh.c:3854` (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-sprintf-unsafe
- **Engine:** semgrep
- **Function:** expand_arg
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  3851 |               if (--len && *s && *s!='/') *pp++ = '/', len--;
  3852 |             }
  3853 |           }
> 3854 |           if (len>0) pp += sprintf(pp, "%.*s", len-1, s);
  3855 |         }
  3856 |       } else if (!(c = unescape(cc))) {
  3857 |         *pp++ = '\\';
```

**Message:** CWE-119: sprintf() writes without bounds. Use snprintf() with explicit size limit.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'sizeof(' depends on a type's layout, which this analysis cannot determine
- structured control-flow coverage up to the sink (unbalanced conditional/preprocessor structure)
- structured control-flow coverage up to the sink (non-structured control flow)

**label:** 

### toybox:toys/net/netstat.c:186:rules.cwe-119-sprintf-unsafe

- **file:line:** `toys/net/netstat.c:186` (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-sprintf-unsafe
- **Engine:** semgrep
- **Function:** show_ip
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  183 |     printf("%-6s%6d%7d %*.*s %*.*s %-11s", label, rxq, txq, -TT.wpad, TT.wpad,
  184 |       lip, -TT.wpad, TT.wpad, rip, ss_state);
  185 |     if (FLAG(e)) {
> 186 |       if (FLAG(n)) sprintf(s = toybuf, "%d", uid);
  187 |       else s = getusername(uid);
  188 |       printf(" %-10s %-11ld", s, inode);
  189 |     }
```

**Message:** CWE-119: sprintf() writes without bounds. Use snprintf() with explicit size limit.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 's' has 6 declarations in the indexed workspace that disagree about extent or pointer depth

**label:** 

### toybox:toys/pending/ip.c:465:rules.cwe-119-memcpy-no-bounds

- **file:line:** `toys/pending/ip.c:465` (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-memcpy-no-bounds
- **Engine:** semgrep
- **Function:** add_varlen_rtattr_to_buffer
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  462 |   subrta->rta_type = type;
  463 |   subrta->rta_len = len;
  464 |   if (alen) {
> 465 |     memcpy(RTA_DATA(subrta), data, alen);
  466 |   }
  467 |   rta->rta_len = NLMSG_ALIGN(rta->rta_len) + RTA_ALIGN(len);
  468 | }
```

**Message:** CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'RTA_DATA' is not declared in the indexed workspace

**label:** 

### toybox:toys/pending/dhcp6.c:649:rules.cwe-119-memcpy-no-bounds

- **file:line:** `toys/pending/dhcp6.c:649` (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-memcpy-no-bounds
- **Engine:** semgrep
- **Function:** dhcp6_main
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  646 |             }
  647 |             dbg("Got reply to request or renew.\n");
  648 |             TT.request_length = TT.status - ((char*)&mymsg->dhcp6 - (char*)mymsg);
> 649 |             memcpy((uint8_t*)&mesg, &mymsg->dhcp6, TT.request_length);
  650 |             parse_ia_na(mymsg->dhcp6.options, TT.request_length);
  651 |             dbg("Status code:%d\n", dhcp_data.status_code);
  652 |             inet_ntop(AF_INET6, dhcp_data.ipaddr, toybuf, INET6_ADDRSTRLEN);
```

**Message:** CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'mesg' has 8 declarations in the indexed workspace that disagree about extent or pointer depth

**label:** 

### toybox:lib/xwrap.c:398:rules.cwe-125-memcpy-src-unbounded

- **file:line:** `lib/xwrap.c:398` (repository: toybox)
- **CWE:** CWE-125
- **Rule:** rules.cwe-125-memcpy-src-unbounded
- **Engine:** semgrep
- **Function:** xrunread
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  395 |   close(*pipe);
  396 |   for (;;) {
  397 |     if (0>=(len = readall(pipe[1], libbuf, sizeof(libbuf)))) break;
> 398 |     memcpy((result = xrealloc(result, 1+total+len))+total, libbuf, len);
  399 |     total += len;
  400 |     if (len != sizeof(libbuf)) break;
  401 |   }
```

**Message:** CWE-125: memcpy() length not bounded by sizeof(source) --- potential out-of-bounds read.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- no base symbol in expression

**label:** 

### toybox:toys/pending/dhcp.c:436:rules.cwe-125-memcpy-src-unbounded

- **file:line:** `toys/pending/dhcp.c:436` (repository: toybox)
- **CWE:** CWE-125
- **Rule:** rules.cwe-125-memcpy-src-unbounded
- **Engine:** semgrep
- **Function:** strtoopt
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  433 |     convtmp = strtou32(valstr);
  434 |     if (convtmp < 0) error_exit("Invalid/wrong formatted number %s", valstr);
  435 |     convtmp = htonl(convtmp);
> 436 |     memcpy(options_list[count].val, &convtmp, sizeof(uint32_t));
  437 |     break;
  438 |   case DHCP_NUM16:
  439 |     options_list[count].len = sizeof(uint16_t);
```

**Message:** CWE-125: memcpy() length not bounded by sizeof(source) --- potential out-of-bounds read.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- base object 'options_list' is not declared

**label:** 

### libpng:pngmem.c:155:rules.cwe-119-memcpy-no-bounds

- **file:line:** `pngmem.c:155` (repository: libpng)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-memcpy-no-bounds
- **Engine:** semgrep
- **Function:** PNG_FUNCTION
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  152 |           * overflow.
  153 |           */
  154 |          if (old_elements > 0)
> 155 |             memcpy(new_array, old_array, element_size*(unsigned)old_elements);
  156 | 
  157 |          memset((char*)new_array + element_size*(unsigned)old_elements, 0,
  158 |              element_size*(unsigned)add_elements);
```

**Message:** CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'new_array' is not declared in the indexed workspace

**label:** 

### toybox:toys/pending/ip.c:1105:rules.cwe-119-sprintf-unsafe

- **file:line:** `toys/pending/ip.c:1105` (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-sprintf-unsafe
- **Engine:** semgrep
- **Function:** print_addrinfo
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  1102 |   if (rta_tb[IFA_BROADCAST]) {
  1103 |     if (!inet_ntop(ifa->ifa_family, RTA_DATA(rta_tb[IFA_BROADCAST]),
  1104 |           lbuf, sizeof(lbuf))) perror_exit("inet");
> 1105 |     sprintf(brd, " brd %s", lbuf);
  1106 |   }else brd = "";
  1107 | 
  1108 |   if (rta_tb[IFA_ANYCAST]) {
```

**Message:** CWE-119: sprintf() writes without bounds. Use snprintf() with explicit size limit.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'brd' is not declared in the indexed workspace

**label:** 

### toybox:kconfig/confdata.c:507:rules.cwe-134-printf-non-literal-format

- **file:line:** `kconfig/confdata.c:507` (repository: toybox)
- **CWE:** CWE-134
- **Rule:** rules.cwe-134-printf-non-literal-format
- **Engine:** semgrep
- **Function:** conf_write
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  504 | 					fprintf(out, CONFIG_PREFIX"%s=m\n", sym->name);
  505 | 					break;
  506 | 				case yes:
> 507 | 					fprintf(out, CONFIG_PREFIX"%s=y\n", sym->name);
  508 | 					break;
  509 | 				}
  510 | 				break;
```

**Message:** CWE-134: Non-literal format string in printf-family function --- use printf("%s", input) for arbitrary strings.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- a proof span free of non-structured control flow

**label:** 

### toybox:lib/hash.c:342:rules.cwe-119-memcpy-no-bounds

- **file:line:** `lib/hash.c:342`-343 (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-memcpy-no-bounds
- **Engine:** semgrep
- **Function:** hash_by_name
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  339 |     memcpy(hash->state.i32, (unsigned []){0x67452301, 0xEFCDAB89, 0x98BADCFE,
  340 |       0x10325476, 0xC3D2E1F0}, 20);
  341 |   else if (method==2)
> 342 |     memcpy(hash->state.i32, (unsigned []){0xc1059ed8, 0x367cd507, 0x3070dd17,
> 343 |       0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4}, 32);
  344 |   else if (method==3)
  345 |     memcpy(hash->state.i32, (unsigned []){0x6a09e667, 0xbb67ae85, 0x3c6ef372,
  346 |       0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19}, 32);
```

**Message:** CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'browns' has no field 'state'

**label:** 

### libpng:pngtest.c:561:rules.cwe-787-memset-overflow

- **file:line:** `pngtest.c:561` (repository: libpng)
- **CWE:** CWE-787
- **Rule:** rules.cwe-787-memset-overflow
- **Engine:** semgrep
- **Function:** png_debug_malloc
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  558 |       pinfo->next = pinformation;
  559 |       pinformation = pinfo;
  560 |       /* Make sure the caller isn't assuming zeroed memory. */
> 561 |       memset(pinfo->pointer, 0xdd, pinfo->size);
  562 | 
  563 |       if (verbose != 0)
  564 |          printf("png_malloc %lu bytes at %p\n", (unsigned long)size,
```

**Message:** CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- type 'memory_infop' is not defined in the indexed workspace

**label:** 

### toybox:toys/pending/dhcp.c:451:rules.cwe-119-memcpy-no-bounds

- **file:line:** `toys/pending/dhcp.c:451` (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-memcpy-no-bounds
- **Engine:** semgrep
- **Function:** strtoopt
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  448 |     options_list[count].val = xmalloc(sizeof(uint8_t));
  449 |     convtmp = strtou32(valstr);
  450 |     if (convtmp < 0) error_exit("Invalid/malformed number %s", valstr);
> 451 |     memcpy(options_list[count].val, &convtmp, sizeof(uint8_t));
  452 |     break;
  453 |   case DHCP_IP:
  454 |     options_list[count].len = sizeof(uint32_t);
```

**Message:** CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- base object 'options_list' is not declared
- a concrete counterexample or proven capacity/extent contradiction

**label:** 

### toybox:lib/commas.c:113:rules.cwe-125-memmove-unbounded

- **file:line:** `lib/commas.c:113` (repository: toybox)
- **CWE:** CWE-125
- **Rule:** rules.cwe-125-memmove-unbounded
- **Engine:** semgrep
- **Function:** comma_remove
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  110 |     if (!s) break;
  111 |     if (optlen == len && !strncmp(opt, s, optlen)) {
  112 |       got = 1;
> 113 |       if (optlist) memmove(s, optlist, strlen(optlist)+1);
  114 |       else *s = 0;
  115 |     }
  116 |   }
```

**Message:** CWE-125 / CWE-787: memmove() length not bounded by buffer size --- potential OOB read or write.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 's' has 6 declarations in the indexed workspace that disagree about extent or pointer depth

**label:** 

### toybox:scripts/kconfig.c:147:rules.cwe-476-calloc-no-null-check

- **file:line:** `scripts/kconfig.c:147`-156 (repository: toybox)
- **CWE:** CWE-476
- **Rule:** rules.cwe-476-calloc-no-null-check
- **Engine:** semgrep
- **Function:** read_Config
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  144 |     } else if (!strcmp(ss, "help")) help = strdup("");
  145 |     // start a new config entry?
  146 |     else if ((ii = strany(ss, keywords))) {
> 147 |       struct kconfig *kt = calloc(sizeof(struct kconfig), 1);
> 148 |       if (ii>5) contain = contain->contain;
> 149 |       kt->contain = contain;
> 150 |       if (ii<4) contain = kt;
> 151 |       if (klist) kc = (kc->next = kt);
> 152 |       else klist = kc = kt;
> 153 |       if (ii==5) {
> 154 |         if (!*s) { fp = 0; break; }
> 155 |         else kt->symbol = strdup(trim(s));
> 156 |       } else if (*s) kt->prompt = strdup(trim(s));
  157 |       bump(&kt->type, &ss);
  158 |     } else if (!kc) { fp = 0; break; }
  159 |     else if (!strcmp(ss, "default")) kc->def = strdup(trim(s));
```

**Message:** CWE-476: calloc() result dereferenced without NULL check.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'fp' is reassigned between allocation and dereference
- decisive null-dereference facts for the reported sink

**label:** 

### toybox:kconfig/confdata.c:529:rules.cwe-134-printf-non-literal-format

- **file:line:** `kconfig/confdata.c:529` (repository: toybox)
- **CWE:** CWE-134
- **Rule:** rules.cwe-134-printf-non-literal-format
- **Engine:** semgrep
- **Function:** conf_write
- **Facet:** not-read (band: not-read, has condition: false)

**Source excerpt:**

```c
  526 | 			case S_HEX:
  527 | 				str = sym_get_string_value(sym);
  528 | 				if (str[0] != '0' || (str[1] != 'x' && str[1] != 'X')) {
> 529 | 					fprintf(out, CONFIG_PREFIX"%s=%s\n", sym->name, *str ? str : "0");
  530 | 					break;
  531 | 				}
  532 | 			case S_INT:
```

**Message:** CWE-134: Non-literal format string in printf-family function --- use printf("%s", input) for arbitrary strings.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- a proof span free of non-structured control flow

**label:** 

## Facet: nothing-established (n=10)

### toybox:toys/other/sysctl.c:34:rules.cwe-787-pointer-increment-write

- **file:line:** `toys/other/sysctl.c:34` (repository: toybox)
- **CWE:** CWE-787
- **Rule:** rules.cwe-787-pointer-increment-write
- **Engine:** semgrep
- **Function:** split_key
- **Facet:** nothing-established (band: nothing-established, has condition: false)

**Source excerpt:**

```c
  31 | {
  32 |   char *value = strchr(key, '=');
  33 | 
> 34 |   if (value) *(value++)=0;
  35 | 
  36 |   return value;
  37 | }
```

**Message:** CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- decisive extent-range facts for the reported sink

**label:** 

### toybox:toys/pending/awk.c:3559:rules.cwe-787-pointer-increment-write

- **file:line:** `toys/pending/awk.c:3559` (repository: toybox)
- **CWE:** CWE-787
- **Rule:** rules.cwe-787-pointer-increment-write
- **Engine:** semgrep
- **Function:** awk_getline
- **Facet:** nothing-established (band: nothing-established, has condition: false)

**Source excerpt:**

```c
  3556 |               if (rp[2] == '\\' && rp[3] == '&') {
  3557 |                 rp += 2;
  3558 |                 *e++ = *rp;
> 3559 |               } else if (rp[2] != '&') *e++ = '\\';
  3560 | #endif
  3561 |               *e++ = *++rp;
  3562 |             }
```

**Message:** CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- decisive extent-range facts for the reported sink
- structured control-flow coverage up to the sink (preprocessor-controlled path)

**label:** 

### toybox:toys/pending/telnet.c:223:rules.cwe-787-unbounded-indexed-write-increment

- **file:line:** `toys/pending/telnet.c:223` (repository: toybox)
- **CWE:** CWE-787
- **Rule:** rules.cwe-787-unbounded-indexed-write-increment
- **Engine:** semgrep
- **Function:** handle_user_input
- **Facet:** nothing-established (band: nothing-established, has condition: false)

**Source excerpt:**

```c
  220 |     else if (ch == '\r') toybuf[i++] = '\n'; // CR -> CR LF
  221 |     else if (ch == '\n') { // LF -> CR LF
  222 |       toybuf[i-1] = '\r';
> 223 |       toybuf[i++] = '\n';
  224 |     }
  225 |   }
  226 |   if (i) xwrite(TT.sock, toybuf, i);
```

**Message:** CWE-787: Indexed write increments the index without an obvious destination bounds check.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- decisive extent-range facts for the reported sink

**label:** 

### libpng:pngrtran.c:3293:rules.cwe-787-pointer-increment-write

- **file:line:** `pngrtran.c:3293` (repository: libpng)
- **CWE:** CWE-787
- **Rule:** rules.cwe-787-pointer-increment-write
- **Engine:** semgrep
- **Function:** png_do_rgb_to_gray
- **Facet:** nothing-established (band: nothing-established, has condition: false)

**Source excerpt:**

```c
  3290 |                 */
  3291 |                gray16  = (png_uint_16)((rc*red + gc*green + bc*blue + 16384) >>
  3292 |                   15);
> 3293 |                *(dp++) = (png_byte)((gray16 >> 8) & 0xff);
  3294 |                *(dp++) = (png_byte)(gray16 & 0xff);
  3295 | 
  3296 |                if (have_alpha != 0)
```

**Message:** CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- decisive extent-range facts for the reported sink
- structured control-flow coverage up to the sink (preprocessor-controlled path)

**label:** 

### toybox:toys/pending/mdev.c:184:rules.cwe-476-malloc-deref-index

- **file:line:** `toys/pending/mdev.c:184`-203 (repository: toybox)
- **CWE:** CWE-476
- **Rule:** rules.cwe-476-malloc-deref-index
- **Engine:** semgrep
- **Function:** make_device
- **Facet:** nothing-established (band: nothing-established, has condition: false)

**Source excerpt:**

```c
  181 |             {
  182 |               if(pos < end2){
  183 |                 //char *name = strndup(pos, end2-pos);
> 184 |                 char *name = malloc(end2-pos+1);
> 185 |                 if(name){
> 186 |                   strncpy(name, pos, end2-pos+1);
> 187 |                   name[end2-pos] = '\0';
> 188 |                   switch(name[0]){
> 189 |                     case '>':
> 190 |                       create_symlink = true;
> 191 |                     case '=':
> 192 |                       custom_name = strdup(&name[1]);
> 193 |                       break;
> 194 |                     case '!':
> 195 |                       device_name = NULL;
> 196 |                       break;
> 197 |                     default:
> 198 |                       free(name);
> 199 |                       goto end_line;
> 200 |                   }
> 201 |                   free(name);
> 202 |                   optional_field_valid = true;
> 203 |                 }
  204 |               }
  205 |               goto found_device;
  206 |             }
```

**Message:** CWE-476: malloc() result dereferenced via array index [] without NULL check.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'name' is allocated at 2 sites, none before the reported sink
- decisive null-dereference facts for the reported sink
- structured control-flow coverage up to the sink (non-structured control flow)

**label:** 

### jansson:src/dtoa.c:2026:rules.cwe-787-pointer-increment-write

- **file:line:** `src/dtoa.c:2026` (repository: jansson)
- **CWE:** CWE-787
- **Rule:** rules.cwe-787-pointer-increment-write
- **Engine:** semgrep
- **Function:** lshift
- **Facet:** nothing-established (band: nothing-established, has condition: false)

**Source excerpt:**

```c
  2023 | 	b1 = Balloc(k1 MTa);
  2024 | 	x1 = b1->x;
  2025 | 	for(i = 0; i < n; i++)
> 2026 | 		*x1++ = 0;
  2027 | 	x = b->x;
  2028 | 	xe = x + b->wds;
  2029 | #ifdef Pack_32
```

**Message:** CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- decisive extent-range facts for the reported sink
- structured control-flow coverage up to the sink (preprocessor-controlled path)

**label:** 

### libpng:pngrtran.c:3258:rules.cwe-787-pointer-increment-write

- **file:line:** `pngrtran.c:3258` (repository: libpng)
- **CWE:** CWE-787
- **Rule:** rules.cwe-787-pointer-increment-write
- **Engine:** semgrep
- **Function:** png_do_rgb_to_gray
- **Facet:** nothing-established (band: nothing-established, has condition: false)

**Source excerpt:**

```c
  3255 |                   rgb_error |= 1;
  3256 |                }
  3257 | 
> 3258 |                *(dp++) = (png_byte)((w>>8) & 0xff);
  3259 |                *(dp++) = (png_byte)(w & 0xff);
  3260 | 
  3261 |                if (have_alpha != 0)
```

**Message:** CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- decisive extent-range facts for the reported sink
- structured control-flow coverage up to the sink (preprocessor-controlled path)

**label:** 

### toybox:toys/pending/vi.c:1414:rules.cwe-125-nul-pointer-lookahead

- **file:line:** `toys/pending/vi.c:1414` (repository: toybox)
- **CWE:** CWE-125
- **Rule:** rules.cwe-125-nul-pointer-lookahead
- **Engine:** semgrep
- **Function:** run_ex_cmd
- **Facet:** nothing-established (band: nothing-established, has condition: false)

**Source excerpt:**

```c
  1411 |     } else if (cmd[1] == 'j') run_vi_cmd("J");
  1412 |     else if (cmd[1] == 'g' || cmd[1] == 'v') {
  1413 |       char *rgx = xmalloc(strlen(cmd));
> 1414 |       int el = get_endline(), ln = 0, vorg = (cmd[1] == 'v' ? REG_NOMATCH : 0);
  1415 |       if (sscanf(cmd+2, "/%[^/]/%[^\ng]", rgx, cmd+1) == 2) {
  1416 |         regex_t rgxc;
  1417 |         if (!regcomp(&rgxc, rgx, 0)) {
```

**Message:** CWE-125: Reading pointer[1] after checking only *pointer can read past the terminating NUL byte.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- decisive extent-range facts for the reported sink

**label:** 

### toybox:kconfig/mconf.c:341:rules.cwe-787-unbounded-indexed-write-increment

- **file:line:** `kconfig/mconf.c:341` (repository: toybox)
- **CWE:** CWE-787
- **Rule:** rules.cwe-787-unbounded-indexed-write-increment
- **Engine:** semgrep
- **Function:** get_prompt_str
- **Facet:** nothing-established (band: nothing-established, has condition: false)

**Source excerpt:**

```c
  338 | 	}
  339 | 	menu = prop->menu->parent;
  340 | 	for (i = 0; menu != &rootmenu && i < 8; menu = menu->parent)
> 341 | 		submenu[i++] = menu;
  342 | 	if (i > 0) {
  343 | 		str_printf(r, "  Location:\n");
  344 | 		for (j = 4; --i >= 0; j += 2) {
```

**Message:** CWE-787: Indexed write increments the index without an obvious destination bounds check.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- decisive extent-range facts for the reported sink

**label:** 

### toybox:toys/pending/fdisk.c:929:rules.cwe-787-direct-indexed-write

- **file:line:** `toys/pending/fdisk.c:929` (repository: toybox)
- **CWE:** CWE-787
- **Rule:** rules.cwe-787-direct-indexed-write
- **Engine:** semgrep
- **Function:** add_partition
- **Facet:** nothing-established (band: nothing-established, has condition: false)

**Source excerpt:**

```c
  926 |     pe = &partitions[i];
  927 |     p = pe->part;
  928 |     if (is_partition_clear(p)) {
> 929 |       begin_sec[i] = 0xffffffff;
  930 |       end_sec[i] = 0;
  931 |     } else {
  932 |       begin_sec[i] = swap_le32toh(p->start4) + pe->start_offset;
```

**Message:** CWE-787: Direct array indexing with an unconstrained variable index. Verify destination buffer bounds.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- decisive extent-range facts for the reported sink

**label:** 

## Facet: collapsed (n=10)

### toybox:toys/pending/git.c:475:rules.cwe-119-memcpy-no-bounds

- **file:line:** `toys/pending/git.c:475` (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-memcpy-no-bounds
- **Engine:** semgrep
- **Function:** write_children
- **Facet:** collapsed (band: no-static-bound, has condition: false)

**Source excerpt:**

```c
  472 |   printf("%s\n", object);
  473 |   printf("Type %d\n", type);
  474 |   if (type==1) { //at commit object
> 475 |     memcpy(hash, object+5, 40);
  476 |     write_children(txtoh(hash), path, fpp);
  477 |   } else if (type==2) { //at tree object https://stackoverflow.com/a/21599232
  478 |     char *hs, *name;
```

**Message:** CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- none of the 3 call sites of 'write_children' pass an argument of known capacity

**label:** 

### toybox:toys/pending/route.c:179:rules.cwe-120-strcat-unsafe

- **file:line:** `toys/pending/route.c:179` (repository: toybox)
- **CWE:** CWE-120
- **Rule:** rules.cwe-120-strcat-unsafe
- **Engine:** semgrep
- **Function:** display_routes
- **Facet:** collapsed (band: no-static-bound, has condition: false)

**Source excerpt:**

```c
  176 |             case RTA_GATEWAY:
  177 |               if (FLAG(n)) inet_ntop(f, RTA_DATA(rteattr), gate, sizeof(dest));
  178 |               else get_hostname(f, RTA_DATA(rteattr), gate, sizeof(dest));
> 179 |               strcat(flags, "G");
  180 |               break;
  181 | 
  182 |             case RTA_PRIORITY:
```

**Message:** CWE-120: Unsafe use of strcat() --- no bounds checking. Use strncat() or std::string append.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- no array extent on the declaration of 'flags'

**label:** 

### toybox:lib/portability.c:582:rules.cwe-119-sprintf-unsafe

- **file:line:** `lib/portability.c:582` (repository: toybox)
- **CWE:** CWE-119
- **Rule:** rules.cwe-119-sprintf-unsafe
- **Engine:** semgrep
- **Function:** fs_type_name
- **Facet:** collapsed (band: no-static-bound, has condition: false)

**Source excerpt:**

```c
  579 | 
  580 |   for (i=0; i<ARRAY_LEN(nn); i++)
  581 |     if (nn[i].num == statfs->f_type) s = nn[i].name;
> 582 |   if (!s) sprintf(s = libbuf, "0x%x", (unsigned)statfs->f_type);
  583 |   return s;
  584 | #endif
  585 | }
```

**Message:** CWE-119: sprintf() writes without bounds. Use snprintf() with explicit size limit.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 's' is a pointer, so it has no intrinsic capacity
- structured control-flow coverage up to the sink (preprocessor-controlled path)

**label:** 

### jansson:src/dtoa.c:4945:nullPointerArithmetic

- **file:line:** `src/dtoa.c:4945` (repository: jansson)
- **CWE:** CWE-682
- **Rule:** nullPointerArithmetic
- **Engine:** cppcheck
- **Function:** nrv_alloc
- **Facet:** collapsed (band: out-of-scope, has condition: false)

**Source excerpt:**

```c
  4942 | 		s0 = rv_alloc(n MTa);
  4943 | 	else if (s0len <= (size_t)n) {
  4944 | 		rv = 0;
> 4945 | 		t = rv + n;
  4946 | 		goto rve_chk;
  4947 | 		}
  4948 | 	t = rv = s0;
```

**Message:** Pointer addition with NULL pointer.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- a supported extent/range, allocation-arithmetic, null-dereference, format, or format-argument property pack

**label:** 

### toybox:toys/lsb/passwd.c:114:rules.cwe-787-memset-overflow

- **file:line:** `toys/lsb/passwd.c:114` (repository: toybox)
- **CWE:** CWE-787
- **Rule:** rules.cwe-787-memset-overflow
- **Engine:** semgrep
- **Function:** passwd_main
- **Facet:** collapsed (band: no-static-bound, has condition: false)

**Source excerpt:**

```c
  111 |   else fprintf(stderr, "Success\n");
  112 | 
  113 |   memset(toybuf, 0, sizeof(toybuf));
> 114 |   memset(encrypted, 0, strlen(encrypted));
  115 |   free(encrypted);
  116 | }
  117 | 
```

**Message:** CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'encrypted' is a pointer, so it has no intrinsic capacity

**label:** 

### toybox:toys/net/httpd.c:171:rules.cwe-22-open-non-literal-path

- **file:line:** `toys/net/httpd.c:171` (repository: toybox)
- **CWE:** CWE-22
- **Rule:** rules.cwe-22-open-non-literal-path
- **Engine:** semgrep
- **Function:** handle
- **Facet:** collapsed (band: out-of-scope, has condition: false)

**Source excerpt:**

```c
  168 |       ss = "index.html";
  169 |       path = xmprintf("%s%s", path, ss);
  170 |       if (stat(path, &st) || !S_ISREG(st.st_mode)) i = -1;
> 171 |       else if (-1 == (i = open(path, O_RDONLY))) error_time(403, "Forbidden");
  172 |       free(path);
  173 |       if (i != -1) {
  174 |         close(fd);
```

**Message:** CWE-22: open() called with non-literal path. Validate path stays within an allowed base directory.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- a supported extent/range, allocation-arithmetic, null-dereference, format, or format-argument property pack

**label:** 

### toybox:kconfig/conf.c:606:rules.cwe-134-printf-non-literal-format

- **file:line:** `kconfig/conf.c:606` (repository: toybox)
- **CWE:** CWE-134
- **Rule:** rules.cwe-134-printf-non-literal-format
- **Engine:** semgrep
- **Function:** main
- **Facet:** collapsed (band: no-static-bound, has condition: false)

**Source excerpt:**

```c
  603 | 	} else if (sym_change_count) {
  604 | 		name = getenv("KCONFIG_NOSILENTUPDATE");
  605 | 		if (name && *name) {
> 606 | 			fprintf(stderr, _("\n*** "PROJECT_NAME" configuration requires explicit update.\n\n"));
  607 | 			return 1;
  608 | 		}
  609 | 	} else
```

**Message:** CWE-134: Non-literal format string in printf-family function --- use printf("%s", input) for arbitrary strings.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'PROJECT_NAME' is not a macro that expands to a string literal
- decisive format-provenance facts for the reported sink

**label:** 

### toybox:toys/posix/file.c:214:rules.cwe-787-memset-overflow

- **file:line:** `toys/posix/file.c:214` (repository: toybox)
- **CWE:** CWE-787
- **Rule:** rules.cwe-787-memset-overflow
- **Engine:** semgrep
- **Function:** do_regular_file
- **Facet:** collapsed (band: no-static-bound, has condition: false)

**Source excerpt:**

```c
  211 |   int ii;
  212 | 
  213 |   // zero through elf shnum, just in case
> 214 |   memset(s, 0, 80);
  215 |   if ((len = readall(fd, s, sizeof(toybuf)-8))<0) perror_msg_raw(name);
  216 | 
  217 |   if (!len) xputs("empty");
```

**Message:** CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 's' is a pointer, so it has no intrinsic capacity

**label:** 

### toybox:toys/other/login.c:135:rules.cwe-78-system-non-literal

- **file:line:** `toys/other/login.c:135` (repository: toybox)
- **CWE:** CWE-78
- **Rule:** rules.cwe-78-system-non-literal
- **Engine:** semgrep
- **Function:** login_main
- **Facet:** collapsed (band: out-of-scope, has condition: false)

**Source excerpt:**

```c
  132 |     ttyname(tty), TT.h ? "from" : "", TT.h ? : "");
  133 | 
  134 |   // not using xexec(), login calls absolute path from filesystem so must exec()
> 135 |   execl(pwd->pw_shell, xmprintf("-%s", pwd->pw_shell), (char *)0);
  136 |   perror_exit("exec shell '%s'", pwd->pw_shell);
  137 | }
  138 | 
```

**Message:** CWE-78: system() / exec() called with non-literal argument --- command injection risk.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- a supported extent/range, allocation-arithmetic, null-dereference, format, or format-argument property pack

**label:** 

### toybox:toys/lsb/mount.c:173:rules.cwe-120-strcpy-unsafe

- **file:line:** `toys/lsb/mount.c:173` (repository: toybox)
- **CWE:** CWE-120
- **Rule:** rules.cwe-120-strcpy-unsafe
- **Engine:** semgrep
- **Function:** mount_filesystem
- **Facet:** collapsed (band: no-static-bound, has condition: false)

**Source excerpt:**

```c
  170 |     char *s = chomp(xrunread((char *[]){"blkid", "-U", dev, 0}, 0));
  171 | 
  172 |     if (!s || strlen(s)>=sizeof(toybuf)) return error_msg("No uuid %s", dev);
> 173 |     strcpy(dev = toybuf, s);
  174 |     free(s);
  175 |   } else if (strstart(&dev, "LABEL=")) {
  176 |     char *s = chomp(xrunread((char *[]){"blkid", "-L", dev, 0}, 0));
```

**Message:** CWE-120: Unsafe use of strcpy() --- no bounds checking. Use strncpy(), strlcpy(), or std::string instead.

**Evidence summary:** Available evidence does not resolve the vulnerability property.

**Missing evidence:**
- 'dev' is a pointer, so it has no intrinsic capacity

**label:** 
