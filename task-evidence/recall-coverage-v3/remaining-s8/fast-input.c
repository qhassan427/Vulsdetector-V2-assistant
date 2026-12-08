void copy(char *dst) { char src[4]="abc"; char out[8]; __builtin_memcpy(out, src, sizeof(out)); }
