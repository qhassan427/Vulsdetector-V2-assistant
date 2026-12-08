#ifndef HEADER_LINKAGE_GUARD_H
#define HEADER_LINKAGE_GUARD_H

#if defined(__cplusplus)
extern "C" {
#endif

void init_guarded_a(void);

#if defined(__cplusplus)
}
#endif

extern const clock_cfg_t cfg_run;

#if defined(__cplusplus)
extern "C" {
#endif

void free(void *);
void use(void *);

static inline void guarded_uaf_helper(void *p) {
    int *ip = (int *)p;
    free(ip);
    *ip = 1;
    use(ip);
}

#if defined(__cplusplus)
}
#endif

#endif
