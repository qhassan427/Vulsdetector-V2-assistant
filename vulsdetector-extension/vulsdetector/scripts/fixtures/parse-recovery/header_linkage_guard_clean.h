#ifndef HEADER_LINKAGE_GUARD_CLEAN_H
#define HEADER_LINKAGE_GUARD_CLEAN_H

#if defined(__cplusplus)
extern "C" {
#endif

void guarded_clock_init(unsigned int hz);

#if defined(__cplusplus)
}
#endif

extern const clock_cfg_t cfg_clean;

#if defined(__cplusplus)
extern "C" {
#endif

void guarded_clock_stop(void);

#if defined(__cplusplus)
}
#endif

#endif
