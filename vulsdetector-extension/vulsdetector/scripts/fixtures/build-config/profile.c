#ifndef PROFILE_COUNT
#error Missing selected build profile definition
#endif
#ifndef FORCED_CONTEXT
#error Missing forced include context
#endif
struct ProfileRecord { int first; int second; };
int build_profile_values[PROFILE_COUNT];
#ifdef __cplusplus
using ProfileValue = int;
static_assert(PROFILE_COUNT == 4, "Selected C++ configuration");
#endif
int profile_context(void) { return FORCED_CONTEXT; }
