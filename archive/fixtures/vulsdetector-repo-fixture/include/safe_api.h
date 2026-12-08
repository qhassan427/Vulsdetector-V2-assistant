#ifndef VULSDETECTOR_FIXTURE_SAFE_API_H
#define VULSDETECTOR_FIXTURE_SAFE_API_H

#include <stddef.h>

int copy_label(char *dst, size_t dst_size, const char *src);
int parse_count(const char *text);

#endif

