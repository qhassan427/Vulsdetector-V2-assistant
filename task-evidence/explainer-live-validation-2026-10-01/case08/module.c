#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern int *fetch_record(int id);
int load_record(int id) {
    int *p = fetch_record(id);
    return *p;
}
