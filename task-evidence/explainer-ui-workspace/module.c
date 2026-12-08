#include <stdlib.h>
int process_value(void) {
    int *value = (int *)malloc(sizeof(int));
    *value = 42;
    int result = *value;
    free(value);
    return result;
}
