#include <stdlib.h>

int guarded_branch(void) {
    int result = 0;
    int *value = malloc(sizeof *value);
    if (value != NULL) {
        *value = 42;
        result = *value;
        free(value);
    }
    return result;
}

int guarded_early_return(void) {
    int *value = malloc(sizeof *value);
    if (value == NULL) { return 0; }
    *value = 42;
    int result = *value;
    free(value);
    return result;
}
