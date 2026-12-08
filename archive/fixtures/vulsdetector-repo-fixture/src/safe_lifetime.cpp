#include <stdlib.h>
#include <string.h>

char *make_message(const char *input) {
    size_t len;
    char *message;

    if (!input) {
        return NULL;
    }

    len = strlen(input);
    message = (char *)malloc(len + 1);
    if (!message) {
        return NULL;
    }

    memcpy(message, input, len + 1);
    return message;
}

void release_message(char **message) {
    if (message && *message) {
        free(*message);
        *message = NULL;
    }
}

void safe_double_release(void) {
    char *message = make_message("hello");
    release_message(&message);
    release_message(&message);
}

