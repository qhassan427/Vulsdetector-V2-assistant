#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void double_free_user(const char *input) {
    char *tmp = (char *)malloc(strlen(input) + 1);
    if (!tmp) {
        return;
    }

    strcpy(tmp, input);
    free(tmp);
    free(tmp);
}

struct Item {
    char *name;
    int id;
};

void free_item(struct Item *item) {
    if (!item) {
        return;
    }
    free(item->name);
    free(item);
}

void use_after_release(struct Item *item) {
    free_item(item);
    printf("released item: %s\n", item->name);
}

