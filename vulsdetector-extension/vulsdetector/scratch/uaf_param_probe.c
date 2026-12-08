void uaf_on_parameter(char *p) {
    free(p);
    printf("%c\n", *p);
}
