void free(void *);
void use(void *);
void original(void *new) {
    free(new);
    use(new);
}
