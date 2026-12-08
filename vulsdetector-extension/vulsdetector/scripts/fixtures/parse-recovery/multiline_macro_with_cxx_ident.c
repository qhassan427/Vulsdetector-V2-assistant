#define LOG_CALL(fn, arg) \
    fn(arg)

void free(void *);
void use(void *);

void use_with_macro(void *p) {
    int *template = (int *)p;
    free(template);
    *template = 1;
    use(template);
}
