void free(void *);
void use(void *);
#ifdef FEATURE
void use_after_free(void *p) {
    free(p);
    use(p);
}
void double_free(void *p) {
    free(p);
    free(p);
}
#else
@@@ deliberately invalid inactive development branch
#endif
