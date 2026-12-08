#ifdef ENABLE_TEMPLATE_PATH
#define DECL_SLOT(name) char *name
void free(void *);
void use_after_free_template(void *p) {
    DECL_SLOT(template) = (char *)p;
    free(template);
    *template = 1;
}
#else
@@@ intentionally unparsed inactive branch
#endif
