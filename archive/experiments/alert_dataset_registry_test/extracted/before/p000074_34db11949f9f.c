nxt_inline njs_ret_t
njs_regexp_escape(njs_vm_t *vm, nxt_str_t *text)
{
    size_t      brackets;
    u_char      *p, *dst, *start, *end;
    nxt_bool_t  in;

    start = text->start;
    end = text->start + text->length;

    in = 0;
    brackets = 0;

    for (p = start; p < end; p++) {

        switch (*p) {
        case '[':
            in = 1;
            break;

        case ']':
            if (!in) {
                brackets++;
            }

            in = 0;
            break;

        case '\\':
            p++;
        }
    }

    if (!brackets) {
        return NXT_OK;
    }

    text->length = text->length + brackets;

    text->start = nxt_mp_alloc(vm->mem_pool, text->length);
    if (nxt_slow_path(text->start == NULL)) {
        njs_memory_error(vm);
        return NXT_ERROR;
    }

    in = 0;
    dst = text->start;

    for (p = start; p < end; p++) {

        switch (*p) {
        case '[':
            in = 1;
            break;

        case ']':
            if (!in) {
                *dst++ = '\\';
            }

            in = 0;
            break;

        case '\\':
            *dst++ = *p++;

            if (p == end) {
                goto done;
            }
        }

        *dst++ = *p;
    }

done:

    text->length = dst - text->start;

    return NXT_OK;
}
