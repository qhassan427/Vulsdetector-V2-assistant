int read_pointer_vulnerable() {
    int *value = nullptr;
    return *value; /* This always dereferences null. */
}

int read_pointer_safe(int *value) {
    if (value == nullptr) {
        return 0;
    }
    return *value;
}
