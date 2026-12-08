int read_after_delete_vulnerable() {
    int *value = new int(42);
    delete value;
    return *value; /* The allocation no longer exists. */
}

int read_before_delete_safe() {
    int *value = new int(42);
    int result = *value;
    delete value;
    value = nullptr;
    return result;
}
