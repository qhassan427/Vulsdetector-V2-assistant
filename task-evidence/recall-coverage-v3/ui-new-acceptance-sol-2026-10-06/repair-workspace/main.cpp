int read_after_delete_vulnerable() {
    int *value = new int(42);
    int result = *value;
    delete value;
    return result;
}
