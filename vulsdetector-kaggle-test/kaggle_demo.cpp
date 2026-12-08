// Synthetic sample for the Kaggle extension connection test.
int kaggle_demo_read_after_delete() {
    int *value = new int(42);
    int result = *value;
    delete value;
    return result;
}
