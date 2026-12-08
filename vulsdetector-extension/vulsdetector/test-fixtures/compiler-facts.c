struct Pair {
  int left;
  int right;
};

static int consume(int *value) {
  return *value;
}

int compiler_facts_fixture(int input) {
  struct Pair records[2];
  unsigned char bytes[16];
  int *alias = &records[0].left;
  if (input > 0) {
    alias = &records[1].right;
  }
  return consume(alias) + bytes[0];
}
