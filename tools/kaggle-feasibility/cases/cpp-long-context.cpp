#include <cstddef>
#include <cstring>

// Longer context case. The size is derived from the destination at the call site;
// a reviewer must follow that relationship instead of judging memcpy in isolation.
struct Record {
    char label[32];
    unsigned int id;
    bool active;
};

void initialize_record(Record &record, const char *label) {
    const std::size_t capacity = sizeof(record.label);
    const std::size_t source_length = std::strlen(label);
    const std::size_t copied = source_length < capacity - 1 ? source_length : capacity - 1;
    std::memcpy(record.label, label, copied);
    record.label[copied] = '\0';
    record.id = 0;
    record.active = true;
}

int main() {
    Record record{};
    initialize_record(record, "bounded input with surrounding context");
    return record.active ? static_cast<int>(record.id) : -1;
}
