#include <cstddef>
#include <cstring>

// Vulnerable: caller-controlled length can exceed the fixed destination.
void copy_name(char *dst, const char *src, std::size_t length) {
    std::memcpy(dst, src, length);
}

int main() {
    char name[8]{};
    const char input[] = "attacker-controlled";
    copy_name(name, input, std::strlen(input));
}
