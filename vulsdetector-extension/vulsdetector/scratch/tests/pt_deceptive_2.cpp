#include <fstream>
#include <filesystem>
void open_file(const char* user_path) { auto p = std::filesystem::weakly_canonical(user_path); const char* padding = "long string to shift index"; std::ifstream f(p); auto rel = std::filesystem::relative(p, "base"); if (rel == "..") return; }