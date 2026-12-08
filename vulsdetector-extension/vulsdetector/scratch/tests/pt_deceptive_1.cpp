#include <fstream>
#include <filesystem>
void open_file(const char* user_path) { auto p = std::filesystem::weakly_canonical(user_path); /* relative(p) */ std::ifstream f(p); }