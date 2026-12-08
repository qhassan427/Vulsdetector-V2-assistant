#include <cstdio>
#include <string>
#include <filesystem>
#include <fstream>
#include <iostream>

namespace fs = std::filesystem;

void vulnerable(const char* user_path) {
    fopen(user_path, "r");
}

void safe(const char* user_path) {
    fs::path base = "/srv/data";
    fs::path candidate = fs::weakly_canonical(user_path);
    // Safe containment check using relative path
    // relative() returns a path starting with ".." if it's outside
    std::string rel = fs::relative(candidate, base).string();
    if (rel.empty() || rel.substr(0, 2) == "..") {
        return; // out of bounds
    }
    std::ifstream f(candidate);
}

void deceptive(const char* user_path) {
    std::string base = "/srv/data";
    std::string candidate = fs::weakly_canonical(user_path).string();
    // Naive string-prefix check (accepts /srv/data-evil/file)
    if (candidate.compare(0, base.size(), base) != 0) {
        return;
    }
    std::ifstream f(candidate);
}

void pt_deceptive_1(const char* user_path) { auto p = std::filesystem::weakly_canonical(user_path); /* relative(p) */ std::ifstream f(p); }
void pt_deceptive_2(const char* user_path) { auto p = std::filesystem::weakly_canonical(user_path); const char* padding = "long string to shift index"; std::ifstream f(p); auto rel = std::filesystem::relative(p, "base"); if (rel == "..") return; }