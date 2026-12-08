#include <stdio.h>
#include <string>
#include <filesystem>
void open_file(const char* user_path) { auto path = std::filesystem::weakly_canonical(user_path); std::string rel = std::filesystem::relative(path, "/base").string(); if(rel == "..") return; FILE* f = fopen(path.string().c_str(), "r"); }