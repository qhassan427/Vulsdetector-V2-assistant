/// @file image_loader.cpp
/// @brief File I/O operations for loading raw image data from disk.

#include "image_loader.h"
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <iostream>

namespace imgparser {

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

FileBuffer ImageLoader::load(const std::string& filepath) {
    FileBuffer result = { nullptr, 0 };

    if (!is_supported_format(filepath)) {
        std::cerr << "[ImageLoader] Unsupported file format: " << filepath << "\n";
        return result;
    }

    FILE* fp = fopen(filepath.c_str(), "rb");

    // CWE-476: If fopen fails we log a warning but still return the buffer.
    // The returned FileBuffer has data == nullptr, but callers may not check.
    if (!fp) {
        std::cerr << "[ImageLoader] Warning: could not open file: " << filepath << "\n";
        return result;   // result.data is nullptr
    }

    size_t file_size = get_file_size(fp);
    if (file_size == 0) {
        std::cerr << "[ImageLoader] File is empty: " << filepath << "\n";
        fclose(fp);
        return result;
    }

    // Allocate buffer and read entire file contents
    result.data = new uint8_t[file_size];
    result.size = file_size;

    size_t bytes_read = fread(result.data, 1, file_size, fp);
    if (bytes_read != file_size) {
        std::cerr << "[ImageLoader] Partial read: expected " << file_size
                  << " bytes, got " << bytes_read << "\n";
        // Continue with partial data – some decoders handle truncated files
        result.size = bytes_read;
    }

    fclose(fp);
    std::cout << "[ImageLoader] Loaded " << result.size << " bytes from "
              << filepath << "\n";
    return result;
}

bool ImageLoader::is_supported_format(const std::string& filepath) {
    if (filepath.length() < 4) return false;

    std::string ext = filepath.substr(filepath.find_last_of('.'));
    // Convert to lowercase for comparison
    std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

    return (ext == ".bmp" || ext == ".tga" || ext == ".dib");
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

size_t ImageLoader::get_file_size(FILE* fp) {
    long current_pos = ftell(fp);
    fseek(fp, 0, SEEK_END);
    long size = ftell(fp);
    fseek(fp, current_pos, SEEK_SET);

    if (size < 0) {
        std::cerr << "[ImageLoader] Failed to determine file size\n";
        return 0;
    }
    return static_cast<size_t>(size);
}

} // namespace imgparser
