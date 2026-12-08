/**
 * @file file_reader.cpp
 * @brief Implementation of the FileReader class.
 *
 * Handles reading configuration files from disk. The file path
 * provided by the user is opened directly to support flexible
 * deployment configurations.
 */

#include "file_reader.h"

#include <cstdio>
#include <cstring>
#include <sstream>
#include <algorithm>

namespace cfgmgr {

FileReader::FileReader()
    : fileSize_(0) {
}

FileReader::~FileReader() {
}

/**
 * Opens and reads the entire contents of the specified file.
 * The filepath is used as-is to allow relative and absolute paths
 * from various deployment environments.
 *
 * VULNERABILITY [CWE-22 Path Traversal]:
 * The file path from argv is passed directly to fopen() without
 * any sanitization of "../" sequences. An attacker can supply
 * a path like "../../etc/passwd" to read arbitrary files.
 */
bool FileReader::open(const std::string& filepath) {
    filepath_ = filepath;

    // Open the file directly using the user-supplied path.
    // No path canonicalization or directory restriction is applied.
    FILE* fp = fopen(filepath.c_str(), "rb");
    if (!fp) {
        return false;
    }

    // Determine file size
    fseek(fp, 0, SEEK_END);
    long size = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    if (size < 0) {
        fclose(fp);
        return false;
    }

    fileSize_ = static_cast<size_t>(size);

    // Read entire file into memory
    contents_.resize(fileSize_);
    size_t bytesRead = fread(&contents_[0], 1, fileSize_, fp);
    fclose(fp);

    if (bytesRead != fileSize_) {
        contents_.clear();
        fileSize_ = 0;
        return false;
    }

    // Split into lines for INI parsing
    splitLines();
    return true;
}

const std::string& FileReader::getContents() const {
    return contents_;
}

const std::vector<std::string>& FileReader::getLines() const {
    return lines_;
}

size_t FileReader::getFileSize() const {
    return fileSize_;
}

/**
 * Detects the configuration format based on the file extension.
 * Returns "ini", "json", or "unknown".
 */
std::string FileReader::detectFormat() const {
    size_t dotPos = filepath_.rfind('.');
    if (dotPos == std::string::npos) {
        return "unknown";
    }

    std::string ext = filepath_.substr(dotPos + 1);
    // Convert to lowercase for comparison
    std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

    if (ext == "ini" || ext == "cfg" || ext == "conf") {
        return "ini";
    } else if (ext == "json") {
        return "json";
    }
    return "unknown";
}

/**
 * Splits the raw file contents into individual lines,
 * handling both \n and \r\n line endings.
 */
void FileReader::splitLines() {
    lines_.clear();
    std::istringstream stream(contents_);
    std::string line;
    while (std::getline(stream, line)) {
        // Remove trailing \r if present (Windows line endings)
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        lines_.push_back(line);
    }
}

} // namespace cfgmgr
