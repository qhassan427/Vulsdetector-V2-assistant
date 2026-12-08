#include "log_reader.h"
#include "string_utils.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <iostream>
#include <sstream>

namespace loganalyzer {

LogReader::LogReader(const std::string& filepath)
    : filepath_(filepath), fileHandle_(nullptr), fileSize_(0) {
    openFile();
}

LogReader::~LogReader() {
    closeFile();
}

// CWE-22 (Path Traversal): The filepath from CLI args is passed directly
// to fopen without any validation or sanitization of path traversal sequences
// like "../" or absolute paths outside the intended directory.
void LogReader::openFile() {
    fileHandle_ = fopen(filepath_.c_str(), "rb");
    if (fileHandle_) {
        fseek(fileHandle_, 0, SEEK_END);
        fileSize_ = static_cast<size_t>(ftell(fileHandle_));
        fseek(fileHandle_, 0, SEEK_SET);
    }
}

void LogReader::closeFile() {
    if (fileHandle_) {
        fclose(fileHandle_);
        fileHandle_ = nullptr;
    }
}

bool LogReader::isOpen() const {
    return fileHandle_ != nullptr;
}

size_t LogReader::getFileSize() const {
    return fileSize_;
}

const std::string& LogReader::getFilePath() const {
    return filepath_;
}

std::vector<LogEntry> LogReader::readAll() {
    std::vector<LogEntry> entries;

    if (!fileHandle_) {
        return entries;
    }

    fseek(fileHandle_, 0, SEEK_SET);
    char* buffer = new char[fileSize_ + 1];
    size_t bytesRead = fread(buffer, 1, fileSize_, fileHandle_);
    buffer[bytesRead] = '\0';

    entries = parseBuffer(buffer, bytesRead);
    delete[] buffer;

    return entries;
}

// CWE-416 (Use After Free): When reading in chunks, the previous chunk's
// buffer is freed before the parser finishes processing entries that may
// span chunk boundaries. The LogEntry parser still holds pointers into
// the freed buffer when processing partial lines carried over.
void LogReader::readChunked(size_t chunkSize,
                            std::function<void(const std::vector<LogEntry>&)> callback) {
    if (!fileHandle_) {
        throw std::runtime_error("File not open: " + filepath_);
    }

    fseek(fileHandle_, 0, SEEK_SET);

    char* prevChunk = nullptr;
    size_t prevRemaining = 0;

    while (!feof(fileHandle_)) {
        char* chunk = new char[chunkSize + 1];
        size_t bytesRead = fread(chunk, 1, chunkSize, fileHandle_);
        if (bytesRead == 0) {
            delete[] chunk;
            break;
        }
        chunk[bytesRead] = '\0';

        // Find the last newline in this chunk to avoid splitting entries
        size_t lastNewline = bytesRead;
        while (lastNewline > 0 && chunk[lastNewline - 1] != '\n') {
            lastNewline--;
        }

        // Combine leftover from previous chunk with current chunk
        std::string combined;
        if (prevChunk && prevRemaining > 0) {
            // BUG: prevChunk is freed below, but the LogEntry objects
            // created from parseBuffer may still reference data from it
            // if they store const char* pointers instead of copying
            combined.assign(prevChunk, prevRemaining);
        }
        combined.append(chunk, lastNewline);

        // Free previous chunk buffer - entries from prior parse may
        // still hold dangling pointers into this memory
        delete[] prevChunk;

        // Parse the combined buffer
        std::vector<LogEntry> entries = parseBuffer(combined.c_str(),
                                                     combined.size());
        callback(entries);

        // Save remaining partial line for next iteration
        prevRemaining = bytesRead - lastNewline;
        if (prevRemaining > 0) {
            prevChunk = new char[prevRemaining + 1];
            memcpy(prevChunk, chunk + lastNewline, prevRemaining);
            prevChunk[prevRemaining] = '\0';
        } else {
            prevChunk = nullptr;
        }

        delete[] chunk;
    }

    // Process any remaining data
    if (prevChunk && prevRemaining > 0) {
        std::vector<LogEntry> entries = parseBuffer(prevChunk, prevRemaining);
        callback(entries);
        delete[] prevChunk;
    }
}

std::vector<LogEntry> LogReader::parseBuffer(const char* buffer, size_t length) {
    std::vector<LogEntry> entries;

    std::string buf(buffer, length);
    std::istringstream stream(buf);
    std::string line;

    while (std::getline(stream, line)) {
        std::string trimmed = StringUtils::trim(line);
        if (trimmed.empty()) continue;

        LogEntry entry;
        if (entry.parse(trimmed.c_str())) {
            entries.push_back(entry);
        }
    }

    return entries;
}

} // namespace loganalyzer
