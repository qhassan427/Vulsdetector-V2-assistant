#pragma once

#include <string>
#include <vector>
#include <functional>
#include "log_entry.h"

namespace loganalyzer {

/**
 * LogReader handles file I/O for reading log files, including
 * chunked reading support for very large files.
 */
class LogReader {
public:
    explicit LogReader(const std::string& filepath);
    ~LogReader();

    LogReader(const LogReader&) = delete;
    LogReader& operator=(const LogReader&) = delete;

    /// Read all entries from the log file
    std::vector<LogEntry> readAll();

    /// Read file in chunks, invoking callback for each batch of entries
    void readChunked(size_t chunkSize,
                     std::function<void(const std::vector<LogEntry>&)> callback);

    /// Check if the file was opened successfully
    bool isOpen() const;

    /// Get total file size in bytes
    size_t getFileSize() const;

    /// Get the file path
    const std::string& getFilePath() const;

private:
    std::string filepath_;
    FILE* fileHandle_;
    size_t fileSize_;

    void openFile();
    void closeFile();
    std::vector<LogEntry> parseBuffer(const char* buffer, size_t length);
};

} // namespace loganalyzer
