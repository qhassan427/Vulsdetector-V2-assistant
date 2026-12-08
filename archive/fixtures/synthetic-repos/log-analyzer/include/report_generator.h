#pragma once

#include <string>
#include <vector>
#include <cstdint>
#include "log_entry.h"

namespace loganalyzer {

/// Supported report output formats
enum class ReportFormat {
    HTML,
    CSV
};

/**
 * ReportGenerator creates formatted reports from filtered log entries.
 * Supports HTML and CSV output formats.
 */
class ReportGenerator {
public:
    ReportGenerator(const std::string& outputPath, ReportFormat format);
    ~ReportGenerator() = default;

    /// Generate the report from the given entries
    bool generate(const std::vector<LogEntry>& entries);

    /// Get the output path
    const std::string& getOutputPath() const;

    /// Open the generated report in the default viewer
    void openReport() const;

private:
    std::string outputPath_;
    ReportFormat format_;

    std::string generateHtml(const std::vector<LogEntry>& entries);
    std::string generateCsv(const std::vector<LogEntry>& entries);

    /// Calculate total buffer size needed for report content
    uint32_t calculateReportSize(const std::vector<LogEntry>& entries) const;

    bool writeToFile(const std::string& content);
    std::string escapeHtml(const std::string& input) const;
    std::string escapeCsv(const std::string& input) const;
};

} // namespace loganalyzer
