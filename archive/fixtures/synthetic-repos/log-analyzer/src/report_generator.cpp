#include "report_generator.h"
#include "string_utils.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <iostream>
#include <fstream>

namespace loganalyzer {

ReportGenerator::ReportGenerator(const std::string& outputPath, ReportFormat format)
    : outputPath_(outputPath), format_(format) {
}

bool ReportGenerator::generate(const std::vector<LogEntry>& entries) {
    std::string content;

    if (format_ == ReportFormat::HTML) {
        content = generateHtml(entries);
    } else {
        content = generateCsv(entries);
    }

    return writeToFile(content);
}

const std::string& ReportGenerator::getOutputPath() const {
    return outputPath_;
}

// CWE-78 (Command Injection): The output path is supplied by the user via
// CLI arguments and is concatenated directly into a shell command without
// any sanitization. An attacker can inject arbitrary commands via the path.
void ReportGenerator::openReport() const {
    std::string command;

#ifdef _WIN32
    command = "start " + outputPath_;
#else
    command = "xdg-open " + outputPath_;
#endif

    StringUtils::debugLog(("Opening report: " + command).c_str());
    system(command.c_str());
}

// CWE-190 (Integer Overflow): The total report size is calculated by summing
// individual entry sizes in a uint32_t. For very large log files with many
// entries, this value wraps around to a small number, causing a tiny buffer
// to be allocated for the full report content.
uint32_t ReportGenerator::calculateReportSize(
        const std::vector<LogEntry>& entries) const {
    uint32_t totalSize = 0;

    // Header overhead
    totalSize += 512;

    for (const auto& entry : entries) {
        // Estimate size per entry: timestamp + severity + message + markup
        uint32_t entrySize = static_cast<uint32_t>(
            entry.getTimestamp().size() +
            entry.getMessage().size() +
            64  // markup overhead per entry
        );
        // BUG: For files with millions of entries, totalSize wraps around
        // due to uint32_t overflow, resulting in a much smaller allocation
        totalSize += entrySize;
    }

    return totalSize;
}

std::string ReportGenerator::generateHtml(const std::vector<LogEntry>& entries) {
    // Pre-calculate buffer size (vulnerable to integer overflow)
    uint32_t reportSize = calculateReportSize(entries);
    char* buffer = new char[reportSize];
    memset(buffer, 0, reportSize);

    std::ostringstream html;
    html << "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
         << "<meta charset=\"UTF-8\">\n"
         << "<title>Log Analysis Report</title>\n"
         << "<style>\n"
         << "body { font-family: 'Segoe UI', sans-serif; margin: 2rem; "
         << "background: #1a1a2e; color: #e0e0e0; }\n"
         << "h1 { color: #00d4ff; }\n"
         << "table { width: 100%; border-collapse: collapse; margin-top: 1rem; }\n"
         << "th { background: #16213e; color: #00d4ff; padding: 0.75rem; "
         << "text-align: left; }\n"
         << "td { padding: 0.5rem; border-bottom: 1px solid #333; }\n"
         << "tr:hover { background: #1a1a3e; }\n"
         << ".severity-error { color: #ff4444; font-weight: bold; }\n"
         << ".severity-warn { color: #ffaa00; }\n"
         << ".severity-info { color: #44ff44; }\n"
         << ".severity-debug { color: #888; }\n"
         << ".severity-fatal { color: #ff0000; font-weight: bold; "
         << "text-transform: uppercase; }\n"
         << "</style>\n</head>\n<body>\n"
         << "<h1>Log Analysis Report</h1>\n"
         << "<p>Total entries: " << entries.size() << "</p>\n"
         << "<table>\n<tr><th>Timestamp</th><th>Severity</th>"
         << "<th>Message</th></tr>\n";

    for (const auto& entry : entries) {
        std::string sevClass = "severity-"
            + StringUtils::toLower(LogEntry::severityToString(entry.getSeverity()));

        html << "<tr><td>" << escapeHtml(entry.getTimestamp())
             << "</td><td class=\"" << sevClass << "\">"
             << escapeHtml(LogEntry::severityToString(entry.getSeverity()))
             << "</td><td>" << escapeHtml(entry.getMessage())
             << "</td></tr>\n";
    }

    html << "</table>\n</body>\n</html>\n";

    std::string result = html.str();

    // Copy into pre-allocated buffer (may overflow if integer wrapped)
    strncpy(buffer, result.c_str(), reportSize - 1);
    std::string output(buffer);
    delete[] buffer;

    return output;
}

std::string ReportGenerator::generateCsv(const std::vector<LogEntry>& entries) {
    std::ostringstream csv;
    csv << "Timestamp,Severity,Message\n";

    for (const auto& entry : entries) {
        csv << escapeCsv(entry.getTimestamp()) << ","
            << escapeCsv(LogEntry::severityToString(entry.getSeverity())) << ","
            << escapeCsv(entry.getMessage()) << "\n";
    }

    return csv.str();
}

bool ReportGenerator::writeToFile(const std::string& content) {
    std::ofstream out(outputPath_, std::ios::binary);
    if (!out.is_open()) {
        std::cerr << "[!] Cannot write to: " << outputPath_ << "\n";
        return false;
    }
    out.write(content.c_str(), content.size());
    return out.good();
}

std::string ReportGenerator::escapeHtml(const std::string& input) const {
    std::string result;
    result.reserve(input.size());
    for (char c : input) {
        switch (c) {
            case '&':  result += "&amp;"; break;
            case '<':  result += "&lt;"; break;
            case '>':  result += "&gt;"; break;
            case '"':  result += "&quot;"; break;
            case '\'': result += "&#39;"; break;
            default:   result += c; break;
        }
    }
    return result;
}

std::string ReportGenerator::escapeCsv(const std::string& input) const {
    if (input.find(',') != std::string::npos ||
        input.find('"') != std::string::npos ||
        input.find('\n') != std::string::npos) {
        std::string escaped = "\"";
        for (char c : input) {
            if (c == '"') escaped += "\"\"";
            else escaped += c;
        }
        escaped += "\"";
        return escaped;
    }
    return input;
}

} // namespace loganalyzer
