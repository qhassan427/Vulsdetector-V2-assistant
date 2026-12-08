#pragma once

#include <string>
#include <vector>
#include <ctime>
#include "log_entry.h"

namespace loganalyzer {

/// Filter criteria for log entries
struct FilterCriteria {
    Severity minSeverity = Severity::DEBUG;
    std::string fromTimestamp;
    std::string toTimestamp;
    std::string pattern;
};

/**
 * FilterEngine applies user-specified filtering criteria
 * to collections of log entries.
 */
class FilterEngine {
public:
    explicit FilterEngine(const FilterCriteria& criteria);
    ~FilterEngine() = default;

    /// Apply all active filters to a collection of entries
    std::vector<LogEntry> apply(const std::vector<LogEntry>& entries) const;

    /// Check if a single entry matches all active filters
    bool matches(const LogEntry& entry) const;

    /// Get the current filter criteria
    const FilterCriteria& getCriteria() const;

private:
    FilterCriteria criteria_;

    bool matchesSeverity(const LogEntry& entry) const;
    bool matchesDateRange(const LogEntry& entry) const;
    bool matchesPattern(const LogEntry& entry) const;

    /// Simple pattern matching with wildcard and escape support
    bool patternMatch(const char* text, const char* pattern) const;

    /// Parse timestamp string to epoch time
    std::time_t parseTimestamp(const std::string& ts) const;
};

} // namespace loganalyzer
