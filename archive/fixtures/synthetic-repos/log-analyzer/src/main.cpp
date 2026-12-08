#include <iostream>
#include <string>
#include <vector>
#include <cstdlib>

#include "log_reader.h"
#include "log_entry.h"
#include "filter_engine.h"
#include "report_generator.h"
#include "string_utils.h"

using namespace loganalyzer;

struct AppConfig {
    std::string inputPath;
    std::string outputPath = "report.html";
    ReportFormat format = ReportFormat::HTML;
    FilterCriteria filters;
    size_t chunkSize = 65536;
    bool openAfter = false;
};

static void printUsage(const char* progName) {
    std::cerr << "Usage: " << progName << " <logfile> [options]\n"
              << "Options:\n"
              << "  --output <path>        Output report path (default: report.html)\n"
              << "  --format <html|csv>    Report format (default: html)\n"
              << "  --severity <level>     Minimum severity filter\n"
              << "  --from <timestamp>     Start of date range filter\n"
              << "  --to <timestamp>       End of date range filter\n"
              << "  --pattern <regex>      Pattern to match against messages\n"
              << "  --chunk-size <bytes>   Read buffer size (default: 65536)\n"
              << "  --open                 Open report after generation\n";
}

static AppConfig parseArgs(int argc, char* argv[]) {
    AppConfig config;

    if (argc < 2) {
        printUsage(argv[0]);
        std::exit(1);
    }

    config.inputPath = argv[1];

    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];

        if (arg == "--output" && i + 1 < argc) {
            config.outputPath = argv[++i];
        } else if (arg == "--format" && i + 1 < argc) {
            std::string fmt = StringUtils::toLower(argv[++i]);
            config.format = (fmt == "csv") ? ReportFormat::CSV : ReportFormat::HTML;
        } else if (arg == "--severity" && i + 1 < argc) {
            config.filters.minSeverity = LogEntry::stringToSeverity(
                StringUtils::toUpper(argv[++i]));
        } else if (arg == "--from" && i + 1 < argc) {
            config.filters.fromTimestamp = argv[++i];
        } else if (arg == "--to" && i + 1 < argc) {
            config.filters.toTimestamp = argv[++i];
        } else if (arg == "--pattern" && i + 1 < argc) {
            config.filters.pattern = argv[++i];
        } else if (arg == "--chunk-size" && i + 1 < argc) {
            config.chunkSize = std::stoul(argv[++i]);
        } else if (arg == "--open") {
            config.openAfter = true;
        } else {
            std::cerr << "Unknown option: " << arg << "\n";
            printUsage(argv[0]);
            std::exit(1);
        }
    }

    return config;
}

int main(int argc, char* argv[]) {
    AppConfig config = parseArgs(argc, argv);

    std::cout << "[*] LogAnalyzer v1.0.0\n";
    std::cout << "[*] Input:  " << config.inputPath << "\n";
    std::cout << "[*] Output: " << config.outputPath << "\n";

    // Open and read the log file
    LogReader reader(config.inputPath);
    if (!reader.isOpen()) {
        std::cerr << "[!] Failed to open log file: " << config.inputPath << "\n";
        return 1;
    }

    std::cout << "[*] File size: " << reader.getFileSize() << " bytes\n";

    // Read all entries
    std::vector<LogEntry> entries = reader.readAll();
    std::cout << "[*] Parsed " << entries.size() << " log entries\n";

    // Apply filters
    FilterEngine filter(config.filters);
    std::vector<LogEntry> filtered = filter.apply(entries);
    std::cout << "[*] " << filtered.size() << " entries after filtering\n";

    // Generate report
    ReportGenerator reporter(config.outputPath, config.format);
    if (!reporter.generate(filtered)) {
        std::cerr << "[!] Failed to generate report\n";
        return 1;
    }

    std::cout << "[+] Report generated: " << config.outputPath << "\n";

    if (config.openAfter) {
        reporter.openReport();
    }

    return 0;
}
