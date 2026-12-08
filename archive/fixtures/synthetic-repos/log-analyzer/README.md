# LogAnalyzer

A high-performance log file analyzer that parses, filters, and generates structured reports from application log files.

## Features

- **Multi-format parsing**: Supports standard syslog-style and custom timestamped log formats
- **Flexible filtering**: Filter by date range, severity level, and regex patterns
- **Report generation**: Export filtered results as HTML or CSV reports
- **Large file support**: Processes files in chunks to handle multi-gigabyte logs efficiently
- **String utilities**: Built-in string manipulation for log normalization

## Building

```bash
mkdir build && cd build
cmake ..
cmake --build .
```

## Usage

```bash
log_analyzer <logfile> [options]

Options:
  --output <path>        Output report file path (default: report.html)
  --format <html|csv>    Report format (default: html)
  --severity <level>     Filter by minimum severity (DEBUG, INFO, WARN, ERROR, FATAL)
  --from <timestamp>     Filter entries after this timestamp (YYYY-MM-DD HH:MM:SS)
  --to <timestamp>       Filter entries before this timestamp (YYYY-MM-DD HH:MM:SS)
  --pattern <regex>      Filter entries matching this pattern
  --chunk-size <bytes>   Read buffer size for large files (default: 65536)
```

## Log Format

Expected log format:
```
[2024-01-15 08:30:45] [ERROR] Connection timeout after 30s - host=db-primary.internal
[2024-01-15 08:30:46] [INFO] Retrying connection attempt 2/3
```

## Architecture

```
src/
├── main.cpp              # CLI argument processing and orchestration
├── log_reader.cpp        # File I/O with chunked reading for large files
├── log_entry.cpp         # Log line parser into structured LogEntry objects
├── filter_engine.cpp     # Severity, date range, and pattern-based filtering
├── report_generator.cpp  # HTML and CSV report output
└── string_utils.cpp      # String manipulation utilities
```

## License

MIT License
