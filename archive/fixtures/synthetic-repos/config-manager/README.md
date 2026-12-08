# Config Manager

A lightweight configuration file parser and manager for C++ applications. Supports both INI-style and JSON-style configuration files with schema validation.

## Features

- **INI Parsing**: Standard `key=value` pairs with section headers `[section]`
- **JSON Parsing**: Simple flat and nested JSON object parsing
- **Config Store**: Hash map-based storage with fast lookups
- **Schema Validation**: Validate configuration values against type and range constraints
- **Escape Sequences**: Support for `\n`, `\t`, `\\` in INI values

## Building

```bash
mkdir build && cd build
cmake ..
cmake --build .
```

## Usage

```bash
./cfgmanager path/to/config.ini
./cfgmanager path/to/config.json
```

## Configuration Format

### INI Format
```ini
[database]
host=localhost
port=5432
name=mydb

[logging]
level=info
file=/var/log/app.log
```

### JSON Format
```json
{
    "database_host": "localhost",
    "database_port": "5432",
    "log_level": "info"
}
```

## Project Structure

```
config-manager/
├── CMakeLists.txt
├── README.md
├── include/
│   ├── file_reader.h
│   ├── ini_parser.h
│   ├── json_parser.h
│   ├── config_store.h
│   └── config_validator.h
└── src/
    ├── main.cpp
    ├── file_reader.cpp
    ├── ini_parser.cpp
    ├── json_parser.cpp
    ├── config_store.cpp
    └── config_validator.cpp
```

## License

MIT License
