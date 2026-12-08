/**
 * @file main.cpp
 * @brief Entry point for the Config Manager application.
 *
 * Reads a configuration file path from command-line arguments,
 * detects the format (INI or JSON), parses the content, stores
 * the values, and optionally validates them against a schema.
 */

#include "file_reader.h"
#include "ini_parser.h"
#include "json_parser.h"
#include "config_store.h"
#include "config_validator.h"

#include <iostream>
#include <string>

using namespace cfgmgr;

/// Set up default validation rules for common config keys.
static void setupDefaultSchema(ConfigValidator& validator) {
    validator.addRule("port", {
        ConfigValidator::ValueType::INTEGER, false, 1, 65535
    });
    validator.addRule("host", {
        ConfigValidator::ValueType::STRING, true, 0, 0
    });
    validator.addRule("debug", {
        ConfigValidator::ValueType::BOOLEAN, false, 0, 0
    });
    validator.addRule("log_file", {
        ConfigValidator::ValueType::FILEPATH, false, 0, 0
    });
}

/// Print usage instructions to stderr.
static void printUsage(const char* programName) {
    std::cerr << "Usage: " << programName << " <config-file>" << std::endl;
    std::cerr << "Supported formats: .ini, .json" << std::endl;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printUsage(argv[0]);
        return 1;
    }

    std::string configPath = argv[1];
    std::cout << "[*] Config Manager v1.0.0" << std::endl;
    std::cout << "[*] Loading: " << configPath << std::endl;

    // Read the configuration file
    FileReader reader;
    if (!reader.open(configPath)) {
        std::cerr << "[!] Failed to open config file: " << configPath << std::endl;
        return 1;
    }

    std::cout << "[*] File size: " << reader.getFileSize() << " bytes" << std::endl;

    // Detect format and parse accordingly
    ConfigStore store;
    std::string format = reader.detectFormat();

    if (format == "ini") {
        std::cout << "[*] Detected INI format" << std::endl;
        IniParser parser;
        if (!parser.parse(reader.getLines())) {
            std::cerr << "[!] INI parse error: " << parser.getError() << std::endl;
            return 1;
        }
        // Load parsed entries into the config store
        for (const auto& entry : parser.getEntries()) {
            std::string fullKey = entry.section.empty()
                ? entry.key
                : entry.section + "." + entry.key;
            store.insert(fullKey, entry.value.c_str());
        }
        std::cout << "[*] Parsed " << parser.getEntryCount() << " entries" << std::endl;

    } else if (format == "json") {
        std::cout << "[*] Detected JSON format" << std::endl;
        JsonParser parser;
        if (!parser.parse(reader.getContents())) {
            std::cerr << "[!] JSON parse error: " << parser.getError() << std::endl;
            return 1;
        }
        // Load parsed entries into the config store
        for (const auto& entry : parser.getEntries()) {
            store.insert(entry.key, entry.value);
        }
        std::cout << "[*] Parsed " << parser.getEntryCount() << " entries" << std::endl;

    } else {
        std::cerr << "[!] Unknown config format for: " << configPath << std::endl;
        return 1;
    }

    // Validate entries against the default schema
    ConfigValidator validator;
    setupDefaultSchema(validator);

    auto keys = store.getAllKeys();
    int validationErrors = 0;
    for (const auto& key : keys) {
        const char* val = store.get(key);
        if (val && !validator.validate(key, val)) {
            validationErrors++;
        }
    }

    // Output results
    std::cout << "\n[*] Configuration Summary:" << std::endl;
    store.dump();

    if (validationErrors > 0) {
        std::cerr << "\n[!] " << validationErrors << " validation error(s):" << std::endl;
        for (const auto& err : validator.getErrors()) {
            std::cerr << "    - " << err << std::endl;
        }
    } else {
        std::cout << "\n[*] All values passed validation." << std::endl;
    }

    return 0;
}
