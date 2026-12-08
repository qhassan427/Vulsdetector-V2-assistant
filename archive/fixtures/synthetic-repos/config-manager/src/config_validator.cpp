/**
 * @file config_validator.cpp
 * @brief Implementation of the ConfigValidator class.
 *
 * Validates parsed configuration values against a schema of
 * type constraints, required fields, and range rules.
 */

#include "config_validator.h"

#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>

namespace cfgmgr {

ConfigValidator::ConfigValidator() {
    memset(logBuffer_, 0, sizeof(logBuffer_));
}

ConfigValidator::~ConfigValidator() {
}

void ConfigValidator::addRule(const std::string& key, const SchemaRule& rule) {
    schema_[key] = rule;
}

/**
 * Validates an integer value against min/max range constraints.
 */
bool ConfigValidator::validateInteger(const char* value, const SchemaRule& rule) {
    char* endPtr = nullptr;
    long num = strtol(value, &endPtr, 10);

    // Check that the entire string was consumed as a number
    if (endPtr == value || *endPtr != '\0') {
        return false;
    }

    // Range validation (only if min != max, indicating a range was set)
    if (rule.minValue != rule.maxValue) {
        if (num < rule.minValue || num > rule.maxValue) {
            return false;
        }
    }

    return true;
}

/**
 * Validates a boolean value (accepts "true", "false", "0", "1").
 */
bool ConfigValidator::validateBoolean(const char* value) {
    if (strcmp(value, "true") == 0 || strcmp(value, "false") == 0 ||
        strcmp(value, "1") == 0 || strcmp(value, "0") == 0 ||
        strcmp(value, "yes") == 0 || strcmp(value, "no") == 0) {
        return true;
    }
    return false;
}

/**
 * Validates a file path value for basic well-formedness.
 * Checks that the path is not empty and does not contain null bytes.
 */
bool ConfigValidator::validateFilepath(const char* value) {
    if (!value || strlen(value) == 0) {
        return false;
    }
    // Check for embedded null bytes (already handled by strlen, but
    // verify the path has reasonable characters)
    for (size_t i = 0; value[i] != '\0'; i++) {
        if (value[i] < 0x20 && value[i] != '/' && value[i] != '\\') {
            return false;  // Control characters in path
        }
    }
    return true;
}

/**
 * Logs a validation error with context about the failing key and value.
 *
 * VULNERABILITY [CWE-134 Format String]:
 * The config value (which originates from user-supplied file content)
 * is passed directly as the format string argument to snprintf().
 * An attacker can embed format specifiers like %s, %x, %n in a
 * config value to read stack memory or potentially write to
 * arbitrary addresses.
 */
void ConfigValidator::logValidationError(const std::string& key, const char* value,
                                          const std::string& reason) {
    // Build an error context string using the value as a format string
    char contextBuffer[256];

    // VULNERABLE: value is used directly as the format string.
    // If value contains "%s", "%x", "%n", etc., it will be interpreted
    // as format specifiers rather than literal text.
    snprintf(contextBuffer, sizeof(contextBuffer), value);

    // Compose the full error message
    snprintf(logBuffer_, sizeof(logBuffer_),
             "Validation failed for '%s': %s (value was: %s)",
             key.c_str(), reason.c_str(), contextBuffer);

    errors_.push_back(std::string(logBuffer_));
}

/**
 * Validates a single key-value pair against the schema.
 * If no rule exists for the key, validation passes by default.
 */
bool ConfigValidator::validate(const std::string& key, const char* value) {
    auto it = schema_.find(key);
    if (it == schema_.end()) {
        // No validation rule for this key — accept any value
        return true;
    }

    const SchemaRule& rule = it->second;
    bool valid = true;
    std::string reason;

    switch (rule.type) {
        case ValueType::STRING:
            // String values are always valid if present
            if (!value || strlen(value) == 0) {
                valid = false;
                reason = "empty string value";
            }
            break;

        case ValueType::INTEGER:
            if (!validateInteger(value, rule)) {
                valid = false;
                char rangeDesc[64];
                snprintf(rangeDesc, sizeof(rangeDesc),
                         "expected integer in range [%d, %d]",
                         rule.minValue, rule.maxValue);
                reason = rangeDesc;
            }
            break;

        case ValueType::BOOLEAN:
            if (!validateBoolean(value)) {
                valid = false;
                reason = "expected boolean (true/false/0/1/yes/no)";
            }
            break;

        case ValueType::FILEPATH:
            if (!validateFilepath(value)) {
                valid = false;
                reason = "invalid file path";
            }
            break;
    }

    if (!valid) {
        logValidationError(key, value, reason);
    }

    return valid;
}

const std::vector<std::string>& ConfigValidator::getErrors() const {
    return errors_;
}

void ConfigValidator::clearErrors() {
    errors_.clear();
}

} // namespace cfgmgr
