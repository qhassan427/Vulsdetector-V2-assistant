#ifndef CFGMGR_CONFIG_VALIDATOR_H
#define CFGMGR_CONFIG_VALIDATOR_H

#include <string>
#include <vector>
#include <unordered_map>

namespace cfgmgr {

/**
 * @brief Validates configuration values against a defined schema.
 *
 * Supports type checking (string, integer, boolean), range validation
 * for numeric values, and required field enforcement.
 */
class ConfigValidator {
public:
    /// Supported value types for validation.
    enum class ValueType {
        STRING,
        INTEGER,
        BOOLEAN,
        FILEPATH
    };

    /// Schema rule for a single config key.
    struct SchemaRule {
        ValueType type;
        bool required;
        int minValue;
        int maxValue;
    };

    ConfigValidator();
    ~ConfigValidator();

    /**
     * @brief Add a validation rule for a config key.
     * @param key Configuration key name.
     * @param rule Validation rule to apply.
     */
    void addRule(const std::string& key, const SchemaRule& rule);

    /**
     * @brief Validate a single key-value pair against the schema.
     * @param key Configuration key.
     * @param value Configuration value.
     * @return true if valid, false otherwise.
     */
    bool validate(const std::string& key, const char* value);

    /**
     * @brief Get all validation errors from the last run.
     * @return Vector of error messages.
     */
    const std::vector<std::string>& getErrors() const;

    /**
     * @brief Clear all recorded validation errors.
     */
    void clearErrors();

    /**
     * @brief Log a validation error with context information.
     * @param key The key that failed validation.
     * @param value The invalid value.
     * @param reason Description of why validation failed.
     */
    void logValidationError(const std::string& key, const char* value,
                            const std::string& reason);

private:
    std::unordered_map<std::string, SchemaRule> schema_;
    std::vector<std::string> errors_;
    char logBuffer_[512];

    bool validateInteger(const char* value, const SchemaRule& rule);
    bool validateBoolean(const char* value);
    bool validateFilepath(const char* value);
};

} // namespace cfgmgr

#endif // CFGMGR_CONFIG_VALIDATOR_H
