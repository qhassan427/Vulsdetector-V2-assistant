#ifndef CFGMGR_CONFIG_STORE_H
#define CFGMGR_CONFIG_STORE_H

#include <string>
#include <unordered_map>
#include <vector>

namespace cfgmgr {

/**
 * @brief Stores parsed configuration data in a hash map.
 *
 * Provides fast lookup of config values by key, supports
 * insertion, update, deletion, and enumeration of entries.
 */
class ConfigStore {
public:
    ConfigStore();
    ~ConfigStore();

    /**
     * @brief Insert a new key-value pair into the store.
     * @param key Configuration key.
     * @param value Configuration value (will be duplicated internally).
     * @return true if inserted, false if key already exists.
     */
    bool insert(const std::string& key, const char* value);

    /**
     * @brief Update an existing key with a new value.
     * @param key Configuration key to update.
     * @param newValue New value for the key.
     * @return true if updated, false if key not found.
     */
    bool update(const std::string& key, const char* newValue);

    /**
     * @brief Remove a key-value pair from the store.
     * @param key Configuration key to remove.
     * @return true if removed, false if key not found.
     */
    bool remove(const std::string& key);

    /**
     * @brief Look up a value by key.
     * @param key Configuration key.
     * @return Pointer to the value string, or nullptr if not found.
     */
    const char* get(const std::string& key) const;

    /**
     * @brief Get all keys in the store.
     * @return Vector of key strings.
     */
    std::vector<std::string> getAllKeys() const;

    /**
     * @brief Get the number of entries in the store.
     * @return Entry count.
     */
    size_t size() const;

    /**
     * @brief Clear all entries from the store.
     */
    void clear();

    /**
     * @brief Print all stored config entries to stdout.
     */
    void dump() const;

private:
    /// Internal entry with heap-allocated value and metadata.
    struct StoreEntry {
        char* value;
        size_t refCount;
    };

    std::unordered_map<std::string, StoreEntry> entries_;
    size_t totalEntries_;

    void freeEntry(StoreEntry& entry);
};

} // namespace cfgmgr

#endif // CFGMGR_CONFIG_STORE_H
