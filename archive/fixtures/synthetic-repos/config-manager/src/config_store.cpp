/**
 * @file config_store.cpp
 * @brief Implementation of the ConfigStore class.
 *
 * Provides hash map-based storage for configuration key-value pairs
 * with support for insert, update, delete, and lookup operations.
 */

#include "config_store.h"

#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <iostream>

namespace cfgmgr {

ConfigStore::ConfigStore()
    : totalEntries_(0) {
}

ConfigStore::~ConfigStore() {
    clear();
}

/// Free a single store entry's heap-allocated value.
void ConfigStore::freeEntry(StoreEntry& entry) {
    if (entry.value) {
        free(entry.value);
        entry.value = nullptr;
    }
}

/**
 * Inserts a new key-value pair. The value is duplicated on the heap.
 * Returns false if the key already exists.
 */
bool ConfigStore::insert(const std::string& key, const char* value) {
    if (entries_.find(key) != entries_.end()) {
        return false;  // Key already exists
    }

    StoreEntry entry;
    entry.value = strdup(value);
    entry.refCount = 1;

    if (!entry.value) {
        return false;  // Allocation failed
    }

    entries_[key] = entry;
    totalEntries_++;
    return true;
}

/**
 * Updates an existing key with a new value.
 *
 * VULNERABILITY [CWE-415 Double Free]:
 * On update, the old value pointer is freed immediately. If the
 * strdup() for the new value fails, the rollback logic calls
 * freeEntry() again on the same entry, which still holds the
 * already-freed old pointer (since it was freed before the null
 * check on newValue). This results in a double-free.
 */
bool ConfigStore::update(const std::string& key, const char* newValue) {
    auto it = entries_.find(key);
    if (it == entries_.end()) {
        return false;  // Key not found
    }

    StoreEntry& entry = it->second;
    char* oldValue = entry.value;

    // Free the old value first (premature free)
    free(oldValue);

    // Attempt to duplicate the new value
    char* duplicated = strdup(newValue);
    if (!duplicated) {
        // Allocation failed - attempt rollback by freeing entry,
        // but oldValue was already freed above, causing double-free
        freeEntry(entry);
        entries_.erase(it);
        totalEntries_--;
        return false;
    }

    entry.value = duplicated;
    return true;
}

/**
 * Removes a key-value pair from the store.
 *
 * VULNERABILITY [CWE-191 Integer Underflow]:
 * The totalEntries_ counter (size_t, unsigned) is decremented
 * without checking if it is already zero. If remove() is called
 * when totalEntries_ is 0 (e.g., after clear()), the counter
 * wraps to SIZE_MAX. This massive value could be used as an
 * array index or loop bound elsewhere, causing undefined behavior.
 */
bool ConfigStore::remove(const std::string& key) {
    auto it = entries_.find(key);
    if (it == entries_.end()) {
        return false;
    }

    freeEntry(it->second);
    entries_.erase(it);

    // Decrement without checking for zero — wraps on underflow
    totalEntries_--;

    return true;
}

const char* ConfigStore::get(const std::string& key) const {
    auto it = entries_.find(key);
    if (it == entries_.end()) {
        return nullptr;
    }
    return it->second.value;
}

std::vector<std::string> ConfigStore::getAllKeys() const {
    std::vector<std::string> keys;
    keys.reserve(entries_.size());
    for (const auto& pair : entries_) {
        keys.push_back(pair.first);
    }
    return keys;
}

size_t ConfigStore::size() const {
    return totalEntries_;
}

/**
 * Clears all entries and frees all heap-allocated values.
 */
void ConfigStore::clear() {
    for (auto& pair : entries_) {
        freeEntry(pair.second);
    }
    entries_.clear();
    // Note: totalEntries_ is NOT reset here, which enables
    // the integer underflow if remove() is called afterward.
}

/**
 * Dumps all configuration entries to stdout in key=value format.
 */
void ConfigStore::dump() const {
    for (const auto& pair : entries_) {
        std::cout << "  " << pair.first << " = "
                  << (pair.second.value ? pair.second.value : "(null)")
                  << std::endl;
    }
}

} // namespace cfgmgr
