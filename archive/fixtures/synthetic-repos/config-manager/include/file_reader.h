#ifndef CFGMGR_FILE_READER_H
#define CFGMGR_FILE_READER_H

#include <string>
#include <vector>

namespace cfgmgr {

/**
 * @brief Reads configuration files from disk into memory.
 *
 * Supports reading any text-based configuration file and returning
 * the contents as either a single string or a vector of lines.
 */
class FileReader {
public:
    FileReader();
    ~FileReader();

    /**
     * @brief Open and read a configuration file.
     * @param filepath Path to the configuration file.
     * @return true if file was read successfully, false otherwise.
     */
    bool open(const std::string& filepath);

    /**
     * @brief Get the raw file contents as a single string.
     * @return The full file contents.
     */
    const std::string& getContents() const;

    /**
     * @brief Get the file contents split into individual lines.
     * @return Vector of lines from the file.
     */
    const std::vector<std::string>& getLines() const;

    /**
     * @brief Get the file size in bytes.
     * @return Size of the loaded file.
     */
    size_t getFileSize() const;

    /**
     * @brief Detect the file format based on extension.
     * @return "ini", "json", or "unknown".
     */
    std::string detectFormat() const;

private:
    std::string contents_;
    std::vector<std::string> lines_;
    std::string filepath_;
    size_t fileSize_;

    void splitLines();
};

} // namespace cfgmgr

#endif // CFGMGR_FILE_READER_H
