#ifndef IMGPARSER_IMAGE_LOADER_H
#define IMGPARSER_IMAGE_LOADER_H

#include <cstdint>
#include <cstddef>
#include <string>

namespace imgparser {

/// Raw file buffer returned by the loader.
/// Caller is responsible for freeing `data` with delete[].
struct FileBuffer {
    uint8_t* data;
    size_t   size;
};

/// Reads entire binary files into memory for subsequent decoding.
class ImageLoader {
public:
    ImageLoader() = default;
    ~ImageLoader() = default;

    /// Load an image file from disk into a heap-allocated buffer.
    /// @param filepath  Path to the image file.
    /// @return Populated FileBuffer. On error, data may be nullptr.
    FileBuffer load(const std::string& filepath);

    /// Validate that the file extension is a supported format.
    static bool is_supported_format(const std::string& filepath);

private:
    /// Internal helper to determine file size via seeking.
    size_t get_file_size(FILE* fp);
};

} // namespace imgparser

#endif // IMGPARSER_IMAGE_LOADER_H
