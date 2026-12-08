#ifndef IMGPARSER_EXPORT_H
#define IMGPARSER_EXPORT_H

#include <string>
#include "bmp_decoder.h"

namespace imgparser {

/// Configuration for the export operation.
struct ExportConfig {
    std::string output_path;
    bool        use_compression;
    int         quality;           // 1-100, only relevant for lossy formats
};

/// Exports processed image data to a file.
class Exporter {
public:
    Exporter() = default;
    ~Exporter() = default;

    /// Export a decoded image to a BMP file.
    /// @param image   The processed image to write.
    /// @param config  Export configuration (path, compression, quality).
    /// @return true on success, false on failure.
    bool export_bmp(const DecodedImage& image, const ExportConfig& config);

private:
    /// Write the BMP file header to disk.
    bool write_file_header(FILE* fp, const DecodedImage& image);

    /// Write the BMP info header to disk.
    bool write_info_header(FILE* fp, const DecodedImage& image);

    /// Write pixel data with optional row padding.
    bool write_pixel_data(FILE* fp, const DecodedImage& image, int compression_level);

    /// Calculate output file size including headers and padding.
    uint32_t calculate_file_size(const DecodedImage& image) const;
};

} // namespace imgparser

#endif // IMGPARSER_EXPORT_H
