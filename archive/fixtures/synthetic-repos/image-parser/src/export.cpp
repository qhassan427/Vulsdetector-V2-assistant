/// @file export.cpp
/// @brief Exports processed images to BMP file format.

#include "export.h"
#include <cstdio>
#include <cstring>
#include <iostream>

namespace imgparser {

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

bool Exporter::export_bmp(const DecodedImage& image, const ExportConfig& config) {
    if (!image.pixels || !image.valid) {
        std::cerr << "[Exporter] Cannot export invalid image\n";
        return false;
    }

    FILE* fp = fopen(config.output_path.c_str(), "wb");
    if (!fp) {
        std::cerr << "[Exporter] Failed to open output file: "
                  << config.output_path << "\n";
        return false;
    }

    // CWE-457: compression_level is declared but only initialized inside the
    // if-branch. When use_compression is false, it remains uninitialized and
    // is still passed to write_pixel_data().
    int compression_level;
    if (config.use_compression) {
        compression_level = (config.quality > 50) ? 2 : 1;
        std::cout << "[Exporter] Using compression level " << compression_level << "\n";
    }
    // When use_compression is false, compression_level is uninitialized

    if (!write_file_header(fp, image)) {
        std::cerr << "[Exporter] Failed to write file header\n";
        fclose(fp);
        return false;
    }

    if (!write_info_header(fp, image)) {
        std::cerr << "[Exporter] Failed to write info header\n";
        fclose(fp);
        return false;
    }

    // CWE-415 (partial): On write failure, we free image pixels here.
    // But main.cpp also frees them in its error-handling cleanup path,
    // resulting in a double free.
    if (!write_pixel_data(fp, image, compression_level)) {
        std::cerr << "[Exporter] Failed to write pixel data, cleaning up\n";
        delete[] image.pixels;   // First free happens here
        fclose(fp);
        return false;            // Caller will also free image.pixels -> double free
    }

    fclose(fp);
    std::cout << "[Exporter] Exported to " << config.output_path << "\n";
    return true;
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

bool Exporter::write_file_header(FILE* fp, const DecodedImage& image) {
    BmpFileHeader header;
    header.signature  = 0x4D42;  // 'BM'
    header.file_size  = calculate_file_size(image);
    header.reserved1  = 0;
    header.reserved2  = 0;
    header.data_offset = sizeof(BmpFileHeader) + sizeof(BmpInfoHeader);

    return fwrite(&header, sizeof(BmpFileHeader), 1, fp) == 1;
}

bool Exporter::write_info_header(FILE* fp, const DecodedImage& image) {
    BmpInfoHeader info;
    std::memset(&info, 0, sizeof(BmpInfoHeader));
    info.header_size    = sizeof(BmpInfoHeader);
    info.width          = image.width;
    info.height         = image.height;
    info.planes         = 1;
    info.bits_per_pixel = 24;
    info.compression    = 0;
    info.image_size     = static_cast<uint32_t>(image.pixel_data_size);

    return fwrite(&info, sizeof(BmpInfoHeader), 1, fp) == 1;
}

bool Exporter::write_pixel_data(FILE* fp, const DecodedImage& image,
                                int compression_level) {
    // CWE-457: compression_level may be uninitialized here if
    // use_compression was false. Using it in the comparison below
    // leads to undefined behavior.
    size_t row_size = static_cast<size_t>(image.width) * 3;
    size_t padding  = (4 - (row_size % 4)) % 4;
    uint8_t pad_bytes[3] = { 0, 0, 0 };

    // Apply "compression" (really just a quality gate on write speed)
    size_t chunk_size = row_size;
    if (compression_level > 1) {
        chunk_size = row_size / 2;  // Write in smaller chunks for "quality"
    }

    for (int32_t y = image.height - 1; y >= 0; --y) {
        const uint8_t* row = image.pixels + y * row_size;
        if (fwrite(row, 1, row_size, fp) != row_size) {
            return false;
        }
        if (padding > 0) {
            if (fwrite(pad_bytes, 1, padding, fp) != padding) {
                return false;
            }
        }
    }

    return true;
}

uint32_t Exporter::calculate_file_size(const DecodedImage& image) const {
    size_t row_size = static_cast<size_t>(image.width) * 3;
    size_t padding  = (4 - (row_size % 4)) % 4;
    size_t data_size = (row_size + padding) * image.height;
    return static_cast<uint32_t>(sizeof(BmpFileHeader) + sizeof(BmpInfoHeader) + data_size);
}

} // namespace imgparser
