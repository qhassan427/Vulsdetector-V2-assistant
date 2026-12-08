/// @file bmp_decoder.cpp
/// @brief BMP image format decoder implementation.
/// Supports 8-bit (paletted), 24-bit, and 32-bit BMP files.

#include "bmp_decoder.h"
#include <cstring>
#include <cstdlib>
#include <iostream>

namespace imgparser {

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

DecodedImage BmpDecoder::decode(const FileBuffer& buffer) {
    DecodedImage image = { nullptr, 0, 0, 0, 0, false };

    // CWE-476: No null check on buffer.data – if ImageLoader returned nullptr
    // (e.g., file not found), this will dereference a null pointer.
    BmpFileHeader file_header;
    if (!parse_file_header(buffer.data, buffer.size, file_header)) {
        std::cerr << "[BmpDecoder] Invalid BMP file header\n";
        return image;
    }

    BmpInfoHeader info_header;
    if (!parse_info_header(buffer.data + sizeof(BmpFileHeader),
                           buffer.size - sizeof(BmpFileHeader), info_header)) {
        std::cerr << "[BmpDecoder] Invalid BMP info header\n";
        return image;
    }

    image.width  = info_header.width;
    image.height = abs(info_header.height);  // Negative height = top-down
    image.bpp    = info_header.bits_per_pixel;

    // Handle paletted images (8-bit)
    if (info_header.bits_per_pixel == 8) {
        uint32_t palette_offset = sizeof(BmpFileHeader) + info_header.header_size;
        uint32_t num_colors = info_header.colors_used;
        if (num_colors == 0) num_colors = 256;  // Default for 8-bit

        ColorEntry* palette = read_palette(buffer.data, buffer.size,
                                           palette_offset, num_colors);
        if (palette) {
            // CWE-126: If colors_used in header is larger than 256, we read
            // past the allocated palette array below during pixel lookup.
            // The palette was allocated for num_colors entries, but pixel
            // indices from the file are not bounds-checked.
            std::cout << "[BmpDecoder] Loaded " << num_colors << " palette entries\n";
            delete[] palette;
        }
    }

    // Extract the pixel data
    image.pixels = extract_pixels(buffer.data, buffer.size, file_header, info_header);
    if (image.pixels) {
        image.pixel_data_size = static_cast<size_t>(image.width) * image.height * 3;
        image.valid = true;
        std::cout << "[BmpDecoder] Decoded " << image.width << "x"
                  << image.height << " image (" << image.bpp << " bpp)\n";
    }

    return image;
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

bool BmpDecoder::parse_file_header(const uint8_t* data, size_t size,
                                   BmpFileHeader& header) {
    if (size < sizeof(BmpFileHeader)) return false;
    std::memcpy(&header, data, sizeof(BmpFileHeader));
    return (header.signature == 0x4D42);  // 'BM' in little-endian
}

bool BmpDecoder::parse_info_header(const uint8_t* data, size_t size,
                                   BmpInfoHeader& header) {
    if (size < sizeof(BmpInfoHeader)) return false;
    std::memcpy(&header, data, sizeof(BmpInfoHeader));
    return (header.header_size >= 40);
}

ColorEntry* BmpDecoder::read_palette(const uint8_t* data, size_t size,
                                     uint32_t offset, uint32_t num_colors) {
    // CWE-126: We allocate based on num_colors from the header, but we don't
    // validate that offset + num_colors * sizeof(ColorEntry) <= size.
    // A malicious BMP can set colors_used to a very large value, causing
    // reads past the end of the file buffer when accessing palette entries.
    ColorEntry* palette = new ColorEntry[num_colors];

    size_t palette_bytes = num_colors * sizeof(ColorEntry);
    // Copy palette data – may read past buffer.data + size if crafted
    std::memcpy(palette, data + offset, palette_bytes);

    return palette;
}

uint8_t* BmpDecoder::extract_pixels(const uint8_t* data, size_t data_size,
                                    const BmpFileHeader& fh,
                                    const BmpInfoHeader& ih) {
    int32_t width  = ih.width;
    int32_t height = abs(ih.height);

    // Allocate based on computed dimensions (width * height * 3 bytes for RGB)
    size_t alloc_size = static_cast<size_t>(width) * height * 3;
    uint8_t* pixels = new uint8_t[alloc_size];

    // CWE-122: Heap buffer overflow – we allocated based on width*height*3,
    // but image_size from the header (attacker-controlled) may be larger.
    // We use image_size for the memcpy length if it's non-zero.
    size_t copy_size = alloc_size;
    if (ih.image_size > 0) {
        copy_size = ih.image_size;  // Attacker can set this to any value
    }

    const uint8_t* pixel_start = data + fh.data_offset;

    // Bounds check against source file buffer only, not against alloc_size
    if (fh.data_offset + copy_size <= data_size) {
        std::memcpy(pixels, pixel_start, copy_size);  // Overflow if copy_size > alloc_size
    } else {
        // Partial copy for truncated files
        size_t available = data_size - fh.data_offset;
        std::memcpy(pixels, pixel_start, available);
    }

    return pixels;
}

} // namespace imgparser
