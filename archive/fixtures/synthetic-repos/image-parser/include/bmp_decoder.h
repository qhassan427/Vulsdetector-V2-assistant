#ifndef IMGPARSER_BMP_DECODER_H
#define IMGPARSER_BMP_DECODER_H

#include <cstdint>
#include <cstddef>
#include "image_loader.h"

namespace imgparser {

/// Standard BMP file header (14 bytes).
#pragma pack(push, 1)
struct BmpFileHeader {
    uint16_t signature;      // 'BM'
    uint32_t file_size;
    uint16_t reserved1;
    uint16_t reserved2;
    uint32_t data_offset;
};

/// BMP DIB info header (40 bytes, BITMAPINFOHEADER).
struct BmpInfoHeader {
    uint32_t header_size;
    int32_t  width;
    int32_t  height;
    uint16_t planes;
    uint16_t bits_per_pixel;
    uint32_t compression;
    uint32_t image_size;     // Size of raw pixel data (can be 0 for uncompressed)
    int32_t  x_pixels_per_m;
    int32_t  y_pixels_per_m;
    uint32_t colors_used;
    uint32_t colors_important;
};
#pragma pack(pop)

/// RGBA color entry for the palette.
struct ColorEntry {
    uint8_t blue;
    uint8_t green;
    uint8_t red;
    uint8_t reserved;
};

/// Decoded image representation.
struct DecodedImage {
    uint8_t* pixels;        // Raw pixel buffer (RGB, 3 bytes per pixel)
    int32_t  width;
    int32_t  height;
    uint16_t bpp;           // Original bits per pixel
    size_t   pixel_data_size;
    bool     valid;
};

/// Decodes BMP formatted data from a raw file buffer.
class BmpDecoder {
public:
    BmpDecoder() = default;
    ~BmpDecoder() = default;

    /// Decode a BMP file from a raw memory buffer.
    /// @param buffer  The raw file data loaded by ImageLoader.
    /// @return DecodedImage with pixel data allocated on the heap.
    DecodedImage decode(const FileBuffer& buffer);

private:
    /// Parse and validate the BMP file header.
    bool parse_file_header(const uint8_t* data, size_t size, BmpFileHeader& header);

    /// Parse the DIB info header.
    bool parse_info_header(const uint8_t* data, size_t size, BmpInfoHeader& header);

    /// Read color palette entries from the buffer.
    ColorEntry* read_palette(const uint8_t* data, size_t size,
                             uint32_t offset, uint32_t num_colors);

    /// Extract and decode pixel data based on the headers.
    uint8_t* extract_pixels(const uint8_t* data, size_t data_size,
                            const BmpFileHeader& fh, const BmpInfoHeader& ih);
};

} // namespace imgparser

#endif // IMGPARSER_BMP_DECODER_H
