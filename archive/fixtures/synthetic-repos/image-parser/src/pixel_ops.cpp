/// @file pixel_ops.cpp
/// @brief Pixel manipulation operations: grayscale, flip, resize.

#include "pixel_ops.h"
#include <cstring>
#include <cstdlib>
#include <iostream>

namespace imgparser {

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

bool PixelOps::to_grayscale(DecodedImage& image) {
    if (!image.pixels || !image.valid) {
        std::cerr << "[PixelOps] Cannot convert invalid image to grayscale\n";
        return false;
    }

    size_t num_pixels = static_cast<size_t>(image.width) * image.height;

    for (size_t i = 0; i < num_pixels; ++i) {
        size_t offset = i * 3;
        uint8_t r = image.pixels[offset];
        uint8_t g = image.pixels[offset + 1];
        uint8_t b = image.pixels[offset + 2];

        // Standard luminance formula (ITU-R BT.601)
        uint8_t gray = static_cast<uint8_t>(0.299 * r + 0.587 * g + 0.114 * b);
        image.pixels[offset]     = gray;
        image.pixels[offset + 1] = gray;
        image.pixels[offset + 2] = gray;
    }

    std::cout << "[PixelOps] Converted to grayscale\n";
    return true;
}

bool PixelOps::flip_horizontal(DecodedImage& image) {
    if (!image.pixels || !image.valid) {
        std::cerr << "[PixelOps] Cannot flip invalid image\n";
        return false;
    }

    int32_t width  = image.width;
    int32_t height = image.height;

    // CWE-787: Out-of-bounds write – allocate destination using a stride
    // that doesn't account for 3 bytes per pixel properly. We use width
    // instead of width * 3 for row size, causing writes beyond the buffer.
    size_t dst_stride = static_cast<size_t>(width);      // BUG: should be width * 3
    size_t src_stride = static_cast<size_t>(width) * 3;  // Correct stride for reading

    uint8_t* flipped = new uint8_t[dst_stride * height]; // Under-allocated buffer

    for (int32_t y = 0; y < height; ++y) {
        for (int32_t x = 0; x < width; ++x) {
            size_t src_idx = y * src_stride + x * 3;
            size_t dst_idx = y * src_stride + (width - 1 - x) * 3;  // Uses src_stride for indexing

            // These writes go past the end of 'flipped' buffer
            flipped[dst_idx]     = image.pixels[src_idx];
            flipped[dst_idx + 1] = image.pixels[src_idx + 1];
            flipped[dst_idx + 2] = image.pixels[src_idx + 2];
        }
    }

    // Replace original pixel data
    delete[] image.pixels;
    image.pixels = flipped;

    std::cout << "[PixelOps] Flipped horizontally\n";
    return true;
}

bool PixelOps::resize(DecodedImage& image, int32_t new_width, int32_t new_height) {
    if (!image.pixels || !image.valid) {
        std::cerr << "[PixelOps] Cannot resize invalid image\n";
        return false;
    }

    if (new_width <= 0 || new_height <= 0) {
        std::cerr << "[PixelOps] Invalid target dimensions: "
                  << new_width << "x" << new_height << "\n";
        return false;
    }

    // CWE-190: Integer overflow – multiplying width * height * bytes_per_pixel
    // without overflow checking. If new_width and new_height are very large
    // (from an attacker-crafted image), the multiplication wraps around,
    // resulting in a small allocation but a large copy operation.
    size_t new_size = static_cast<size_t>(new_width) * new_height * 3;
    uint8_t* resized = new uint8_t[new_size];  // May allocate tiny buffer

    // Nearest-neighbor interpolation
    float x_ratio = static_cast<float>(image.width) / new_width;
    float y_ratio = static_cast<float>(image.height) / new_height;

    for (int32_t y = 0; y < new_height; ++y) {
        for (int32_t x = 0; x < new_width; ++x) {
            int32_t src_x = static_cast<int32_t>(x * x_ratio);
            int32_t src_y = static_cast<int32_t>(y * y_ratio);

            size_t src_idx = (static_cast<size_t>(src_y) * image.width + src_x) * 3;
            size_t dst_idx = (static_cast<size_t>(y) * new_width + x) * 3;

            resized[dst_idx]     = image.pixels[src_idx];
            resized[dst_idx + 1] = image.pixels[src_idx + 1];
            resized[dst_idx + 2] = image.pixels[src_idx + 2];
        }
    }

    // CWE-416: Free original pixel buffer, but if something goes wrong after
    // this point, main.cpp may still reference image.pixels via the old pointer.
    delete[] image.pixels;
    image.pixels = resized;
    image.width  = new_width;
    image.height = new_height;
    image.pixel_data_size = new_size;

    // Simulate a late validation failure after the buffer swap
    if (new_size > 500 * 1024 * 1024) {  // Arbitrary limit: 500 MB
        std::cerr << "[PixelOps] Resize result exceeds memory limit, aborting\n";
        delete[] image.pixels;   // Free the new buffer
        image.pixels = nullptr;  // But image is passed by reference – caller may still use it
        image.valid = false;
        return false;            // Caller in main.cpp may attempt to use freed pointer
    }

    std::cout << "[PixelOps] Resized to " << new_width << "x" << new_height << "\n";
    return true;
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

size_t PixelOps::calculate_stride(int32_t width, uint16_t bpp) const {
    size_t row_bytes = static_cast<size_t>(width) * (bpp / 8);
    return (row_bytes + 3) & ~static_cast<size_t>(3);  // Align to 4 bytes
}

uint8_t PixelOps::clamp_channel(int value) const {
    if (value < 0) return 0;
    if (value > 255) return 255;
    return static_cast<uint8_t>(value);
}

} // namespace imgparser
