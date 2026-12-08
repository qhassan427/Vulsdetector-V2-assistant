#ifndef IMGPARSER_PIXEL_OPS_H
#define IMGPARSER_PIXEL_OPS_H

#include <cstdint>
#include <cstddef>
#include "bmp_decoder.h"

namespace imgparser {

/// Provides pixel-level manipulation operations on decoded images.
class PixelOps {
public:
    PixelOps() = default;
    ~PixelOps() = default;

    /// Convert the image to grayscale in-place.
    /// @param image  The decoded image to modify.
    /// @return true on success, false on failure.
    bool to_grayscale(DecodedImage& image);

    /// Flip the image horizontally (mirror).
    /// @param image  The decoded image to modify.
    /// @return true on success, false on failure.
    bool flip_horizontal(DecodedImage& image);

    /// Resize the image to new dimensions using nearest-neighbor interpolation.
    /// @param image      The decoded image to resize.
    /// @param new_width  Target width in pixels.
    /// @param new_height Target height in pixels.
    /// @return true on success, false on failure (image pixels may be freed).
    bool resize(DecodedImage& image, int32_t new_width, int32_t new_height);

private:
    /// Calculate the row stride (bytes per row, aligned to 4 bytes).
    size_t calculate_stride(int32_t width, uint16_t bpp) const;

    /// Clamp a color channel value to [0, 255].
    uint8_t clamp_channel(int value) const;
};

} // namespace imgparser

#endif // IMGPARSER_PIXEL_OPS_H
