/// @file main.cpp
/// @brief Entry point for the image-parser tool.
/// Reads a BMP image, applies optional transformations, and exports it.

#include <iostream>
#include <string>
#include <cstring>

#include "image_loader.h"
#include "bmp_decoder.h"
#include "pixel_ops.h"
#include "export.h"

using namespace imgparser;

/// Print usage information to stderr.
static void print_usage(const char* program_name) {
    std::cerr << "Usage: " << program_name
              << " <input.bmp> <output.bmp> [options]\n"
              << "Options:\n"
              << "  --grayscale    Convert image to grayscale\n"
              << "  --flip         Flip image horizontally\n"
              << "  --resize WxH   Resize image to WxH pixels\n"
              << "  --compress     Enable output compression\n";
}

/// Parse "WxH" dimension string into width and height.
static bool parse_dimensions(const char* str, int32_t& w, int32_t& h) {
    return (sscanf(str, "%dx%d", &w, &h) == 2);
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        print_usage(argv[0]);
        return 1;
    }

    std::string input_path  = argv[1];
    std::string output_path = argv[2];

    // Parse optional flags
    bool do_grayscale  = false;
    bool do_flip       = false;
    bool do_resize     = false;
    bool do_compress   = false;
    int32_t resize_w   = 0;
    int32_t resize_h   = 0;

    for (int i = 3; i < argc; ++i) {
        if (std::strcmp(argv[i], "--grayscale") == 0) {
            do_grayscale = true;
        } else if (std::strcmp(argv[i], "--flip") == 0) {
            do_flip = true;
        } else if (std::strcmp(argv[i], "--resize") == 0 && i + 1 < argc) {
            if (parse_dimensions(argv[++i], resize_w, resize_h)) {
                do_resize = true;
            } else {
                std::cerr << "Invalid resize dimensions\n";
                return 1;
            }
        } else if (std::strcmp(argv[i], "--compress") == 0) {
            do_compress = true;
        }
    }

    // Stage 1: Load raw file data
    ImageLoader loader;
    FileBuffer raw_data = loader.load(input_path);

    // CWE-476: We don't check raw_data.data for nullptr here.
    // If the file doesn't exist, ImageLoader returns nullptr but we pass
    // it directly to the decoder which dereferences it.

    // Stage 2: Decode BMP headers and pixel data
    BmpDecoder decoder;
    DecodedImage image = decoder.decode(raw_data);

    if (!image.valid) {
        std::cerr << "Failed to decode image: " << input_path << "\n";
        delete[] raw_data.data;
        return 1;
    }

    // Stage 3: Apply pixel transformations
    PixelOps ops;

    if (do_grayscale) {
        if (!ops.to_grayscale(image)) {
            std::cerr << "Grayscale conversion failed\n";
        }
    }

    if (do_flip) {
        if (!ops.flip_horizontal(image)) {
            std::cerr << "Horizontal flip failed\n";
        }
    }

    if (do_resize) {
        // CWE-416: If resize() fails (e.g., exceeds memory limit), it frees
        // image.pixels internally and sets it to nullptr. However, we continue
        // to the export stage below which may still attempt to read from
        // the now-freed buffer if image.valid wasn't properly checked.
        if (!ops.resize(image, resize_w, resize_h)) {
            std::cerr << "Resize failed, continuing with original\n";
            // BUG: image.pixels has already been freed inside resize()
            // but we don't exit here – we fall through to export
        }
    }

    // Stage 4: Export the processed image
    ExportConfig config;
    config.output_path    = output_path;
    config.use_compression = do_compress;
    config.quality        = 75;

    Exporter exporter;
    bool export_ok = exporter.export_bmp(image, config);

    // CWE-415: Double free – if export_bmp() failed internally, it already
    // freed image.pixels. But our cleanup below frees it again.
    if (!export_ok) {
        std::cerr << "Export failed for: " << output_path << "\n";
        delete[] image.pixels;  // Second free – already freed in export.cpp
        delete[] raw_data.data;
        return 1;
    }

    // Normal cleanup
    delete[] image.pixels;
    delete[] raw_data.data;

    std::cout << "Successfully processed " << input_path
              << " -> " << output_path << "\n";
    return 0;
}
