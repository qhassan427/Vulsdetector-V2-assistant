# image-parser

A lightweight C++ library for parsing and manipulating BMP and TGA image files.

## Features

- **BMP Decoding**: Full support for 24-bit and 32-bit BMP files including color palettes
- **Pixel Operations**: Resize, horizontal flip, and grayscale conversion
- **Export**: Write processed images back to BMP format with optional compression

## Building

```bash
mkdir build && cd build
cmake ..
cmake --build .
```

## Usage

```bash
./image-parser <input.bmp> <output.bmp> [--grayscale] [--flip] [--resize WxH]
```

## Project Structure

```
image-parser/
├── CMakeLists.txt
├── README.md
├── include/
│   ├── image_loader.h
│   ├── bmp_decoder.h
│   ├── pixel_ops.h
│   └── export.h
└── src/
    ├── main.cpp
    ├── image_loader.cpp
    ├── bmp_decoder.cpp
    ├── pixel_ops.cpp
    └── export.cpp
```

## Architecture

The pipeline flows as: `ImageLoader` → `BmpDecoder` → `PixelOps` → `Exporter`

1. `ImageLoader` reads raw bytes from disk into a memory buffer
2. `BmpDecoder` parses BMP headers, color palettes, and extracts pixel data
3. `PixelOps` performs image transformations on the pixel buffer
4. `Exporter` writes the final image data to an output file

## License

MIT License
