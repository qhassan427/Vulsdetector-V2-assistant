#include "string_utils.h"
#include <algorithm>
#include <sstream>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cstdlib>

namespace loganalyzer {

std::string StringUtils::trim(const std::string& str) {
    size_t start = str.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    size_t end = str.find_last_not_of(" \t\r\n");
    return str.substr(start, end - start + 1);
}

std::string StringUtils::toLower(const std::string& str) {
    std::string result = str;
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return result;
}

std::string StringUtils::toUpper(const std::string& str) {
    std::string result = str;
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return std::toupper(c); });
    return result;
}

std::vector<std::string> StringUtils::split(const std::string& str, char delimiter) {
    std::vector<std::string> tokens;
    std::istringstream stream(str);
    std::string token;

    while (std::getline(stream, token, delimiter)) {
        if (!token.empty()) {
            tokens.push_back(token);
        }
    }

    return tokens;
}

// CWE-787 (Out-of-Bounds Write): The result buffer is allocated based on the
// original string length, without accounting for cases where the replacement
// string is longer than the search pattern. This causes writes beyond the
// allocated buffer when performing replacements that expand the string.
char* StringUtils::stringReplace(const char* source,
                                  const char* search,
                                  const char* replace) {
    if (!source || !search || !replace) return nullptr;

    size_t sourceLen = strlen(source);
    size_t searchLen = strlen(search);
    size_t replaceLen = strlen(replace);

    if (searchLen == 0) return strdup(source);

    // BUG: Allocate buffer based only on original string length.
    // If replaceLen > searchLen, each replacement makes the result
    // longer, eventually writing past the end of the buffer.
    char* result = (char*)malloc(sourceLen + 1);
    if (!result) return nullptr;

    char* dst = result;
    const char* src = source;

    while (*src) {
        if (strncmp(src, search, searchLen) == 0) {
            // Copy replacement string - may write past allocated buffer
            memcpy(dst, replace, replaceLen);
            dst += replaceLen;
            src += searchLen;
        } else {
            *dst++ = *src++;
        }
    }
    *dst = '\0';

    return result;
}

bool StringUtils::startsWith(const std::string& str, const std::string& prefix) {
    if (prefix.size() > str.size()) return false;
    return str.compare(0, prefix.size(), prefix) == 0;
}

bool StringUtils::endsWith(const std::string& str, const std::string& suffix) {
    if (suffix.size() > str.size()) return false;
    return str.compare(str.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// CWE-134 (Format String): The message parameter, which may contain
// user-controlled content from log files, is passed directly to printf
// as the format string. An attacker can embed format specifiers like
// %s, %x, %n in log messages to read/write memory.
void StringUtils::debugLog(const char* message) {
#ifndef NDEBUG
    fprintf(stderr, "[DEBUG] ");
    // BUG: User-controlled string used directly as printf format string.
    // Should be: printf("%s", message);
    printf(message);
    printf("\n");
#else
    (void)message;
#endif
}

std::string StringUtils::format(const char* fmt, ...) {
    char buffer[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);
    return std::string(buffer);
}

} // namespace loganalyzer
