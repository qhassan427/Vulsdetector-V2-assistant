/**
 * UserDB implementation - In-memory user profile database.
 *
 * VULNERABILITY (CWE-122): Heap Buffer Overflow
 * When setting a user's bio, a fixed-size buffer (64 bytes) is allocated on
 * the heap, but the full user-supplied bio string is copied using strcpy()
 * without truncation. Bios longer than 64 bytes overflow into adjacent heap
 * memory, corrupting heap metadata or other allocations.
 *
 * VULNERABILITY (CWE-125): Out-of-Bounds Read
 * The get_user_by_index() method uses the caller-supplied index directly to
 * access the users_ vector without verifying it is within bounds. A negative
 * or too-large index causes an out-of-bounds read.
 */

#include "user_db.h"

#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <algorithm>

namespace netchat {

UserDB::UserDB() {
}

UserDB::~UserDB() {
    // Free all bio buffers
    for (auto& user : users_) {
        if (user.bio) {
            free(user.bio);
            user.bio = nullptr;
        }
    }
}

bool UserDB::register_user(const std::string& username) {
    if (username_exists(username)) {
        fprintf(stderr, "[userdb] Username '%s' already exists.\n",
                username.c_str());
        return false;
    }

    UserProfile profile;
    profile.username = username;
    profile.bio = nullptr;
    profile.join_time = static_cast<uint32_t>(time(nullptr));
    profile.is_banned = false;

    users_.push_back(profile);
    printf("[userdb] Registered user: %s\n", username.c_str());
    return true;
}

bool UserDB::set_user_bio(const std::string& username, const char* bio_text) {
    UserProfile* user = find_user(username);
    if (!user) {
        fprintf(stderr, "[userdb] Cannot set bio: user '%s' not found.\n",
                username.c_str());
        return false;
    }

    // Free existing bio if present
    if (user->bio) {
        free(user->bio);
    }

    // VULNERABILITY (CWE-122): Heap Buffer Overflow
    // A fixed-size buffer of BIO_BUFFER_SIZE (64) bytes is allocated, but the
    // full bio_text is copied into it using strcpy() regardless of actual length.
    // If a user sends a bio longer than 64 bytes, the copy overflows past the
    // allocated region, corrupting adjacent heap objects or heap metadata.
    user->bio = static_cast<char*>(malloc(BIO_BUFFER_SIZE));
    if (!user->bio) {
        fprintf(stderr, "[userdb] Failed to allocate bio buffer.\n");
        return false;
    }

    // Dangerous: no length check, copies full bio_text into 64-byte buffer
    strcpy(user->bio, bio_text);

    printf("[userdb] Updated bio for '%s': %s\n", username.c_str(), user->bio);
    return true;
}

UserProfile* UserDB::find_user(const std::string& username) {
    for (auto& user : users_) {
        if (user.username == username) {
            return &user;
        }
    }
    return nullptr;
}

UserProfile* UserDB::get_user_by_index(int index) {
    // VULNERABILITY (CWE-125): Out-of-Bounds Read
    // The index is used directly to access the users_ vector via operator[]
    // without any bounds checking. If index < 0 or index >= users_.size(),
    // this reads memory outside the vector's internal buffer, potentially
    // leaking sensitive data or causing a crash.
    return &users_[index];
}

bool UserDB::remove_user(const std::string& username) {
    auto it = std::find_if(users_.begin(), users_.end(),
        [&username](const UserProfile& u) {
            return u.username == username;
        });

    if (it == users_.end()) {
        fprintf(stderr, "[userdb] Cannot remove: user '%s' not found.\n",
                username.c_str());
        return false;
    }

    // Free bio buffer before erasing
    if (it->bio) {
        free(it->bio);
        it->bio = nullptr;
    }

    users_.erase(it);
    printf("[userdb] Removed user: %s\n", username.c_str());
    return true;
}

bool UserDB::ban_user(const std::string& username) {
    UserProfile* user = find_user(username);
    if (!user) {
        fprintf(stderr, "[userdb] Cannot ban: user '%s' not found.\n",
                username.c_str());
        return false;
    }

    user->is_banned = true;
    printf("[userdb] Banned user: %s\n", username.c_str());
    return true;
}

bool UserDB::username_exists(const std::string& username) const {
    return std::any_of(users_.begin(), users_.end(),
        [&username](const UserProfile& u) {
            return u.username == username;
        });
}

} // namespace netchat
