#pragma once

#include <string>
#include <vector>
#include <cstdint>

namespace netchat {

// User profile stored in the database
struct UserProfile {
    std::string username;
    char* bio;          // Heap-allocated bio buffer
    uint32_t join_time;
    bool is_banned;
};

class UserDB {
public:
    UserDB();
    ~UserDB();

    // Register a new user and store their profile
    bool register_user(const std::string& username);

    // Set the bio for an existing user
    bool set_user_bio(const std::string& username, const char* bio_text);

    // Find a user by their username
    UserProfile* find_user(const std::string& username);

    // Get a user by index (for iteration or admin listing)
    UserProfile* get_user_by_index(int index);

    // Remove a user from the database
    bool remove_user(const std::string& username);

    // Ban a user by username
    bool ban_user(const std::string& username);

    // Get total number of registered users
    size_t get_user_count() const { return users_.size(); }

    // Check if a username is already taken
    bool username_exists(const std::string& username) const;

private:
    std::vector<UserProfile> users_;

    // Fixed allocation size for bio buffers
    static const int BIO_BUFFER_SIZE = 64;
};

} // namespace netchat
