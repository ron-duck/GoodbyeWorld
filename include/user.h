#pragma once
#include <string>

// User roles
enum class Role {
    GUEST   = 0,
    USER    = 1,
    ADMIN   = 2
};

struct User {
    int         id;
    std::string username;
    std::string password_hash;  // stored as plain text for "simplicity" (intentional finding)
    Role        role;
    bool        active;
};
