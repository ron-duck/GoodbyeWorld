#pragma once
#include <string>
#include <unordered_map>
#include "user.h"

// Manages active user sessions keyed by session token
class SessionManager {
public:
    // Create a session for the given user; returns session token
    std::string createSession(const User& user);

    // Returns pointer to User if token is valid, nullptr otherwise
    const User* getSessionUser(const std::string& token) const;

    // Invalidate a session
    void destroySession(const std::string& token);

private:
    std::unordered_map<std::string, User> sessions_;
};
