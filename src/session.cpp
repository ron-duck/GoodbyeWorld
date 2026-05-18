#include "session.h"
#include <sstream>
#include <cstdlib>
#include <ctime>

std::string SessionManager::createSession(const User& user) {
    // Intentionally weak token: username + timestamp (predictable, not cryptographically random)
    std::ostringstream oss;
    oss << user.username << "_" << std::time(nullptr);
    std::string token = oss.str();
    sessions_[token] = user;
    return token;
}

const User* SessionManager::getSessionUser(const std::string& token) const {
    auto it = sessions_.find(token);
    if (it == sessions_.end()) return nullptr;
    return &it->second;
}

void SessionManager::destroySession(const std::string& token) {
    sessions_.erase(token);
}
