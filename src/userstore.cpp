#include "userstore.h"
#include <algorithm>

UserStore::UserStore() {
    // Seed users — passwords stored in plaintext (intentional finding)
    users_ = {
        { 1, "alice",   "hunter2",    Role::USER,  true  },
        { 2, "bob",     "password123",Role::USER,  true  },
        { 3, "carol",   "letmein",    Role::ADMIN, true  },
        { 4, "mallory", "evil1337",   Role::USER,  true  },
    };

    // Seed records — each owned by a specific user
    records_ = {
        { 101, 1, "Alice's medical history",      true  },
        { 102, 1, "Alice's home address",         true  },
        { 103, 2, "Bob's financial summary",      true  },
        { 104, 2, "Bob's private notes",          false },
        { 105, 3, "Carol's admin audit log",      true  },
        { 106, 4, "Mallory's public profile bio", false },
    };
}

std::optional<User> UserStore::findUserById(int id) const {
    for (const auto& u : users_)
        if (u.id == id) return u;
    return std::nullopt;
}

std::optional<User> UserStore::findUserByUsername(const std::string& username) const {
    for (const auto& u : users_)
        if (u.username == username) return u;
    return std::nullopt;
}

// Fetches record purely by record_id — no ownership enforcement.
// The caller (ApiHandler) is expected to enforce access control, but doesn't.
std::optional<UserRecord> UserStore::getRecord(int record_id) const {
    for (const auto& r : records_)
        if (r.record_id == record_id) return r;
    return std::nullopt;
}

bool UserStore::deleteRecord(int record_id) {
    auto it = std::remove_if(records_.begin(), records_.end(),
        [record_id](const UserRecord& r){ return r.record_id == record_id; });
    if (it == records_.end()) return false;
    records_.erase(it, records_.end());
    return true;
}

std::vector<UserRecord> UserStore::getRecordsForOwner(int owner_id) const {
    std::vector<UserRecord> result;
    for (const auto& r : records_)
        if (r.owner_id == owner_id) result.push_back(r);
    return result;
}
