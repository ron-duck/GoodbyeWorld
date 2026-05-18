#pragma once
#include <string>
#include <vector>
#include <optional>
#include "user.h"

struct UserRecord {
    int         record_id;
    int         owner_id;       // The user ID this record belongs to
    std::string content;
    bool        sensitive;
};

class UserStore {
public:
    UserStore();

    // Look up a user by ID
    std::optional<User> findUserById(int id) const;

    // Look up a user by username
    std::optional<User> findUserByUsername(const std::string& username) const;

    // Fetch a record by record_id — NOTE: no ownership check performed here
    std::optional<UserRecord> getRecord(int record_id) const;

    // Delete a record by record_id — NOTE: no ownership check performed here
    bool deleteRecord(int record_id);

    // Get all records belonging to a specific owner
    std::vector<UserRecord> getRecordsForOwner(int owner_id) const;

    const std::vector<User>&       users()   const { return users_; }
    const std::vector<UserRecord>& records() const { return records_; }

private:
    std::vector<User>       users_;
    std::vector<UserRecord> records_;
};
