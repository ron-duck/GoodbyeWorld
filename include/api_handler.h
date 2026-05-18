#pragma once
#include <string>
#include "session.h"
#include "userstore.h"

// Simulates HTTP-style API request handling.
// Each handler receives a session token (from request header) and
// request parameters (from query string / body).
class ApiHandler {
public:
    ApiHandler(SessionManager& sessions, UserStore& store);

    // GET /api/user?id=<id>
    // Fetches a user profile by ID.
    // VULNERABILITY: IDOR — no check that the requesting user owns or is allowed to see this profile.
    std::string handleGetUser(const std::string& token, int requested_user_id);

    // GET /api/record?id=<id>
    // Fetches a private user record by record ID.
    // VULNERABILITY: IDOR — record_id taken directly from input, ownership never validated.
    std::string handleGetRecord(const std::string& token, int record_id);

    // DELETE /api/record?id=<id>
    // Deletes a record.
    // VULNERABILITY: Horizontal privilege escalation — session is authenticated but
    //               the authenticated user's ID is never compared to the record's owner_id.
    std::string handleDeleteRecord(const std::string& token, int record_id);

    // POST /api/admin/report?username=<name>
    // Generates a system report for a given username.
    // VULNERABILITY: shell injection via system() with user-supplied input.
    std::string handleAdminReport(const std::string& token, const std::string& username);

    // POST /api/login
    // VULNERABILITY: format string bug in logging path.
    std::string handleLogin(const std::string& username, const std::string& password);

    // Internal diagnostic — unsafe buffer copy
    // VULNERABILITY: classic stack buffer overflow via strcpy.
    void logDiagnostic(const char* message);

private:
    SessionManager& sessions_;
    UserStore&      store_;
};
