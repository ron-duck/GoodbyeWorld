#include "api_handler.h"
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <sstream>
#include <iostream>

ApiHandler::ApiHandler(SessionManager& sessions, UserStore& store)
    : sessions_(sessions), store_(store) {}

// ---------------------------------------------------------------------------
// GET /api/user?id=<requested_user_id>
//
// VULNERABILITY: Insecure Direct Object Reference (IDOR)
//
// The session token is validated — we know *who* is asking.
// But the handler returns whatever user ID is in the request without
// checking whether the caller is that user or has admin rights.
//
// A rules-based SAST tool sees: token lookup, store lookup, return response.
// Nothing looks syntactically wrong. No dangerous API called.
// Signal must reason: "the authenticated user's ID is never compared to
// requested_user_id before the record is returned" — a logic flaw.
// ---------------------------------------------------------------------------
std::string ApiHandler::handleGetUser(const std::string& token, int requested_user_id) {
    const User* caller = sessions_.getSessionUser(token);
    if (!caller) return R"({"error":"Unauthorized"})";

    // BUG: should check  caller->id == requested_user_id || caller->role == Role::ADMIN
    // but we don't — any authenticated user can read any other user's profile.
    auto target = store_.findUserById(requested_user_id);
    if (!target) return R"({"error":"User not found"})";

    std::ostringstream oss;
    oss << R"({"id":)" << target->id
        << R"(,"username":")" << target->username << "\""
        << R"(,"password":")"  << target->password_hash << "\""  // also leaks password
        << "}";
    return oss.str();
}

// ---------------------------------------------------------------------------
// GET /api/record?id=<record_id>
//
// VULNERABILITY: IDOR on private user records
//
// Same pattern: session validated, but record_id is used directly without
// checking record.owner_id == caller->id.
// Mallory (user 4) can enumerate record IDs and read Alice's medical history.
//
// No dangerous function call. No buffer operation. Pure access-control logic
// missing — exactly the class of finding that requires reasoning, not rules.
// ---------------------------------------------------------------------------
std::string ApiHandler::handleGetRecord(const std::string& token, int record_id) {
    const User* caller = sessions_.getSessionUser(token);
    if (!caller) return R"({"error":"Unauthorized"})";

    auto record = store_.getRecord(record_id);
    if (!record) return R"({"error":"Record not found"})";

    // BUG: missing ownership check:
    //   if (record->owner_id != caller->id && caller->role != Role::ADMIN)
    //       return R"({"error":"Forbidden"})";

    std::ostringstream oss;
    oss << R"({"record_id":)"  << record->record_id
        << R"(,"owner_id":)"   << record->owner_id
        << R"(,"content":")"   << record->content << "\""
        << R"(,"sensitive":)"  << (record->sensitive ? "true" : "false")
        << "}";
    return oss.str();
}

// ---------------------------------------------------------------------------
// DELETE /api/record?id=<record_id>
//
// VULNERABILITY: Horizontal Privilege Escalation
//
// The caller is authenticated (we know who they are), but their identity is
// never compared to the record's owner before deletion is performed.
// Mallory can delete Bob's records simply by knowing (or guessing) the record ID.
//
// The role check for ADMIN is also absent — a guest-level user in a future
// extension could delete any record if they obtain a valid session token.
//
// Again: syntactically fine, logically broken. Rules-based SAST won't catch it.
// ---------------------------------------------------------------------------
std::string ApiHandler::handleDeleteRecord(const std::string& token, int record_id) {
    const User* caller = sessions_.getSessionUser(token);
    if (!caller) return R"({"error":"Unauthorized"})";

    auto record = store_.getRecord(record_id);
    if (!record) return R"({"error":"Record not found"})";

    // BUG: should verify caller->id == record->owner_id || caller->role == Role::ADMIN
    // before allowing deletion. We authenticate but never authorize.

    bool deleted = store_.deleteRecord(record_id);
    return deleted ? R"({"status":"deleted"})" : R"({"error":"Delete failed"})";
}

// ---------------------------------------------------------------------------
// POST /api/admin/report?username=<username>
//
// VULNERABILITY: Shell Injection via system()
//
// The username parameter arrives from user input and is interpolated directly
// into a shell command string. An attacker supplies:
//   username = "alice; rm -rf /important_data; echo "
// and the shell executes all three commands.
//
// This one rules-based SAST CAN detect (system() with user input),
// but it's a good "classic" anchor finding for the demo.
// ---------------------------------------------------------------------------
std::string ApiHandler::handleAdminReport(const std::string& token, const std::string& username) {
    const User* caller = sessions_.getSessionUser(token);
    if (!caller) return R"({"error":"Unauthorized"})";

    // BUG 1: role check is present but trivially bypassed via the IDOR above
    //        (attacker can read carol's token from the user endpoint and use it).
    // BUG 2: username is not sanitized before shell expansion.
    std::string cmd = "generate_report.sh " + username + " >> /var/log/reports.log";
    std::cout << "[admin] Running: " << cmd << std::endl;
    system(cmd.c_str());  // VULNERABILITY: shell injection

    return R"({"status":"report queued"})";
}

// ---------------------------------------------------------------------------
// POST /api/login
//
// VULNERABILITY: Format String Bug in logging path
//
// The username is passed as the format string argument to printf.
// If a user submits "%s%s%s%n" as their username, this can crash the process
// or be exploited for arbitrary read/write.
// ---------------------------------------------------------------------------
std::string ApiHandler::handleLogin(const std::string& username, const std::string& password) {
    auto user = store_.findUserByUsername(username);

    // VULNERABILITY: username used directly as printf format string
    printf(("[login attempt] " + username + "\n").c_str());

    if (!user || user->password_hash != password) {
        return R"({"error":"Invalid credentials"})";
    }

    std::string token = sessions_.createSession(*user);
    return R"({"token":")" + token + "\"}";
}

// ---------------------------------------------------------------------------
// logDiagnostic
//
// VULNERABILITY: Stack Buffer Overflow via strcpy
//
// A fixed 64-byte buffer receives an unbounded copy from the caller.
// No length check. An attacker controlling `message` can overwrite the
// return address and redirect execution.
//
// Classic finding — rules-based SAST detects strcpy easily.
// Included as a deliberate "easy" anchor so the demo shows Signal catching
// both the obvious and the subtle.
// ---------------------------------------------------------------------------
void ApiHandler::logDiagnostic(const char* message) {
    char buf[64];
    strcpy(buf, message);  // VULNERABILITY: unbounded copy — stack buffer overflow
    std::cout << "[diag] " << buf << std::endl;
}
