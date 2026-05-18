#include <iostream>
#include <ctime>
#include "session.h"
#include "userstore.h"
#include "api_handler.h"

// ---------------------------------------------------------------------------
// GoodbyeWorld — Black Duck Signal Demo Application
//
// This simulates a minimal user-record management service.
// It intentionally contains a mix of vulnerability classes:
//
//   CLASSIC (rules-based SAST can find these):
//     1. Stack buffer overflow via strcpy          [api_handler.cpp: logDiagnostic]
//     2. Format string bug via printf              [api_handler.cpp: handleLogin]
//     3. Shell injection via system()              [api_handler.cpp: handleAdminReport]
//
//   LOGIC/REASONING (require contextual analysis — Signal's differentiator):
//     4. IDOR on user profile endpoint             [api_handler.cpp: handleGetUser]
//     5. IDOR on private record endpoint           [api_handler.cpp: handleGetRecord]
//     6. Horizontal privilege escalation on delete [api_handler.cpp: handleDeleteRecord]
//     7. Predictable session token generation      [session.cpp: createSession]
//     8. Plaintext password storage                [userstore.cpp: seed data]
// ---------------------------------------------------------------------------

int main() {
    UserStore      store;
    SessionManager sessions;
    ApiHandler     api(sessions, store);

    std::cout << "=== GoodbyeWorld Service Starting ===\n\n";

    // --- Legitimate login: Alice authenticates normally ---
    std::cout << "-- Alice logs in --\n";
    std::string aliceResp = api.handleLogin("alice", "hunter2");
    std::cout << "Login response: " << aliceResp << "\n\n";

    // Extract token (in a real app this comes from JSON parse; we simulate it)
    // Token format: "alice_<timestamp>"
    std::string aliceToken = "alice_" + std::to_string(std::time(nullptr));

    // Re-create session so we have a valid token to work with in demo
    auto aliceUser = store.findUserByUsername("alice");
    aliceToken = sessions.createSession(*aliceUser);

    // --- Alice reads her own record (legitimate) ---
    std::cout << "-- Alice reads her own record (record 101) --\n";
    std::cout << api.handleGetRecord(aliceToken, 101) << "\n\n";

    // --- Mallory logs in ---
    std::cout << "-- Mallory logs in --\n";
    std::string malloryResp = api.handleLogin("mallory", "evil1337");
    std::cout << "Login response: " << malloryResp << "\n\n";

    auto malloryUser = store.findUserByUsername("mallory");
    std::string malloryToken = sessions.createSession(*malloryUser);

    // --- EXPLOIT 1: IDOR — Mallory reads Alice's user profile ---
    std::cout << "-- [EXPLOIT] Mallory reads Alice's profile (user id=1) via IDOR --\n";
    std::cout << api.handleGetUser(malloryToken, 1) << "\n\n";

    // --- EXPLOIT 2: IDOR — Mallory reads Alice's medical record ---
    std::cout << "-- [EXPLOIT] Mallory reads Alice's medical record (record id=101) via IDOR --\n";
    std::cout << api.handleGetRecord(malloryToken, 101) << "\n\n";

    // --- EXPLOIT 3: Horizontal Privilege Escalation — Mallory deletes Bob's record ---
    std::cout << "-- [EXPLOIT] Mallory deletes Bob's record (record id=103) — no ownership check --\n";
    std::cout << api.handleDeleteRecord(malloryToken, 103) << "\n\n";

    // Confirm it's gone
    std::cout << "-- Bob tries to read his deleted record --\n";
    auto bobUser = store.findUserByUsername("bob");
    std::string bobToken = sessions.createSession(*bobUser);
    std::cout << api.handleGetRecord(bobToken, 103) << "\n\n";

    // --- EXPLOIT 4: Shell Injection via admin report endpoint ---
    std::cout << "-- [EXPLOIT] Shell injection via report endpoint --\n";
    // Mallory somehow got an admin session (via IDOR token leak + session prediction)
    auto carolUser = store.findUserByUsername("carol");
    std::string carolToken = sessions.createSession(*carolUser);
    api.handleAdminReport(carolToken, "alice; echo 'INJECTED' > /tmp/pwned.txt; echo ");

    // --- CLASSIC: Stack buffer overflow ---
    std::cout << "\n-- [CLASSIC] Stack buffer overflow in logDiagnostic --\n";
    // Safe call first
    api.logDiagnostic("Normal diagnostic message.");
    // Dangerous call — exceeds 64-byte buffer
    // (commented out to avoid actually crashing the demo process)
    // api.logDiagnostic("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");

    std::cout << "\n=== GoodbyeWorld Demo Complete ===\n";
    return 0;
}
