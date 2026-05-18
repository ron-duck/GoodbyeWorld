# GoodbyeWorld — Black Duck Signal Demo Project

A deliberately vulnerable C++ user-record management service, designed to showcase
Black Duck Signal's ability to detect both classic SAST findings **and** logic-level
vulnerabilities that rules-based tools cannot find.

---

## Project Structure

```
GoodbyeWorld/
├── CMakeLists.txt
├── include/
│   ├── user.h          # User and Role types
│   ├── session.h       # Session management
│   ├── userstore.h     # In-memory user/record store
│   └── api_handler.h   # API endpoint handlers (all vulns live here)
└── src/
    ├── main.cpp        # Demo driver — shows exploits in action
    ├── session.cpp
    ├── userstore.cpp
    └── api_handler.cpp # Core vulnerability implementations
```

---

## Build & Run

```bash
mkdir build && cd build
cmake ..
make
./goodbye_world
```

---

## Vulnerability Inventory

### Classic Findings *(rules-based SAST can detect these)*

| # | Location | Vulnerability | Why it's classic |
|---|----------|---------------|-----------------|
| 1 | `api_handler.cpp: logDiagnostic()` | Stack buffer overflow via `strcpy` | Dangerous API + unbounded copy |
| 2 | `api_handler.cpp: handleLogin()` | Format string bug via `printf` | User input as format string |
| 3 | `api_handler.cpp: handleAdminReport()` | Shell injection via `system()` | User input concatenated into shell command |

### Logic / Reasoning Findings *(require contextual analysis — Signal's differentiator)*

| # | Location | Vulnerability | Why rules-based SAST misses it |
|---|----------|---------------|-------------------------------|
| 4 | `api_handler.cpp: handleGetUser()` | **IDOR — user profile** | No dangerous API. Session validated but `caller->id` never compared to `requested_user_id`. Syntactically correct, logically broken. |
| 5 | `api_handler.cpp: handleGetRecord()` | **IDOR — private records** | Same: `record->owner_id` never checked against `caller->id`. Requires understanding of ownership semantics. |
| 6 | `api_handler.cpp: handleDeleteRecord()` | **Horizontal Privilege Escalation** | Authenticated ≠ authorized. No rule fires; Signal must reason that authentication without authorization on a destructive operation is a logic flaw. |
| 7 | `session.cpp: createSession()` | Predictable session token | Token = `username + timestamp`. Requires reasoning about entropy and predictability, not a banned API. |
| 8 | `userstore.cpp` | Plaintext password storage | Passwords stored as-is in the "database". A reasoning engine recognizes the field is compared directly without hashing. |

---

## Demo Talking Points

**"Why does this matter?"**
Findings 1–3 are the table stakes of AppSec — every scanner on the market finds `strcpy`.
Findings 4–6 are the real risk: the IDOR chain lets Mallory read Alice's medical records
and delete Bob's financial data using nothing but a valid session token and sequential record IDs.
No memory corruption. No shell escape. Pure broken access control logic.

**"Why can't traditional SAST find 4–6?"**
Rules-based scanners match patterns: *dangerous function + user input = alert*.
The IDOR endpoints contain no dangerous functions. They call `store_.getRecord()` — a perfectly
ordinary method. The vulnerability is the *missing check*, not the *dangerous call*.
Signal has to understand that an authenticated context implies an identity, that the store
exposes records by arbitrary ID, and that nothing in the call chain compares the caller's
identity to the record's owner. That's reasoning, not pattern matching.
