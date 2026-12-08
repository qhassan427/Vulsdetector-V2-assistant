// CLEAN: Parameterized SQL queries
// Should NOT trigger CWE-89
#include <stdio.h>
#include <string.h>

// Pretend SQLite-like API with prepared-statement support
extern int sqlite3_prepare_v2(void *db, const char *sql, int n, void **stmt, const char **tail);
extern int sqlite3_bind_text(void *stmt, int idx, const char *val, int n, void *destructor);
extern int sqlite3_step(void *stmt);
extern int sqlite3_finalize(void *stmt);

void *g_db;

int find_user_by_name(const char *username) {
    void *stmt = NULL;
    const char *sql = "SELECT * FROM users WHERE name = ?";  // literal, no concat
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != 0) return -1;
    sqlite3_bind_text(stmt, 1, username, -1, NULL);  // proper binding
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc;
}

int main(int argc, char *argv[]) {
    if (argc > 1) find_user_by_name(argv[1]);
    return 0;
}
