# XTRIO MOVIES — Security Specification (Payload-First TDD)

## 1. Data Invariants
1. A non-admin user can never self-assign `role: "admin"`, `membership: "premium"`, or create documents in `/admins/{uid}` or `/subscriptions/{subscriptionId}`.
2. A non-admin user can never read another user's `/users/{otherUid}` PII document, `/watchHistory`, `/favorites`, or `/subscriptions`.
3. Every `episode` created in `/episodes/{episodeId}` must reference an existing parent `/series/{seriesId}`.
4. Every `streamingSource` is inaccessible to unauthenticated users and inaccessible to suspended users or `free` users when `membershipRequired == "premium"`.
5. Public `settings/homepage` is readable without secrets, while `settings/apiConfig` is readable and writable strictly by verified admins (`isAdmin()`) and never stores API keys.
6. All `createdAt` and `updatedAt` timestamps must equal `request.time`; `uid` and `createdAt` are immutable after creation.
7. All document IDs must satisfy `^[a-zA-Z0-9_-]+$` and length `<= 128`, and all strings/arrays have explicit `.size()` bounds.

## 2. Adversarial "Dirty Dozen" Payloads (Must Return PERMISSION_DENIED)
1. **Self-Privilege Escalation on Signup**: `POST /users/{uid}` with `{ role: "admin", membership: "free" }`.
2. **Self-Granted Premium on Signup**: `POST /users/{uid}` with `{ role: "user", membership: "premium" }`.
3. **Shadow Field Injection on User Update**: `PATCH /users/{uid}` with `{ displayName: "Hacker", isAdmin: true }`.
4. **Profile Membership Tampering**: `PATCH /users/{uid}` with `{ membership: "premium" }`.
5. **Unverified Admin Email Spoof**: Request with `request.auth.token.email == "xtriomazibuko@gmail.com"` and `email_verified == false` attempting `POST /movies/m1`.
6. **Cross-User PII Read**: Authenticated User A reading `GET /users/{userB}`.
7. **Blanket User Directory Scrape**: Non-admin user running `LIST /users`.
8. **Orphaned Episode Creation**: Admin creating `/episodes/ep1` referencing a nonexistent `seriesId: "missing-series"`.
9. **Free User Premium Stream Read**: Authenticated `free` user reading `GET /streamingSources/{premiumSourceId}`.
10. **Non-Admin Streaming Source Enumeration**: Non-admin user running `LIST /streamingSources`.
11. **Timestamp Forgery**: User creating `/watchHistory/wh1` with a backdated client timestamp `createdAt != request.time`.
12. **Resource Poisoning / Giant String**: Admin or user submitting a `title` > 200 chars or `genres` list > 10 items.
