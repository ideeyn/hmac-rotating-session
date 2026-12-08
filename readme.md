# Payload-Less Rotating HMAC Session Token (.NET 8)

So, almost every backend tutorial defaults to `JWT` for authentication without asking *why*. In our `live 25k-user app`, we already validate sessions in SQL Server on every call (for instant per-device revocation and audit trails). Once you hit the DB anyway, JWT's main selling point (`stateless verification`) is gone -- leaving behind only extra complexity and potential payload-misuse footguns. So I skipped JWT libraries and built a tiny, payload-less **HMAC-SHA256** token engine with **gradual multi-key rotation**.

> This is just an architecture reference snapshot (not a runnable or maintained template). I will just focus on design decisions and security patterns. I stripped all identifiers and secrets on purpose.

---

## Why Not JWT?

I mean, JWT is never bad. It is one of the most popular industrial standards. but, it's also true that not all companies took it. If it fits your needs then use it. If you need something else, it's never a shame to use another concepts to do the job.

Anyway, a JWT is mainly 3 parts: `header.payload.signature`. It could be a liability in our setup:

- **Accidental blind trust of JWT payloads**: The payload is just base64 -- anyone can read or tamper it. That's why the `signature` exists, so you can verify the `payload` authenticity. But ironically, some developers (and maybe AI coding agents) often see a JWT, and "Voila! let's decode then use the payload to lock UI and queries!" **`without ever verifying the signature`** (which is true in our past codebase). So I think, if I kill the payload completely, that entire bug cluster becomes impossible at the first glance.
- **We are already stateful**: Because we need instant specific-session revocation (think this feature: "logout this `iPhone 16 Pro` device" in settings/devices) and per-session audit logs, every authenticated call already looks up `session_key` to the table/database. To this point, paying for JWT's header bloat and asymmetric crypto gives us zero stateless benefit.
- **No third-party service verification needed**: Asymmetric `RS256` (public/private key) only shines when any third-party service must verify a token *without* calling Auth API (could be offline-related capability, or really outside-parties, whatever). In our stack, everything already talks directly to the same API anyway.
- **Zero library bloat or supply-chain footguns**: `alg: none`, `RS256 -> HS256` algorithm confusion, and external NuGet blackbox (and possibly versioning headache) is never our issue anymore -- just ~90 lines of .NET's built-in `HMACSHA256` and `CryptographicOperations.FixedTimeEquals` you could read yourself and reason about, or your AI agents.

I'm not allergic to JWT. in smaller projects, I do use JWT anyway. I only consider to use this HMAC approach once the issues are something to consider.

---

## Token Format & Gradual Key Rotation

### 1. Two Token Shapes (Zero JSON Payload)

- **Long-lived session token**: `[ session_key | hmac_sha256(session_key, key) ]` simple
- **Short-lived timed token** *(e.g. password reset deeplink)*: `[ unix_expiry_10digits | session_key | hmac_sha256(session_key:expiry, key) ]` same simplicity, with time-limit addition.

So, I still use signature? what's the difference with JWT?

Yes, I need the signature so I can guard clause invalid/expired calls in API in microseconds, before it reached our database. The only difference is, we have no place to add payload, on purpose.

And then, how I do transactions without the payload? Simple, API will extract the session_key back. And using that session_key, I could just do joins and walk around the entire database.

### 2. Gradual Key Rotation Flow

```mermaid
flowchart LR
    subgraph API["API (Active Keys)"]
        K_NOV["Key: Nov"]
        K_DEC["Key: Dec (Latest)"]
    end

    T_OCT["Token (Oct)"]
    K_NOV --> T_NOV["Token (Nov)"]
    K_DEC --> T_DEC["Token (Dec)"]

    subgraph EP["Endpoint"]
        CHK["Token Check"]
        CHK --> B_OCT["Oct (Dropped)"]
        CHK --> B_NOV["Nov (Grace)"]
        CHK --> B_DEC["Dec (Latest)"]
        B_OCT --> INV["Token Invalid"]
        B_NOV --> VAL["Token Validated"]
        B_DEC --> VAL
    end

    T_OCT --> CHK
    T_NOV --> CHK
    T_DEC --> CHK

    INV --> FL["401 Force-Logout"]
    VAL --> REF["Issue Dec token (when token is outdated)"]
    VAL --> SAME["Do Nothing (token still new, just continue the transaction)"]
```

How rotation works in practice (using the `Oct / Nov / Dec` example above):
1. Store active secrets as `(active_from, secret)` pairs -- e.g. `(2026-12-01, secret_dec)` and `(2026-11-01, secret_nov)` -- instead of relying on fragile list indexing. The API always picks the latest `active_from` key for signing, while keeping `Nov` in the list as the grace key.
2. Active users sending `Nov` tokens still pass `extract_token()` because verification checks all active `(active_from, secret)` pairs using constant-time comparison (`Oct` was already removed, so `Oct` tokens fail immediately with `401`).
3. `refresh_token()` re-signs the same `session_key` with the latest key (`Dec`). If the refreshed token differs from the caller's token (`Nov` -> `Dec`), the API returns it so the app silently update it in cache/storage. if it's already on `Dec`, the DTO will just strips it and do nothing.
4. When major security break happened and some suspicious sessions seems to be stolen, and session-based termination is not enough to cover, we can just wipe the list and add completely brand new secret. With the risk of UX that logs all users out --just in case. 

### 3. I mentioned about realtime session revocation, how the multi-session was implemented?

This is actually a different topic, I covered it in my other repo. But long story's short, I have at least 2 tables, one table `users` where `user_uid` declared, and other is `user_session` where `session_id` declared, with one-to-many relation.

This way, I can show users their active sessions, and give them option to picky-revoke when they wanted to.

---

## Core Implementation

```csharp
// Constant-time compare prevents potential timing side-channel leaks
private static bool is_equal_single(this string callerSig, string expectedSig)
    => CryptographicOperations.FixedTimeEquals(
        Encoding.UTF8.GetBytes(expectedSig.ToLowerInvariant()),
        Encoding.UTF8.GetBytes(callerSig.ToLowerInvariant())
    );

public static string generate_token(string session)
    => $"{session}{compute_HMAC(Keys.OrderByDescending(k => k.ActiveFrom).First().Secret, session)}";

public static string extract_token(string token)
{
    if (token.Contains(' ')) token = token.Split(' ').Last();
    if (token.Length < HMAC_LENGTH + SESSION_MIN || token.Length > HMAC_LENGTH + SESSION_MAX)
        return "";

    string sig     = token[^HMAC_LENGTH..];
    string session = token[..^HMAC_LENGTH];

    bool valid = Keys.Any(k => sig.is_equal_single(compute_HMAC(k.Secret, session)));
    return valid ? session : "";
}
```

---

## Verification

- **Tamper & forgery rejection**: Flipping any single character in `session_key`, `expiry`, or `sig` fails `FixedTimeEquals` and returns `401` with zero DB queries.
- **Timed token expiry**: Expired reset tokens fail `is_expired()` in memory before touching SQL Server.
- **Gradual key rotation**: Adding `(Dec, secret_dec)` alongside `(Nov, secret_nov)` accepts existing `Nov` tokens and silently upgrades them to `Dec` via `refresh_token()`.
- **Global & single-device kill**: Dropping `Nov` invalidates all remaining `Nov` tokens immediately. While, revoking one row in `user_session` kicks out only that device (`401 FORCE_LOGOUT`).

---

## When You SHOULD Use JWT Instead (Tradeoffs)

- **Multi-service / decoupled microservices**: If Service, let's say `B`, `C`, and `D` must verify user identity *without* calling your Auth API or sharing a DB, asymmetric `RS256` JWT (verify with public key locally) is the right tool. Counter: this is not the case in mentioned project, so I used the HMAC approach instead.
- **Third-party / OIDC interoperability**: Later when we need to integrate with external partners or standard OAuth2/OIDC gateways, they will likely expect RFC 7519 JWTs. Until then, I don't think I need it in the mentioned project. But then if needed, I could also just have one single controller with JWT, while the rest stays using HMAC. So, options does exists. This won't lock us from changing to any other patterns or just do the mixing.
- **Secret file durability, and manual rotation**: Because key rotation relies on a secret pair list (`[(Dec, secret_dec), (Nov, secret_nov)]`), secrets must live in persistent config/env that should not get affected by container rebuild everytime I deploy the API. Because, once it got lost, means all users will have sudden logout at once. But, I think, this is still better than the automatic rotation, where server restart or container migration will just ruin the history. This one still have a physical history that could survive server migration, as long as we have the backup. The tradeoff of manual rotation is, if somewhat everyone get lazy, then the secret will never rotate. One of solution is to run CronJob in server that add the list and remove old list every certain amount of time, and do the rebuild midnight (or just wait till the next deployment).
- **No self-contained claims**: If FE needs user role or profile flags, it calls a dedicated endpoint (like `/splash` or `/profile`) instead of decoding the token, cost more API calls. But, in my opinion this is even better. So any changes will shows directly instead of waiting next token rotation (which could be a disaster to wait that long). If the API call becomes too expensive, we can just add caching and debouncer (while still allowing pull to refresh), so any refresh happened in the interval just ignored and use the cache instead.

---

## Repository Layout

- [net8/](net8/) -- Sanitized standalone `Signature_HMAC` class and controller usage snippet.
- [assets/](assets/) -- Optional diagrams.
