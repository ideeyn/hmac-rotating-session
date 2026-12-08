// Sanitized standalone reference: payload-less HMAC-SHA256 session & timed token engine
// Supports constant-time verification (FixedTimeEquals) and gradual multi-key rotation.

using System.Security.Cryptography;
using System.Text;

namespace security.shared.services;

public static class Signature_HMAC
{
    private const int HMAC_LENGTH = 64;        // SHA-256 hex length
    private const int EXPIRY_LENGTH = 10;      // Unix timestamp in seconds (valid until Nov 2286)
    private const int SESSION_LENGTH_MIN = 32; // e.g. 32-hex GUID or prefixed 'session-<32hex>' (40 chars)
    private const int SESSION_LENGTH_MAX = 45;

    // Stored as (ActiveFrom, Secret) pairs instead of fragile array-index ordering.
    // Example (from persistent config/env, never hardcoded in prod):
    //   [ (new DateTime(2026, 12, 1), "<secret_dec>"), (new DateTime(2026, 11, 1), "<secret_nov>") ]
    // Newest ActiveFrom signs new tokens; older entries remain valid during grace window.
    // Removing an old pair immediately invalidates all un-refreshed tokens signed with it.
    private static IReadOnlyList<(DateTime ActiveFrom, string Secret)> SigningKeys => Secrets.MiddlewareKeys;

    private static bool is_equal_single(this string callerSig, string expectedSig)
    {
        if (callerSig.Length != expectedSig.Length) return false;
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(expectedSig.ToLowerInvariant()),
            Encoding.UTF8.GetBytes(callerSig.ToLowerInvariant())
        );
    }

    // Check every key without short-circuiting so key-list position isn't timing-observable (edge case. anyway, latency could already be a problem for observers)
    private static bool is_equal_oneOf(this string callerSig, List<string> expectedSigList)
    {
        bool matched = false;
        foreach (string expected in expectedSigList)
            matched |= callerSig.is_equal_single(expected);
        return matched;
    }

    private static bool is_expired(this string expiryString)
        => !long.TryParse(expiryString, out var expiry)
            || DateTimeOffset.FromUnixTimeSeconds(expiry) < DateTimeOffset.UtcNow;

    private static string compute_HMAC(string secret, string data)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        return Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(data))).ToLowerInvariant();
    }

    private static string generate_HMAC_latest(string data)
        => compute_HMAC(SigningKeys.OrderByDescending(k => k.ActiveFrom).First().Secret, data);

    private static List<string> generate_HMAC_history(string data)
        => [.. SigningKeys.Select(k => compute_HMAC(k.Secret, data))];

    // --- Long-lived session tokens: [ session | hmac(session) ] ---

    public static string generate_token(string session)
        => $"{session}{generate_HMAC_latest(session)}";

    public static string extract_token(string token)
    {
        if (string.IsNullOrWhiteSpace(token)) return "";
        if (token.Contains(' ')) token = token.Split(' ').Last();

        int minLen = HMAC_LENGTH + SESSION_LENGTH_MIN;
        int maxLen = HMAC_LENGTH + SESSION_LENGTH_MAX;
        if (token.Length < minLen || token.Length > maxLen) return "";

        string sig = token[^HMAC_LENGTH..];
        string session = token[..^HMAC_LENGTH];

        return sig.is_equal_oneOf(generate_HMAC_history(session)) ? session : "";
    }

    // Re-signs an active token with the latest ActiveFrom key. If result == caller's token, DTO strips it (no UI update needed).
    public static string refresh_token(string token)
    {
        string session = extract_token(token);
        return string.IsNullOrEmpty(session) ? "" : generate_token(session);
    }

    // --- Short-lived timed tokens: [ expiry | session | hmac(session:expiry) ] ---

    public static string generate_timed_token(string session, TimeSpan validFor)
    {
        string expiry = DateTimeOffset.UtcNow.Add(validFor).ToUnixTimeSeconds().ToString();
        return $"{expiry}{session}{generate_HMAC_latest($"{session}:{expiry}")}";
    }

    public static string extract_timed_token(string tokenTimed)
    {
        if (string.IsNullOrWhiteSpace(tokenTimed)) return "";
        if (tokenTimed.Contains(' ')) tokenTimed = tokenTimed.Split(' ').Last();

        int minLen = HMAC_LENGTH + SESSION_LENGTH_MIN + EXPIRY_LENGTH;
        int maxLen = HMAC_LENGTH + SESSION_LENGTH_MAX + EXPIRY_LENGTH;
        if (tokenTimed.Length < minLen || tokenTimed.Length > maxLen) return "";

        string expiry = tokenTimed[..EXPIRY_LENGTH];
        string session = tokenTimed[EXPIRY_LENGTH..^HMAC_LENGTH];
        string sig = tokenTimed[^HMAC_LENGTH..];

        if (!sig.is_equal_oneOf(generate_HMAC_history($"{session}:{expiry}"))) return "";
        if (expiry.is_expired()) return "";

        return session;
    }
}
