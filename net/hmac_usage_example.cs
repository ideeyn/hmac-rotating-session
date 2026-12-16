// Minimal usage snippet: reject forged tokens in memory before SQL Server,
// and silently upgrade active tokens during key rotation.

using Microsoft.AspNetCore.Mvc;
using security.shared.services;

namespace security.features.splash;

[ApiController]
[Route("splash")]
public sealed class SplashController : ControllerBase
{
    [HttpGet]
    public async Task<ActionResult<splash_DTO>> get(CancellationToken ct)
    {
        string rawHeader = Request.Headers.Authorization.ToString();

        // 1) Fast in-memory HMAC check -- forged/malformed tokens never touch SQL Server
        string session = Signature_HMAC.extract_token(rawHeader);
        if (string.IsNullOrEmpty(session)) return Unauthorized();

        // 2) Stateful DB lookup in user_session (handles single-device revocation)
        splash_model model = await splash_query.get(session, ct);
        if (model.is_force_logout) return Unauthorized();

        // 3) Silent key-rotation upgrade: re-sign already-verified session with latest key;
        //    only return new_token if it differs from the caller's token (signed with an older grace key)
        string latest = Signature_HMAC.generate_token(session);
        string? upgradedToken = latest == rawHeader.Split(' ').Last() ? null : latest;

        return Ok(splash_DTO.from_model(model, upgradedToken));
    }
}
