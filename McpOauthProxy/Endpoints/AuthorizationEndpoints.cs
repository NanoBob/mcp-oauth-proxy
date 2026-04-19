using System.Security.Claims;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http.Extensions;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;

namespace McpOauthProxy.Endpoints;

public static class AuthorizationEndpoints
{
    public static IEndpointRouteBuilder MapAuthorizationEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/connect/authorize", (Delegate)HandleAuthorize);
        endpoints.MapPost("/connect/authorize", (Delegate)HandleAuthorize);
        endpoints.MapPost("/connect/token", (Delegate)HandleToken);
        return endpoints;
    }

    /// <summary>
    /// Authorize endpoint. On first visit the user is challenged against Entra; the OIDC
    /// handler redirects straight back to this same URL after login so all original OAuth
    /// parameters (PKCE, state, redirect_uri …) are preserved. On the second visit the
    /// cookie is present and we produce the OpenIddict authorization code.
    /// </summary>
    private static async Task<IResult> HandleAuthorize(HttpContext context)
    {
        // Check whether the user already authenticated with Entra (cookie set by OIDC handler).
        var authResult = await context.AuthenticateAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        if (!authResult.Succeeded || authResult.Principal is null)
        {
            // Not signed in — redirect the user to Entra and come straight back to this
            // exact authorize URL (all query parameters preserved).
            return Results.Challenge(
                new AuthenticationProperties { RedirectUri = context.Request.GetEncodedUrl() },
                [OpenIdConnectDefaults.AuthenticationScheme]);
        }

        // Validate that OpenIddict has prepared a proper authorize request.
        var oidcRequest = context.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");

        var entraIdentity = authResult.Principal.Identity as ClaimsIdentity
            ?? throw new InvalidOperationException("Missing claims identity from Entra cookie.");

        var identity = BuildProxyIdentity(entraIdentity, context.Request.QueryString.Value ?? string.Empty);

        return Results.SignIn(new ClaimsPrincipal(identity),
            authenticationScheme: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private static ClaimsIdentity BuildProxyIdentity(ClaimsIdentity entraIdentity, string queryString)
    {
        var identity = new ClaimsIdentity(
            authenticationType: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
            nameType: ClaimTypes.Name,
            roleType: ClaimTypes.Role);

        var sub = entraIdentity.FindFirst("sub")?.Value
               ?? entraIdentity.FindFirst(ClaimTypes.NameIdentifier)?.Value
               ?? Guid.NewGuid().ToString();
        identity.AddClaim(new Claim(OpenIddictConstants.Claims.Subject, sub));

        var name = entraIdentity.FindFirst("name")?.Value
                ?? entraIdentity.FindFirst(ClaimTypes.Name)?.Value;
        if (name is not null)
            identity.AddClaim(new Claim(OpenIddictConstants.Claims.Name, name));

        var email = entraIdentity.FindFirst("preferred_username")?.Value
                 ?? entraIdentity.FindFirst(ClaimTypes.Email)?.Value;
        if (email is not null)
            identity.AddClaim(new Claim(OpenIddictConstants.Claims.Email, email));

        // Forward all remaining Entra claims that have not already been mapped above.
        var alreadyMapped = new HashSet<string>
        {
            "sub", ClaimTypes.NameIdentifier,
            "name", ClaimTypes.Name,
            "preferred_username", ClaimTypes.Email,
        };

        foreach (var entraclaim in entraIdentity.Claims)
        {
            if (alreadyMapped.Contains(entraclaim.Type))
                continue;

            identity.AddClaim(new Claim(entraclaim.Type, entraclaim.Value, entraclaim.ValueType));
        }

        foreach (var claim in identity.Claims)
        {
            claim.SetDestinations(claim.Type switch
            {
                OpenIddictConstants.Claims.Name or OpenIddictConstants.Claims.Email =>
                    new[] { OpenIddictConstants.Destinations.AccessToken, OpenIddictConstants.Destinations.IdentityToken },
                _ => new[] { OpenIddictConstants.Destinations.AccessToken }
            });
        }

        // Honour whatever scopes the MCP client requested.
        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(queryString.TrimStart('?'));
        var scopes = query.TryGetValue("scope", out var sv)
            ? sv.ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries)
            : ["openid"];
        identity.SetScopes(scopes);

        // Set the audience so the issued access token contains an `aud` claim.
        // Prefer the RFC 8707 `resource` parameter; fall back to `client_id`.
        var audiences = query.TryGetValue("resource", out var rv) && !string.IsNullOrWhiteSpace(rv)
            ? rv.ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries)
            : query.TryGetValue("client_id", out var cv) && !string.IsNullOrWhiteSpace(cv)
                ? [cv.ToString()]
                : [];

        if (audiences.Length > 0)
            identity.SetAudiences(audiences);

        return identity;
    }

    /// <summary>
    /// Token endpoint — exchanges the authorization code for access/refresh tokens.
    /// </summary>
    private static async Task<IResult> HandleToken(HttpContext context)
    {
        var oidcRequest = context.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");

        if (oidcRequest.IsAuthorizationCodeGrantType() || oidcRequest.IsRefreshTokenGrantType())
        {
            var result = await context.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
            if (result?.Principal is null)
            {
                return Results.Forbid(
                    new AuthenticationProperties(new Dictionary<string, string?>
                    {
                        [OpenIddictServerAspNetCoreConstants.Properties.Error] = OpenIddictConstants.Errors.InvalidGrant,
                        [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "The token is no longer valid."
                    }),
                    [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
            }

            return Results.SignIn(result.Principal,
                authenticationScheme: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        return Results.Forbid(
            new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = OpenIddictConstants.Errors.UnsupportedGrantType,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "The specified grant type is not supported."
            }),
            [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
    }
}
