using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;

namespace McpOauthProxy.Endpoints;

public static class DynamicClientRegistrationEndpoint
{
    public static IEndpointRouteBuilder MapDynamicClientRegistration(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost("/register", HandleRegistration);
        return endpoints;
    }

    private static async Task<IResult> HandleRegistration(
        [FromBody] ClientRegistrationRequest request,
        [FromServices] IOpenIddictApplicationManager applicationManager,
        HttpContext httpContext)
    {
        // Generate a unique client_id and client_secret.
        var clientId = Guid.NewGuid().ToString("N");
        var clientSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientSecret = clientSecret,
            DisplayName = request.ClientName ?? $"MCP Client {clientId[..8]}",
            ClientType = OpenIddictConstants.ClientTypes.Confidential,
            ConsentType = OpenIddictConstants.ConsentTypes.Implicit,
        };

        // Add standard permissions.
        descriptor.Permissions.Add(OpenIddictConstants.Permissions.Endpoints.Authorization);
        descriptor.Permissions.Add(OpenIddictConstants.Permissions.Endpoints.Token);
        descriptor.Permissions.Add(OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode);
        descriptor.Permissions.Add(OpenIddictConstants.Permissions.GrantTypes.RefreshToken);
        descriptor.Permissions.Add(OpenIddictConstants.Permissions.ResponseTypes.Code);

        // Grant permissions for every scope the client declared at registration time.
        // This covers arbitrary MCP scopes such as "mcp:tools" that are not in the
        // standard OpenIddict scope list.
        var requestedScopes = (request.Scope ?? "")
            .Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .ToHashSet();

        // Always include mcp:tools so clients that don't declare scopes at
        // registration still pass the per-client scope permission check.
        //requestedScopes.Add("mcp:tools");

        foreach (var scope in requestedScopes)
        {
            descriptor.Permissions.Add(OpenIddictConstants.Permissions.Prefixes.Scope + scope);
        }

        // Register redirect URIs.
        if (request.RedirectUris is { Count: > 0 })
        {
            foreach (var uri in request.RedirectUris)
            {
                if (Uri.TryCreate(uri, UriKind.Absolute, out var parsed))
                {
                    descriptor.RedirectUris.Add(parsed);
                }
            }
        }

        await applicationManager.CreateAsync(descriptor);

        var baseUrl = $"{httpContext.Request.Scheme}://{httpContext.Request.Host}";

        var response = new ClientRegistrationResponse
        {
            ClientId = clientId,
            ClientSecret = clientSecret,
            ClientName = descriptor.DisplayName,
            RedirectUris = request.RedirectUris ?? [],
            TokenEndpointAuthMethod = "client_secret_post",
            GrantTypes = ["authorization_code", "refresh_token"],
            ResponseTypes = ["code"],
            ClientIdIssuedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ClientSecretExpiresAt = 0, // does not expire
        };

        return Results.Json(response, statusCode: 201);
    }
}

public sealed class ClientRegistrationRequest
{
    [JsonPropertyName("redirect_uris")]
    public List<string>? RedirectUris { get; set; }

    [JsonPropertyName("client_name")]
    public string? ClientName { get; set; }

    [JsonPropertyName("grant_types")]
    public List<string>? GrantTypes { get; set; }

    [JsonPropertyName("response_types")]
    public List<string>? ResponseTypes { get; set; }

    [JsonPropertyName("token_endpoint_auth_method")]
    public string? TokenEndpointAuthMethod { get; set; }

    [JsonPropertyName("scope")]
    public string? Scope { get; set; }
}

public sealed class ClientRegistrationResponse
{
    [JsonPropertyName("client_id")]
    public required string ClientId { get; set; }

    [JsonPropertyName("client_secret")]
    public string? ClientSecret { get; set; }

    [JsonPropertyName("client_name")]
    public string? ClientName { get; set; }

    [JsonPropertyName("redirect_uris")]
    public List<string> RedirectUris { get; set; } = [];

    [JsonPropertyName("token_endpoint_auth_method")]
    public string? TokenEndpointAuthMethod { get; set; }

    [JsonPropertyName("grant_types")]
    public List<string> GrantTypes { get; set; } = [];

    [JsonPropertyName("response_types")]
    public List<string> ResponseTypes { get; set; } = [];

    [JsonPropertyName("client_id_issued_at")]
    public long ClientIdIssuedAt { get; set; }

    [JsonPropertyName("client_secret_expires_at")]
    public long ClientSecretExpiresAt { get; set; }
}
