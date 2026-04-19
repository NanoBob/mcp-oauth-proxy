using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;
using static OpenIddict.Server.OpenIddictServerHandlers.Discovery;

namespace McpOauthProxy.Infrastructure;

/// <summary>
/// Injects <c>registration_endpoint</c> into the OpenIddict discovery document
/// so MCP clients know dynamic client registration is supported (RFC 8414 / RFC 7591).
/// </summary>
public sealed class DiscoveryDocumentHandler : IOpenIddictServerHandler<HandleConfigurationRequestContext>
{
    private readonly IConfiguration _configuration;

    public DiscoveryDocumentHandler(IConfiguration configuration)
    {
        _configuration = configuration;
    }

    public static OpenIddictServerHandlerDescriptor Descriptor { get; }
        = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleConfigurationRequestContext>()
            .UseSingletonHandler<DiscoveryDocumentHandler>()
            // Run after OpenIddict has populated the standard fields.
            .SetOrder(AttachAdditionalMetadata.Descriptor.Order + 1)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public ValueTask HandleAsync(HandleConfigurationRequestContext context)
    {
        var baseUrl = _configuration["Proxy:BaseUrl"]?.TrimEnd('/') ?? string.Empty;
        context.Metadata["registration_endpoint"] = $"{baseUrl}/register";
        return ValueTask.CompletedTask;
    }
}
