namespace McpOauthProxy.Models;

public sealed class EntraOptions
{
    public const string SectionName = "Entra";

    public required string TenantId { get; set; }
    public required string ClientId { get; set; }
    public required string ClientSecret { get; set; }
    public required string Instance { get; set; } = "https://login.microsoftonline.com/";
}
