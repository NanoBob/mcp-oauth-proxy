using McpOauthProxy.Data;
using McpOauthProxy.Endpoints;
using McpOauthProxy.Infrastructure;
using McpOauthProxy.Models;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

var builder = WebApplication.CreateBuilder(args);

builder.Configuration.AddJsonFile("appsettings.local.json", optional: true, reloadOnChange: true);

var entraSection = builder.Configuration.GetSection(EntraOptions.SectionName);
builder.Services.Configure<EntraOptions>(entraSection);

var entra = entraSection.Get<EntraOptions>()
    ?? throw new InvalidOperationException("Entra configuration section is missing.");

builder.Services.AddAuthorization();

builder.Services.AddDbContext<ApplicationDbContext>(options =>
{
    options.UseInMemoryDatabase("McpOauthProxy");
    //options.UseSqlite("Data Source=mcpoauthproxy.db");
    options.UseOpenIddict();
});

builder.Services.AddOpenIddict()
    .AddCore(options =>
    {
        options.UseEntityFrameworkCore()
              .UseDbContext<ApplicationDbContext>();
    })
    .AddServer(options =>
    {
        options.SetAuthorizationEndpointUris("/connect/authorize")
               .SetTokenEndpointUris("/connect/token");

        options.AllowAuthorizationCodeFlow()
               .AllowRefreshTokenFlow();

        options.AddDevelopmentEncryptionCertificate()
               .AddDevelopmentSigningCertificate()
               .DisableAccessTokenEncryption();

        options.UseAspNetCore()
               .EnableAuthorizationEndpointPassthrough()
               .EnableTokenEndpointPassthrough();

        options.RegisterScopes("mcp:tools");
        options.DisableScopeValidation();

        options.AddEventHandler(DiscoveryDocumentHandler.Descriptor);
    });

// Upstream Entra OIDC authentication (single client)
builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
    })
    .AddCookie()
    .AddOpenIdConnect(OpenIdConnectDefaults.AuthenticationScheme, options =>
    {
        options.Authority = $"{entra.Instance.TrimEnd('/')}/{entra.TenantId}/v2.0";
        options.ClientId = entra.ClientId;
        options.ClientSecret = entra.ClientSecret;
        options.ResponseType = OpenIdConnectResponseType.Code;
        options.CallbackPath = "/signin-oidc"; // This is the URL that needs to be set in entra as redirect URI
        options.SaveTokens = true;

        options.Scope.Clear();

        options.MapInboundClaims = false;

        options.TokenValidationParameters = new Microsoft.IdentityModel.Tokens.TokenValidationParameters
        {
            ValidAudience = entra.ClientId,
            ValidateAudience = true,
            NameClaimType = "name",
        };
    });

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

// Dynamic client registration is important.
// This is the feature Entra does not support out of the box, and is neccesary to allow for adding the MCP without a client id.
app.MapDynamicClientRegistration();

// OAuth authorize / token / callback (proxied through Entra)
app.MapAuthorizationEndpoints();

app.MapGet("/", () => "MCP OAuth Proxy is running.");

app.Run();

