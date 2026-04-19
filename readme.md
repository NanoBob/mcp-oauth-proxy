# MCP OAuth Proxy

An OAuth authorization server that acts as a proxy between MCP clients and upstream identity providers that do not support [dynamic client registration (RFC 7591)](https://www.rfc-editor.org/rfc/rfc7591).

The MCP authorization spec requires that clients be able to register themselves dynamically with no prior setup. Microsoft Entra (and other providers) do not support this. This proxy sits in front of your identity provider, exposes a standards-compliant OAuth 2.0 server with dynamic client registration, and delegates the actual authentication upstream to Entra.

The result is that an MCP client can connect to the proxy without a pre-configured `client_id`, complete an interactive login against your Entra tenant, and receive an access token it can use with your MCP server.

This is written for entra, but should in theory work with other providers as well.

> [!WARNING] 
> This project is intended to be used as an example, it's not a production-ready implementation. Take care reviewing what the project does before you use it in any production capacity.

## How It Works

1. An MCP client discovers the proxy via `/.well-known/openid-configuration`.
2. The client registers itself at `/register` and receives a `client_id` and `client_secret`.
3. The client begins an authorization code flow against the proxy.
4. The proxy redirects the user to Entra for interactive login.
5. After a successful Entra login, the proxy issues its own authorization code back to the client.
6. The client exchanges that code for an access token at `/connect/token`.

The proxy is built on [OpenIddict](https://github.com/openiddict/openiddict-core) and ASP.NET Core. Client registrations are stored in an in-memory database by default, so they do not survive a restart.

## Entra Setup

Before running the proxy you need an app registration in your Entra tenant.

1. In the Azure Portal, go to **Microsoft Entra ID** and create a new app registration.
2. Under **Authentication**, add a redirect URI of type **Web** pointing to `{your-base-url}/signin-oidc`.
3. Under **Certificates & secrets**, create a new client secret and note it down.
4. Note the **Application (client) ID** and **Directory (tenant) ID** from the app overview.

No API permissions or exposed scopes need to be configured in Entra. The proxy only uses Entra for interactive login and does not forward the Entra tokens to the MCP client.  
It does however copy claims from the token so that your MCP can use them for authorization.

## Configuration

Copy your values into `appsettings.local.json`, which is excluded from source control:

```json
{
  "Entra": {
    "Instance": "https://login.microsoftonline.com/",
    "TenantId": "your-tenant-id",
    "ClientId": "your-client-id",
    "ClientSecret": "your-client-secret"
  },
  "Proxy": {
    "BaseUrl": "https://your-proxy-url"
  }
}
```

## Pointing an MCP Server at the Proxy

Configure your MCP server to use the proxy as its OAuth authorization server. The exact mechanism depends on the server, but the discovery document URL will be `{your-proxy-url}/.well-known/openid-configuration`.

MCP clients that support the MCP authorization spec will pick up the registration endpoint from the discovery document and handle the rest automatically.

## Persistence

By default, client registrations are stored in an in-memory database and are lost when the process restarts. 