using Microsoft.EntityFrameworkCore;

namespace McpOauthProxy.Data;

public class ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : DbContext(options)
{
}
