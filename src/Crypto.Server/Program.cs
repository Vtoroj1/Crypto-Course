using Crypto.Server.Auth;
using Crypto.Server.Data;
using Crypto.Server.Endpoints;
using Crypto.Server.Storage;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton<AppDatabase>();
builder.Services.AddSingleton<TokenService>();
builder.Services.AddSingleton<FileStorageService>();

long maxUploadBytes = builder.Configuration.GetValue<long?>("Storage:MaxFileSizeBytes")
    ?? 1L * 1024 * 1024 * 1024;
builder.WebHost.ConfigureKestrel(options =>
{
    options.Limits.MaxRequestBodySize = maxUploadBytes;
});

var app = builder.Build();

await app.Services.GetRequiredService<AppDatabase>().InitializeAsync();

app.MapGet("/health", () => Results.Ok(new
{
    status = "ok",
    application = "Crypto.Server",
    storage = "SQLite + файловая система"
}));

app.UseMiddleware<AuthenticationMiddleware>();
app.MapAuthEndpoints();
app.MapFileEndpoints();

app.Run();

public partial class Program { }
