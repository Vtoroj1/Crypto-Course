using System.Security.Cryptography;
using System.Text;
using Crypto.Server.Data;

namespace Crypto.Server.Auth;

public sealed class TokenService
{
    private const int TokenSizeBytes = 32;
    private readonly AppDatabase _database;
    private readonly TimeSpan _tokenLifetime;

    public TokenService(AppDatabase database, IConfiguration configuration)
    {
        _database = database;
        int hours = configuration.GetValue<int?>("Auth:TokenLifetimeHours") ?? 24;
        if (hours is < 1 or > 720)
        {
            throw new InvalidOperationException("Auth:TokenLifetimeHours должен быть от 1 до 720.");
        }

        _tokenLifetime = TimeSpan.FromHours(hours);
    }

    public async Task<IssuedToken> IssueAsync(Guid userId, CancellationToken cancellationToken = default)
    {
        byte[] tokenBytes = RandomNumberGenerator.GetBytes(TokenSizeBytes);
        string token = Base64UrlEncode(tokenBytes);
        byte[] tokenHash = HashToken(token);
        DateTimeOffset created = DateTimeOffset.UtcNow;
        DateTimeOffset expires = created.Add(_tokenLifetime);

        try
        {
            await _database.StoreTokenAsync(tokenHash, userId, created, expires, cancellationToken);
            return new IssuedToken(token, expires);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tokenBytes);
            CryptographicOperations.ZeroMemory(tokenHash);
        }
    }

    public async Task<Guid?> ValidateAsync(string token, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(token) || token.Length > 128)
        {
            return null;
        }

        byte[] tokenHash = HashToken(token);
        try
        {
            return await _database.FindUserByTokenHashAsync(
                tokenHash, DateTimeOffset.UtcNow, cancellationToken);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tokenHash);
        }
    }

    public async Task RevokeAsync(string token, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(token) || token.Length > 128)
        {
            return;
        }

        byte[] tokenHash = HashToken(token);
        try
        {
            await _database.RevokeTokenAsync(tokenHash, cancellationToken);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tokenHash);
        }
    }

    private static byte[] HashToken(string token)
    {
        byte[] tokenBytes = Encoding.UTF8.GetBytes(token);
        try
        {
            return SHA256.HashData(tokenBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tokenBytes);
        }
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

public sealed record IssuedToken(string AccessToken, DateTimeOffset ExpiresUtc);
