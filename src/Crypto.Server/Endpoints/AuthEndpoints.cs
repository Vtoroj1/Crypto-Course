using Crypto.Server.Auth;
using Crypto.Server.Data;

namespace Crypto.Server.Endpoints;

public static class AuthEndpoints
{
    public static IEndpointRouteBuilder MapAuthEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost("/api/auth/register", RegisterAsync);
        endpoints.MapPost("/api/auth/login", LoginAsync);
        endpoints.MapPost("/api/auth/logout", LogoutAsync);
        return endpoints;
    }

    private static async Task<IResult> RegisterAsync(
        RegisterRequest request,
        AppDatabase database,
        CancellationToken cancellationToken)
    {
        string login = request.Login?.Trim() ?? string.Empty;
        string password = request.Password ?? string.Empty;

        if (login.Length is < 3 or > 64)
        {
            return Results.BadRequest(new { error = "Логин должен содержать от 3 до 64 символов." });
        }

        if (password.Length is < 8 or > 256)
        {
            return Results.BadRequest(new { error = "Пароль должен содержать от 8 до 256 символов." });
        }

        var (salt, hash) = PasswordHasher.Hash(password);
        try
        {
            var user = new UserCredential(
                Guid.NewGuid(), login, salt, hash, PasswordHasher.Iterations, DateTimeOffset.UtcNow);
            bool created = await database.CreateUserAsync(user, cancellationToken);
            if (!created)
            {
                return Results.Conflict(new { error = "Пользователь с таким логином уже существует." });
            }

            return Results.Created("/api/auth/register", new
            {
                message = "Пользователь успешно зарегистрирован.",
                login
            });
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(salt);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(hash);
        }
    }

    private static async Task<IResult> LoginAsync(
        LoginRequest request,
        AppDatabase database,
        TokenService tokenService,
        CancellationToken cancellationToken)
    {
        string login = request.Login?.Trim() ?? string.Empty;
        string password = request.Password ?? string.Empty;
        if (login.Length is < 3 or > 64 || password.Length is < 1 or > 256)
        {
            return Results.Unauthorized();
        }

        UserCredential? user = await database.FindUserByLoginAsync(login, cancellationToken);
        bool valid;
        if (user is null)
        {
            PasswordHasher.PerformDummyVerification(password);
            valid = false;
        }
        else
        {
            try
            {
                valid = PasswordHasher.Verify(password, user.PasswordSalt, user.PasswordHash, user.PasswordIterations);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(user.PasswordSalt);
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(user.PasswordHash);
            }
        }

        if (!valid || user is null)
        {
            return Results.Unauthorized();
        }

        IssuedToken issued = await tokenService.IssueAsync(user.Id, cancellationToken);
        return Results.Ok(new
        {
            accessToken = issued.AccessToken,
            tokenType = "Bearer",
            expiresUtc = issued.ExpiresUtc
        });
    }

    private static async Task<IResult> LogoutAsync(
        HttpContext context,
        TokenService tokenService,
        CancellationToken cancellationToken)
    {
        string authorization = context.Request.Headers[Microsoft.Net.Http.Headers.HeaderNames.Authorization].ToString();
        if (!authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return Results.Unauthorized();
        }

        await tokenService.RevokeAsync(authorization[7..].Trim(), cancellationToken);
        return Results.Ok(new { message = "Токен отозван." });
    }
}

public sealed record RegisterRequest(string? Login, string? Password);
public sealed record LoginRequest(string? Login, string? Password);
