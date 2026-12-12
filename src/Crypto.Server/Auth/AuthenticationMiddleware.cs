using Microsoft.Net.Http.Headers;

namespace Crypto.Server.Auth;

public sealed class AuthenticationMiddleware(RequestDelegate next)
{
    public const string UserIdItemKey = "Crypto.Server.AuthenticatedUserId";

    public async Task InvokeAsync(HttpContext context, TokenService tokenService)
    {
        string requestPath = context.Request.Path.Value ?? string.Empty;
        bool isFileApi = requestPath.Equals("/api/files", StringComparison.OrdinalIgnoreCase)
            || requestPath.StartsWith("/api/files/", StringComparison.OrdinalIgnoreCase);
        if (!isFileApi)
        {
            await next(context);
            return;
        }

        string authorization = context.Request.Headers[HeaderNames.Authorization].ToString();
        if (!authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            await WriteUnauthorizedAsync(context);
            return;
        }

        string token = authorization[7..].Trim();
        Guid? userId = await tokenService.ValidateAsync(token, context.RequestAborted);
        if (userId is null)
        {
            await WriteUnauthorizedAsync(context);
            return;
        }

        context.Items[UserIdItemKey] = userId.Value;
        context.Items["Crypto.Server.BearerToken"] = token;
        await next(context);
    }

    private static async Task WriteUnauthorizedAsync(HttpContext context)
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await context.Response.WriteAsJsonAsync(
            new { error = "Требуется действующий Bearer-токен авторизации." },
            cancellationToken: context.RequestAborted);
    }
}

public static class HttpContextAuthExtensions
{
    public static Guid GetAuthenticatedUserId(this HttpContext context)
    {
        if (context.Items.TryGetValue(AuthenticationMiddleware.UserIdItemKey, out object? value)
            && value is Guid userId)
        {
            return userId;
        }

        throw new InvalidOperationException("В запросе отсутствует идентификатор авторизованного пользователя.");
    }

    public static string? GetBearerToken(this HttpContext context) =>
        context.Items.TryGetValue("Crypto.Server.BearerToken", out object? value)
            ? value as string
            : null;
}
