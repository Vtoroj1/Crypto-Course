using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace Crypto.Client.Api;

public sealed class CryptoApiClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly HttpClient _httpClient;

    public CryptoApiClient(Uri baseAddress)
    {
        ArgumentNullException.ThrowIfNull(baseAddress);
        if (!baseAddress.IsAbsoluteUri ||
            (baseAddress.Scheme != Uri.UriSchemeHttp && baseAddress.Scheme != Uri.UriSchemeHttps))
        {
            throw new ArgumentException("Адрес сервера должен быть абсолютным HTTP- или HTTPS-адресом.", nameof(baseAddress));
        }

        string normalizedAddress = baseAddress.AbsoluteUri.EndsWith('/')
            ? baseAddress.AbsoluteUri
            : baseAddress.AbsoluteUri + "/";

        _httpClient = new HttpClient
        {
            BaseAddress = new Uri(normalizedAddress, UriKind.Absolute),
            Timeout = Timeout.InfiniteTimeSpan
        };
    }

    public string? AccessToken { get; private set; }
    public DateTimeOffset? TokenExpiresUtc { get; private set; }
    public bool IsAuthenticated => !string.IsNullOrWhiteSpace(AccessToken);

    public async Task RegisterAsync(string login, string password, CancellationToken cancellationToken = default)
    {
        using HttpResponseMessage response = await _httpClient.PostAsJsonAsync(
            "api/auth/register",
            new RegisterRequest(login, password),
            JsonOptions,
            cancellationToken).ConfigureAwait(false);
        await EnsureSuccessAsync(response, cancellationToken).ConfigureAwait(false);
    }

    public async Task LoginAsync(string login, string password, CancellationToken cancellationToken = default)
    {
        using HttpResponseMessage response = await _httpClient.PostAsJsonAsync(
            "api/auth/login",
            new LoginRequest(login, password),
            JsonOptions,
            cancellationToken).ConfigureAwait(false);
        await EnsureSuccessAsync(response, cancellationToken).ConfigureAwait(false);

        LoginResponse? result = await response.Content.ReadFromJsonAsync<LoginResponse>(
            JsonOptions, cancellationToken).ConfigureAwait(false);
        if (result is null || string.IsNullOrWhiteSpace(result.AccessToken))
        {
            throw new InvalidDataException("Сервер вернул некорректный ответ авторизации.");
        }

        AccessToken = result.AccessToken;
        TokenExpiresUtc = result.ExpiresUtc;
    }

    public async Task LogoutAsync(CancellationToken cancellationToken = default)
    {
        if (!IsAuthenticated)
        {
            return;
        }

        try
        {
            using var request = CreateAuthorizedRequest(HttpMethod.Post, "api/auth/logout");
            using HttpResponseMessage response = await SendAuthorizedAsync(request, cancellationToken)
                .ConfigureAwait(false);
            await EnsureSuccessAsync(response, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            AccessToken = null;
            TokenExpiresUtc = null;
        }
    }

    public async Task<FileListResponse> GetFilesAsync(CancellationToken cancellationToken = default)
    {
        using var request = CreateAuthorizedRequest(HttpMethod.Get, "api/files");
        using HttpResponseMessage response = await SendAuthorizedAsync(request, cancellationToken)
            .ConfigureAwait(false);
        await EnsureSuccessAsync(response, cancellationToken).ConfigureAwait(false);

        FileListResponse? result = await response.Content.ReadFromJsonAsync<FileListResponse>(
            JsonOptions, cancellationToken).ConfigureAwait(false);
        return result ?? throw new InvalidDataException("Сервер вернул пустой список файлов.");
    }

    public async Task<UploadedFileResponse> UploadFileAsync(
        string encryptedContainerPath,
        string originalFileName,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(encryptedContainerPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(originalFileName);

        await using var input = new FileStream(
            encryptedContainerPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 64 * 1024,
            options: FileOptions.Asynchronous | FileOptions.SequentialScan);

        string query = "api/files?fileName=" + Uri.EscapeDataString(Path.GetFileName(originalFileName));
        using var request = CreateAuthorizedRequest(HttpMethod.Post, query);
        request.Content = new StreamContent(input, 64 * 1024);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        using HttpResponseMessage response = await SendAuthorizedAsync(request, cancellationToken)
            .ConfigureAwait(false);
        await EnsureSuccessAsync(response, cancellationToken).ConfigureAwait(false);

        UploadedFileResponse? result = await response.Content.ReadFromJsonAsync<UploadedFileResponse>(
            JsonOptions, cancellationToken).ConfigureAwait(false);
        return result ?? throw new InvalidDataException("Сервер вернул пустой ответ загрузки.");
    }

    public async Task<string> DownloadContainerAsync(
        Guid fileId,
        string destinationPath,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);

        using var request = CreateAuthorizedRequest(HttpMethod.Get, $"api/files/{fileId:D}");
        using HttpResponseMessage response = await SendAuthorizedAsync(request, cancellationToken)
            .ConfigureAwait(false);
        await EnsureSuccessAsync(response, cancellationToken).ConfigureAwait(false);

        string fullDestination = Path.GetFullPath(destinationPath);
        string? directory = Path.GetDirectoryName(fullDestination);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        await using (var output = new FileStream(
            fullDestination,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 64 * 1024,
            options: FileOptions.Asynchronous | FileOptions.SequentialScan))
        {
            await response.Content.CopyToAsync(output, cancellationToken).ConfigureAwait(false);
            await output.FlushAsync(cancellationToken).ConfigureAwait(false);
        }

        return GetSuggestedOriginalFileName(response, fileId);
    }

    public async Task DeleteFileAsync(Guid fileId, CancellationToken cancellationToken = default)
    {
        using var request = CreateAuthorizedRequest(HttpMethod.Delete, $"api/files/{fileId:D}");
        using HttpResponseMessage response = await SendAuthorizedAsync(request, cancellationToken)
            .ConfigureAwait(false);
        await EnsureSuccessAsync(response, cancellationToken).ConfigureAwait(false);
    }

    private HttpRequestMessage CreateAuthorizedRequest(HttpMethod method, string relativeUri)
    {
        if (!IsAuthenticated)
        {
            throw new InvalidOperationException("Сначала необходимо авторизоваться.");
        }

        var request = new HttpRequestMessage(method, relativeUri);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", AccessToken);
        return request;
    }

    private async Task<HttpResponseMessage> SendAuthorizedAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        HttpResponseMessage response = await _httpClient.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken).ConfigureAwait(false);

        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            AccessToken = null;
            TokenExpiresUtc = null;
        }

        return response;
    }

    private static async Task EnsureSuccessAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        if (response.IsSuccessStatusCode)
        {
            return;
        }

        string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        string message = ExtractErrorMessage(body);
        throw new HttpRequestException(
            $"Сервер вернул {(int)response.StatusCode} ({response.ReasonPhrase}): {message}",
            inner: null,
            statusCode: response.StatusCode);
    }

    private static string ExtractErrorMessage(string body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return "Подробности ошибки не переданы.";
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(body);
            foreach (string propertyName in new[] { "error", "detail", "title", "message" })
            {
                if (document.RootElement.TryGetProperty(propertyName, out JsonElement value) &&
                    value.ValueKind == JsonValueKind.String)
                {
                    return value.GetString() ?? body;
                }
            }
        }
        catch (JsonException)
        {
        }

        return body.Length > 500 ? body[..500] + "..." : body;
    }

    private static string GetSuggestedOriginalFileName(HttpResponseMessage response, Guid fileId)
    {
        string? value = response.Content.Headers.ContentDisposition?.FileNameStar
            ?? response.Content.Headers.ContentDisposition?.FileName;
        if (string.IsNullOrWhiteSpace(value))
        {
            return $"download-{fileId:N}";
        }

        string fileName = Path.GetFileName(value.Trim().Trim('"').Replace('\\', '/'));
        const string encryptedExtension = ".ccf";
        if (fileName.EndsWith(encryptedExtension, StringComparison.OrdinalIgnoreCase))
        {
            fileName = fileName[..^encryptedExtension.Length];
        }

        return string.IsNullOrWhiteSpace(fileName) ? $"download-{fileId:N}" : fileName;
    }

    public void Dispose() => _httpClient.Dispose();

    private sealed record RegisterRequest(string Login, string Password);
    private sealed record LoginRequest(string Login, string Password);
    private sealed record LoginResponse(string AccessToken, string TokenType, DateTimeOffset ExpiresUtc);
}

public sealed record FileListResponse(string AbsoluteDataDirectory, IReadOnlyList<RemoteFile> Files);
public sealed record RemoteFile(Guid Id, string FileName, long SizeBytes, DateTimeOffset CreatedUtc, string AbsolutePath);
public sealed record UploadedFileResponse(Guid Id, string FileName, long SizeBytes, DateTimeOffset CreatedUtc);
