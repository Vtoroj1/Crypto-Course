using Crypto.Server.Auth;
using Crypto.Server.Data;
using Crypto.Server.Storage;

namespace Crypto.Server.Endpoints;

public static class FileEndpoints
{
    public static IEndpointRouteBuilder MapFileEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/files", ListAsync);
        endpoints.MapPost("/api/files", UploadAsync);
        endpoints.MapGet("/api/files/{fileId:guid}", DownloadAsync);
        endpoints.MapDelete("/api/files/{fileId:guid}", DeleteAsync);
        return endpoints;
    }

    private static async Task<IResult> ListAsync(
        HttpContext context,
        AppDatabase database,
        FileStorageService storage,
        CancellationToken cancellationToken)
    {
        Guid userId = context.GetAuthenticatedUserId();

        IReadOnlyList<UserFileRecord> files =
            await database.GetFilesAsync(userId, cancellationToken);

        var existingFiles = new List<UserFileRecord>(files.Count);

        foreach (UserFileRecord file in files)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string path = storage.GetAbsolutePath(file);

            bool fileExists;

            try
            {
                FileAttributes attributes = File.GetAttributes(path);

                fileExists = (attributes & FileAttributes.Directory) == 0;
            }
            catch (FileNotFoundException)
            {
                fileExists = false;
            }
            catch (DirectoryNotFoundException)
            {
                fileExists = false;
            }

            if (!fileExists)
            {
                await database.DeleteFileRecordAsync(
                    file.Id,
                    userId,
                    cancellationToken);

                continue;
            }

            existingFiles.Add(file);
        }

        string directory = storage.GetAbsoluteDataDirectory(userId);

        return Results.Ok(new
        {
            absoluteDataDirectory = directory,
            files = existingFiles.Select(file => new
            {
                id = file.Id,
                fileName = file.OriginalFileName,
                sizeBytes = file.SizeBytes,
                createdUtc = file.CreatedUtc,
                absolutePath = storage.GetAbsolutePath(file)
            })
        });
    }

    private static async Task<IResult> UploadAsync(
        HttpContext context,
        AppDatabase database,
        FileStorageService storage,
        CancellationToken cancellationToken)
    {
        Guid userId = context.GetAuthenticatedUserId();
        string fileName = context.Request.Query["fileName"].ToString();
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return Results.BadRequest(new { error = "Передайте имя исходного файла в параметре fileName." });
        }

        if (context.Request.ContentLength is long contentLength)
        {
            if (contentLength <= 0)
            {
                return Results.BadRequest(new { error = "Тело запроса пустое." });
            }

            long maximum = context.RequestServices.GetRequiredService<IConfiguration>()
                .GetValue<long?>("Storage:MaxFileSizeBytes") ?? 1L * 1024 * 1024 * 1024;
            if (contentLength > maximum)
            {
                return Results.Problem("Размер файла превышает установленное ограничение.",
                    statusCode: StatusCodes.Status413PayloadTooLarge);
            }
        }

        UserFileRecord stored;
        try
        {
            stored = await storage.SaveEncryptedContainerAsync(
                userId, fileName, context.Request.Body, cancellationToken);
        }
        catch (FileTooLargeException exception)
        {
            return Results.Problem(exception.Message, statusCode: StatusCodes.Status413PayloadTooLarge);
        }
        catch (InvalidDataException exception)
        {
            return Results.BadRequest(new { error = exception.Message });
        }
        catch (ArgumentException exception)
        {
            return Results.BadRequest(new { error = exception.Message });
        }

        try
        {
            await database.InsertFileAsync(stored, cancellationToken);
        }
        catch
        {
            storage.DeletePhysicalFile(stored);
            throw;
        }

        return Results.Created($"/api/files/{stored.Id:D}", new
        {
            id = stored.Id,
            fileName = stored.OriginalFileName,
            sizeBytes = stored.SizeBytes,
            createdUtc = stored.CreatedUtc
        });
    }

    private static async Task<IResult> DownloadAsync(
        Guid fileId,
        HttpContext context,
        AppDatabase database,
        FileStorageService storage,
        CancellationToken cancellationToken)
    {
        Guid userId = context.GetAuthenticatedUserId();
        UserFileRecord? file = await database.FindFileAsync(fileId, userId, cancellationToken);
        if (file is null)
        {
            return Results.NotFound(new { error = "Файл не найден." });
        }

        try
        {
            FileStream stream = storage.OpenRead(file);
            return Results.File(
                stream,
                contentType: "application/octet-stream",
                fileDownloadName: file.OriginalFileName + ".ccf",
                enableRangeProcessing: false);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            await database.DeleteFileRecordAsync(
                fileId,
                userId,
                cancellationToken);

            return Results.NotFound(new
            {
                error = "Файл отсутствует в файловом хранилище. Запись удалена."
            });
        }
    }

    private static async Task<IResult> DeleteAsync(
        Guid fileId,
        HttpContext context,
        AppDatabase database,
        FileStorageService storage,
        CancellationToken cancellationToken)
    {
        Guid userId = context.GetAuthenticatedUserId();
        UserFileRecord? file = await database.FindFileAsync(fileId, userId, cancellationToken);
        if (file is null)
        {
            return Results.NotFound(new { error = "Файл не найден." });
        }

        storage.DeletePhysicalFile(file);
        bool deleted = await database.DeleteFileRecordAsync(fileId, userId, cancellationToken);
        if (!deleted)
        {
            return Results.NotFound(new { error = "Файл уже удалён." });
        }

        return Results.Ok(new { message = "Файл удалён.", id = fileId });
    }
}
