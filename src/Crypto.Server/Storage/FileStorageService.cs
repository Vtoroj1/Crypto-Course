using System.Security.Cryptography;
using System.Text;
using Crypto.Server.Data;

namespace Crypto.Server.Storage;

public sealed class FileStorageService
{
    private static readonly byte[] ContainerMagic = Encoding.ASCII.GetBytes("CCF1");
    private const int CopyBufferSize = 64 * 1024;

    private readonly string _rootDirectory;
    private readonly long _maximumFileSizeBytes;

    public FileStorageService(IConfiguration configuration, IWebHostEnvironment environment)
        : this(
            ResolveRootDirectory(configuration, environment),
            configuration.GetValue<long?>("Storage:MaxFileSizeBytes") ?? 1L * 1024 * 1024 * 1024)
    {
    }

    public FileStorageService(string rootDirectory, long maximumFileSizeBytes = 1L * 1024 * 1024 * 1024)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootDirectory);
        _rootDirectory = Path.GetFullPath(rootDirectory);
        _maximumFileSizeBytes = maximumFileSizeBytes;

        if (_maximumFileSizeBytes < 1024)
        {
            throw new InvalidOperationException("Лимит размера файла должен быть не менее 1024 байт.");
        }

        Directory.CreateDirectory(_rootDirectory);
    }

    public string GetUserDirectory(Guid userId) =>
        Path.Combine(_rootDirectory, "Files", userId.ToString("N"));

    public string GetAbsolutePath(UserFileRecord file) =>
        Path.GetFullPath(Path.Combine(GetUserDirectory(file.UserId), file.StoredFileName));

    public string GetAbsoluteDataDirectory(Guid userId) =>
        Path.GetFullPath(GetUserDirectory(userId));

    public async Task<UserFileRecord> SaveEncryptedContainerAsync(
        Guid userId,
        string originalFileName,
        Stream source,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (!source.CanRead)
        {
            throw new ArgumentException("Входной поток должен поддерживать чтение.", nameof(source));
        }

        string safeName = SanitizeFileName(originalFileName);
        string userDirectory = GetUserDirectory(userId);
        Directory.CreateDirectory(userDirectory);

        Guid fileId = Guid.NewGuid();
        string storedName = fileId.ToString("N") + ".ccf";
        string finalPath = Path.Combine(userDirectory, storedName);
        string temporaryPath = finalPath + ".tmp-" + Guid.NewGuid().ToString("N");
        byte[] buffer = new byte[CopyBufferSize];
        byte[] magic = new byte[ContainerMagic.Length];
        int magicBytes = 0;
        long totalBytes = 0;

        try
        {
            await using (var output = new FileStream(
                temporaryPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                CopyBufferSize,
                FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                while (true)
                {
                    int read = await source.ReadAsync(buffer.AsMemory(), cancellationToken);
                    if (read == 0)
                    {
                        break;
                    }

                    totalBytes = checked(totalBytes + read);
                    if (totalBytes > _maximumFileSizeBytes)
                    {
                        throw new FileTooLargeException(_maximumFileSizeBytes);
                    }

                    if (magicBytes < magic.Length)
                    {
                        int copy = Math.Min(read, magic.Length - magicBytes);
                        Buffer.BlockCopy(buffer, 0, magic, magicBytes, copy);
                        magicBytes += copy;
                    }

                    await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                }

                await output.FlushAsync(cancellationToken);
            }

            if (totalBytes < ContainerMagic.Length || !CryptographicOperations.FixedTimeEquals(magic, ContainerMagic))
            {
                throw new InvalidDataException("Загружаемый файл не является контейнером CCF1. Сначала зашифруйте файл на клиенте.");
            }

            File.Move(temporaryPath, finalPath);
            return new UserFileRecord(fileId, userId, safeName, storedName, totalBytes, DateTimeOffset.UtcNow);
        }
        catch
        {
            TryDelete(temporaryPath);
            TryDelete(finalPath);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            CryptographicOperations.ZeroMemory(magic);
        }
    }

    public FileStream OpenRead(UserFileRecord file)
    {
        string path = GetAbsolutePath(file);
        return new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            CopyBufferSize,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
    }

    public void DeletePhysicalFile(UserFileRecord file)
    {
        string path = GetAbsolutePath(file);
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }

    public static string SanitizeFileName(string fileName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        string normalized = fileName.Replace('\\', '/');
        string name = Path.GetFileName(normalized).Trim();
        if (string.IsNullOrWhiteSpace(name)
            || name.Length > 180
            || name is "." or ".."
            || name.Any(character => char.IsControl(character) || "<>:\"|?*".Contains(character)))
        {
            throw new ArgumentException("Недопустимое имя файла.", nameof(fileName));
        }

        return name;
    }


    private static string ResolveRootDirectory(IConfiguration configuration, IWebHostEnvironment environment)
    {
        string configuredRoot = configuration["Storage:Root"] ?? "App_Data";
        return Path.IsPathRooted(configuredRoot)
            ? configuredRoot
            : Path.Combine(environment.ContentRootPath, configuredRoot);
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

public sealed class FileTooLargeException(long maximumBytes)
    : Exception($"Размер загружаемого файла превышает ограничение {maximumBytes} байт.");
