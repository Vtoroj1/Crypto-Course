using System.Security.Cryptography;
using Crypto.Client.Api;
using Crypto.Core.Abstractions;
using Crypto.Core.Camellia;
using Crypto.Core.Files;
using Crypto.Core.Modes;
using Crypto.Core.Padding;
using Crypto.Core.Twofish;

namespace Crypto.Client.ConsoleUi;

internal sealed class ClientMenu(CryptoApiClient apiClient)
{
    private readonly CryptoApiClient _apiClient = apiClient ?? throw new ArgumentNullException(nameof(apiClient));

    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            PrintHeader();
            if (!_apiClient.IsAuthenticated)
            {
                System.Console.WriteLine("1. Регистрация");
                System.Console.WriteLine("2. Авторизация");
                System.Console.WriteLine("0. Выход");
                System.Console.Write("Выберите действие: ");

                try
                {
                    switch (System.Console.ReadLine()?.Trim())
                    {
                        case "1": await RegisterAsync(cancellationToken).ConfigureAwait(false); break;
                        case "2": await LoginAsync(cancellationToken).ConfigureAwait(false); break;
                        case "0": return;
                        default: System.Console.WriteLine("Неизвестная команда."); break;
                    }
                }
                catch (OperationCanceledException)
                {
                    System.Console.WriteLine("Операция отменена.");
                    return;
                }
                catch (Exception exception) when (exception is not OutOfMemoryException and not StackOverflowException)
                {
                    System.Console.WriteLine($"Ошибка: {exception.Message}");
                }
            }
            else
            {
                System.Console.WriteLine("1. Зашифровать и загрузить файл");
                System.Console.WriteLine("2. Список файлов");
                System.Console.WriteLine("3. Скачать и расшифровать файл");
                System.Console.WriteLine("4. Удалить файл");
                System.Console.WriteLine("5. Выйти из учётной записи");
                System.Console.WriteLine("0. Завершить работу");
                System.Console.Write("Выберите действие: ");

                try
                {
                    switch (System.Console.ReadLine()?.Trim())
                    {
                        case "1": await EncryptAndUploadAsync(cancellationToken).ConfigureAwait(false); break;
                        case "2": _ = await ShowFilesAsync(cancellationToken).ConfigureAwait(false); break;
                        case "3": await DownloadAndDecryptAsync(cancellationToken).ConfigureAwait(false); break;
                        case "4": await DeleteFileAsync(cancellationToken).ConfigureAwait(false); break;
                        case "5": await LogoutAsync(cancellationToken).ConfigureAwait(false); break;
                        case "0": return;
                        default: System.Console.WriteLine("Неизвестная команда."); break;
                    }
                }
                catch (OperationCanceledException)
                {
                    System.Console.WriteLine("Операция отменена.");
                    return;
                }
                catch (Exception exception) when (exception is not OutOfMemoryException and not StackOverflowException)
                {
                    System.Console.WriteLine($"Ошибка: {exception.Message}");
                }
            }

            System.Console.WriteLine();
            System.Console.WriteLine("Нажмите Enter, чтобы продолжить...");
            System.Console.ReadLine();
        }
    }

    private async Task RegisterAsync(CancellationToken cancellationToken)
    {
        string login = ConsoleInput.ReadRequired("Логин (3–64 символа): ");
        string password = ConsoleInput.ReadSecret("Пароль (8–256 символов): ");
        try
        {
            await _apiClient.RegisterAsync(login, password, cancellationToken).ConfigureAwait(false);
            System.Console.WriteLine("Регистрация завершена. Теперь можно авторизоваться.");
        }
        finally
        {
            password = string.Empty;
        }
    }

    private async Task LoginAsync(CancellationToken cancellationToken)
    {
        string login = ConsoleInput.ReadRequired("Логин: ");
        string password = ConsoleInput.ReadSecret("Пароль: ");
        try
        {
            await _apiClient.LoginAsync(login, password, cancellationToken).ConfigureAwait(false);
            System.Console.WriteLine($"Авторизация успешна. Токен действует до {_apiClient.TokenExpiresUtc:O}.");
            System.Console.WriteLine("Токен хранится только в памяти текущего процесса клиента.");
        }
        finally
        {
            password = string.Empty;
        }
    }

    private async Task LogoutAsync(CancellationToken cancellationToken)
    {
        await _apiClient.LogoutAsync(cancellationToken).ConfigureAwait(false);
        System.Console.WriteLine("Вы вышли из учётной записи.");
    }

    private async Task EncryptAndUploadAsync(CancellationToken cancellationToken)
    {
        string sourcePath = Path.GetFullPath(ConsoleInput.ReadRequired("Путь к исходному файлу: "));
        if (!File.Exists(sourcePath))
        {
            throw new FileNotFoundException("Исходный файл не найден.", sourcePath);
        }

        System.Console.WriteLine("Алгоритм:");
        System.Console.WriteLine("  1. Camellia");
        System.Console.WriteLine("  2. Twofish");
        System.Console.Write("Выберите алгоритм: ");
        IBlockCipher cipher = System.Console.ReadLine()?.Trim() switch
        {
            "1" => new CamelliaCipher(),
            "2" => new TwofishCipher(),
            _ => throw new InvalidOperationException("Выберите 1 (Camellia) или 2 (Twofish).")
        };

        int keySizeBits = ConsoleInput.ReadKeySize();
        byte[] key = ConsoleInput.ReadHexKey(keySizeBits);
        try
        {
            BlockCipherMode mode = ConsoleInput.ReadEnumChoice<BlockCipherMode>("Режим шифрования:");

            PaddingScheme padding = ConsoleInput.ReadEnumChoice<PaddingScheme>("Схема набивки:");
            int delta = mode == BlockCipherMode.RandomDelta
                ? ConsoleInput.ReadPositiveInt("Шаг счётчика RandomDelta", 1)
                : 1;

            string temporaryContainer = Path.Combine(
                Path.GetTempPath(), $"cryptocourse-{Guid.NewGuid():N}.ccf");
            try
            {
                System.Console.WriteLine("Шифрование файла...");
                await FileCryptor.EncryptFileAsync(
                    sourcePath,
                    temporaryContainer,
                    cipher,
                    key,
                    mode,
                    padding,
                    delta,
                    cancellationToken).ConfigureAwait(false);

                System.Console.WriteLine("Загрузка контейнера на сервер...");
                UploadedFileResponse uploaded = await _apiClient.UploadFileAsync(
                    temporaryContainer,
                    Path.GetFileName(sourcePath),
                    cancellationToken).ConfigureAwait(false);

                System.Console.WriteLine("Файл успешно зашифрован и загружен.");
                System.Console.WriteLine($"ID: {uploaded.Id:D}");
                System.Console.WriteLine($"Размер контейнера: {uploaded.SizeBytes:N0} байт");
            }
            finally
            {
                TryDelete(temporaryContainer);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private async Task<FileListResponse> ShowFilesAsync(CancellationToken cancellationToken)
    {
        FileListResponse result = await _apiClient.GetFilesAsync(cancellationToken).ConfigureAwait(false);
        System.Console.WriteLine($"Каталог пользователя на сервере: {result.AbsoluteDataDirectory}");
        if (result.Files.Count == 0)
        {
            System.Console.WriteLine("Файлов пока нет.");
            return result;
        }

        System.Console.WriteLine();
        foreach (RemoteFile file in result.Files)
        {
            System.Console.WriteLine($"Имя: {file.FileName}");
            System.Console.WriteLine($"ID: {file.Id:D}");
            System.Console.WriteLine($"Размер контейнера: {file.SizeBytes:N0} байт");
            System.Console.WriteLine($"Добавлен: {file.CreatedUtc.LocalDateTime:G}");
            System.Console.WriteLine($"Путь на сервере: {file.AbsolutePath}");
            System.Console.WriteLine(new string('-', 72));
        }

        return result;
    }

    private async Task DownloadAndDecryptAsync(CancellationToken cancellationToken)
    {
        FileListResponse files =
            await ShowFilesAsync(cancellationToken).ConfigureAwait(false);

        if (files.Files.Count == 0)
        {
            System.Console.WriteLine(
                "Скачивать нечего. Возврат в главное меню.");
            return;
        }

        Guid? selectedFileId = ReadFileId(files.Files);

        if (selectedFileId is null)
        {
            System.Console.WriteLine(
                "Скачивание отменено. Возврат в главное меню.");
            return;
        }

        Guid fileId = selectedFileId.Value;

        string temporaryContainer = Path.Combine(
            Path.GetTempPath(),
            $"cryptocourse-download-{Guid.NewGuid():N}.ccf");

        byte[]? key = null;

        try
        {
            System.Console.WriteLine("Скачивание зашифрованного контейнера...");

            string suggestedName =
                await _apiClient.DownloadContainerAsync(
                    fileId,
                    temporaryContainer,
                    cancellationToken).ConfigureAwait(false);

            FileContainerMetadata metadata =
                await FileCryptor.ReadMetadataAsync(
                    temporaryContainer,
                    cancellationToken).ConfigureAwait(false);

            System.Console.WriteLine();
            System.Console.WriteLine("Параметры шифрования файла:");
            System.Console.WriteLine($"Алгоритм: {metadata.Algorithm}");
            System.Console.WriteLine(
                $"Размер ключа: {metadata.KeySizeBits} бит " +
                $"({metadata.KeySizeBits / 8} байт)");
            System.Console.WriteLine($"Режим: {metadata.Mode}");
            System.Console.WriteLine($"Набивка: {metadata.Padding}");

            System.Console.WriteLine(
                "Примечание: подлинность метаданных будет подтверждена при проверке HMAC.");

            key = ConsoleInput.ReadHexKey(metadata.KeySizeBits);

            System.Console.WriteLine();
            System.Console.WriteLine($"Исходное имя файла: {suggestedName}");

            System.Console.Write(
                $"Куда сохранить файл " +
                $"[{Path.Combine(Environment.CurrentDirectory, suggestedName)}]: ");

            string? requestedOutput = System.Console.ReadLine();

            string outputPath = Path.GetFullPath(
                string.IsNullOrWhiteSpace(requestedOutput)
                    ? Path.Combine(Environment.CurrentDirectory, suggestedName)
                    : requestedOutput.Trim());

            if (File.Exists(outputPath)
                && !ConsoleInput.Confirm(
                    "Файл уже существует. Перезаписать?"))
            {
                System.Console.WriteLine("Операция отменена.");
                return;
            }

            System.Console.WriteLine(
                "Проверка HMAC и дешифрование...");

            await FileCryptor.DecryptFileAsync(
                temporaryContainer,
                outputPath,
                key,
                cancellationToken).ConfigureAwait(false);

            System.Console.WriteLine(
                $"Файл успешно расшифрован: {outputPath}");
        }
        finally
        {
            if (key is not null)
            {
                CryptographicOperations.ZeroMemory(key);
            }

            TryDelete(temporaryContainer);
        }
    }

    private async Task DeleteFileAsync(CancellationToken cancellationToken)
    {
        FileListResponse files = await ShowFilesAsync(cancellationToken).ConfigureAwait(false);
        if (files.Files.Count == 0)
        {
            System.Console.WriteLine("Удалять нечего. Возврат в главное меню.");
            return;
        }

        Guid? selectedFileId = ReadFileId(files.Files);
        if (selectedFileId is null)
        {
            System.Console.WriteLine("Удаление отменено. Возврат в главное меню.");
            return;
        }

        Guid fileId = selectedFileId.Value;
        if (!ConsoleInput.Confirm($"Удалить файл {fileId:D}?"))
        {
            System.Console.WriteLine("Операция отменена.");
            return;
        }

        await _apiClient.DeleteFileAsync(fileId, cancellationToken).ConfigureAwait(false);
        System.Console.WriteLine("Файл удалён.");
    }

    private static Guid? ReadFileId(IReadOnlyCollection<RemoteFile> files)
    {
        while (true)
        {
            System.Console.Write("Введите ID файла (0 - назад): ");
            string? value = System.Console.ReadLine()?.Trim();
            if (value is null)
            {
                return null;
            }

            if (string.Equals(value, "0", StringComparison.OrdinalIgnoreCase)
                || string.Equals(value, "q", StringComparison.OrdinalIgnoreCase)
                || string.Equals(value, "назад", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            if (Guid.TryParse(value, out Guid fileId))
            {
                if (files.Any(file => file.Id == fileId))
                {
                    return fileId;
                }

                System.Console.WriteLine("Файл с таким ID отсутствует в списке. Выберите ID из списка или введите 0 для возврата.");
                continue;
            }

            System.Console.WriteLine("Введите корректный GUID из списка или 0 для возврата.");
        }
    }

    private static void PrintHeader()
    {
        System.Console.WriteLine();
        System.Console.WriteLine("             CRYPTO COURSE PROJECT - VARIANT 8");
        System.Console.WriteLine("                    Camellia + Twofish");
        System.Console.WriteLine();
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
