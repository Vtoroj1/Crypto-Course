using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Crypto.Server.Data;

public sealed class AppDatabase
{
    private readonly string _connectionString;

    public AppDatabase(IConfiguration configuration, IWebHostEnvironment environment)
        : this(ResolveDatabasePath(configuration, environment))
    {
    }

    public AppDatabase(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        string fullPath = Path.GetFullPath(databasePath);
        string? directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = fullPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            Pooling = false
        }.ToString();
    }

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS users (
                id TEXT NOT NULL PRIMARY KEY,
                login TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                password_iterations INTEGER NOT NULL,
                created_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS auth_tokens (
                token_hash BLOB NOT NULL PRIMARY KEY,
                user_id TEXT NOT NULL,
                created_utc TEXT NOT NULL,
                expires_utc TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS ix_auth_tokens_user_id ON auth_tokens(user_id);
            CREATE INDEX IF NOT EXISTS ix_auth_tokens_expiry ON auth_tokens(expires_utc);

            CREATE TABLE IF NOT EXISTS files (
                id TEXT NOT NULL PRIMARY KEY,
                user_id TEXT NOT NULL,
                original_file_name TEXT NOT NULL,
                stored_file_name TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                created_utc TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS ix_files_user_id ON files(user_id);
            """;
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<bool> CreateUserAsync(
        UserCredential user,
        CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO users (id, login, password_salt, password_hash, password_iterations, created_utc)
            VALUES ($id, $login, $salt, $hash, $iterations, $created);
            """;
        command.Parameters.AddWithValue("$id", user.Id.ToString("D"));
        command.Parameters.AddWithValue("$login", user.Login);
        command.Parameters.AddWithValue("$salt", user.PasswordSalt);
        command.Parameters.AddWithValue("$hash", user.PasswordHash);
        command.Parameters.AddWithValue("$iterations", user.PasswordIterations);
        command.Parameters.AddWithValue("$created", user.CreatedUtc.ToString("O"));

        try
        {
            await command.ExecuteNonQueryAsync(cancellationToken);
            return true;
        }
        catch (SqliteException exception) when (exception.SqliteErrorCode == 19)
        {
            return false;
        }
    }

    public async Task<UserCredential?> FindUserByLoginAsync(
        string login,
        CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, login, password_salt, password_hash, password_iterations, created_utc
            FROM users WHERE login = $login COLLATE NOCASE LIMIT 1;
            """;
        command.Parameters.AddWithValue("$login", login);
        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new UserCredential(
            Guid.Parse(reader.GetString(0)),
            reader.GetString(1),
            (byte[])reader[2],
            (byte[])reader[3],
            reader.GetInt32(4),
            DateTimeOffset.Parse(reader.GetString(5), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind));
    }

    public async Task StoreTokenAsync(
        byte[] tokenHash,
        Guid userId,
        DateTimeOffset createdUtc,
        DateTimeOffset expiresUtc,
        CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO auth_tokens (token_hash, user_id, created_utc, expires_utc)
            VALUES ($hash, $user, $created, $expires);
            """;
        command.Parameters.AddWithValue("$hash", tokenHash);
        command.Parameters.AddWithValue("$user", userId.ToString("D"));
        command.Parameters.AddWithValue("$created", createdUtc.ToString("O"));
        command.Parameters.AddWithValue("$expires", expiresUtc.ToString("O"));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<Guid?> FindUserByTokenHashAsync(
        byte[] tokenHash,
        DateTimeOffset nowUtc,
        CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT user_id FROM auth_tokens
            WHERE token_hash = $hash AND expires_utc > $now
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$hash", tokenHash);
        command.Parameters.AddWithValue("$now", nowUtc.ToString("O"));
        object? value = await command.ExecuteScalarAsync(cancellationToken);
        return value is string userId ? Guid.Parse(userId) : null;
    }

    public async Task RevokeTokenAsync(byte[] tokenHash, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM auth_tokens WHERE token_hash = $hash;";
        command.Parameters.AddWithValue("$hash", tokenHash);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task InsertFileAsync(UserFileRecord file, CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO files (id, user_id, original_file_name, stored_file_name, size_bytes, created_utc)
            VALUES ($id, $user, $original, $stored, $size, $created);
            """;
        command.Parameters.AddWithValue("$id", file.Id.ToString("D"));
        command.Parameters.AddWithValue("$user", file.UserId.ToString("D"));
        command.Parameters.AddWithValue("$original", file.OriginalFileName);
        command.Parameters.AddWithValue("$stored", file.StoredFileName);
        command.Parameters.AddWithValue("$size", file.SizeBytes);
        command.Parameters.AddWithValue("$created", file.CreatedUtc.ToString("O"));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<UserFileRecord>> GetFilesAsync(
        Guid userId,
        CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, user_id, original_file_name, stored_file_name, size_bytes, created_utc
            FROM files WHERE user_id = $user ORDER BY created_utc DESC;
            """;
        command.Parameters.AddWithValue("$user", userId.ToString("D"));

        var files = new List<UserFileRecord>();
        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            files.Add(ReadFile(reader));
        }

        return files;
    }

    public async Task<UserFileRecord?> FindFileAsync(
        Guid fileId,
        Guid userId,
        CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, user_id, original_file_name, stored_file_name, size_bytes, created_utc
            FROM files WHERE id = $id AND user_id = $user LIMIT 1;
            """;
        command.Parameters.AddWithValue("$id", fileId.ToString("D"));
        command.Parameters.AddWithValue("$user", userId.ToString("D"));
        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadFile(reader) : null;
    }

    public async Task<bool> DeleteFileRecordAsync(
        Guid fileId,
        Guid userId,
        CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenConnectionAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM files WHERE id = $id AND user_id = $user;";
        command.Parameters.AddWithValue("$id", fileId.ToString("D"));
        command.Parameters.AddWithValue("$user", userId.ToString("D"));
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    private async Task<SqliteConnection> OpenConnectionAsync(CancellationToken cancellationToken)
    {
        var connection = new SqliteConnection(_connectionString);
        try
        {
            await connection.OpenAsync(cancellationToken);
            await using SqliteCommand command = connection.CreateCommand();
            command.CommandText = "PRAGMA foreign_keys = ON;";
            await command.ExecuteNonQueryAsync(cancellationToken);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }

    private static UserFileRecord ReadFile(SqliteDataReader reader) => new(
        Guid.Parse(reader.GetString(0)),
        Guid.Parse(reader.GetString(1)),
        reader.GetString(2),
        reader.GetString(3),
        reader.GetInt64(4),
        DateTimeOffset.Parse(reader.GetString(5), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind));

    private static string ResolveDatabasePath(IConfiguration configuration, IWebHostEnvironment environment)
    {
        string configuredRoot = configuration["Storage:Root"] ?? "App_Data";
        string root = Path.IsPathRooted(configuredRoot)
            ? configuredRoot
            : Path.Combine(environment.ContentRootPath, configuredRoot);
        return Path.Combine(Path.GetFullPath(root), "crypto.db");
    }
}

public sealed record UserCredential(
    Guid Id,
    string Login,
    byte[] PasswordSalt,
    byte[] PasswordHash,
    int PasswordIterations,
    DateTimeOffset CreatedUtc);

public sealed record UserFileRecord(
    Guid Id,
    Guid UserId,
    string OriginalFileName,
    string StoredFileName,
    long SizeBytes,
    DateTimeOffset CreatedUtc);
