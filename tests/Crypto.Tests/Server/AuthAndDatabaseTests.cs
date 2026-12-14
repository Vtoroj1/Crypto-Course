using Crypto.Server.Auth;
using Crypto.Server.Data;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace Crypto.Tests.Server;

public sealed class AuthAndDatabaseTests
{
    [Fact]
    public void PasswordHasher_VerifiesCorrectPassword_AndRejectsWrongPassword()
    {
        const string password = "correct horse battery staple 2026";
        var (salt, hash) = PasswordHasher.Hash(password);
        try
        {
            Assert.True(PasswordHasher.Verify(password, salt, hash, PasswordHasher.Iterations));
            Assert.False(PasswordHasher.Verify("another password", salt, hash, PasswordHasher.Iterations));
            Assert.NotEqual(password, Convert.ToBase64String(hash));
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(salt);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(hash);
        }
    }

    [Fact]
    public async Task Database_EnforcesUniqueLoginIgnoringCase()
    {
        string directory = Path.Combine(Path.GetTempPath(), "CryptoCourseTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var database = new AppDatabase(Path.Combine(directory, "test.db"));
            await database.InitializeAsync();

            var first = new UserCredential(
                Guid.NewGuid(), "StudentOne", new byte[16], new byte[32],
                PasswordHasher.Iterations, DateTimeOffset.UtcNow);
            var duplicate = first with { Id = Guid.NewGuid(), Login = "studentone" };

            Assert.True(await database.CreateUserAsync(first));
            Assert.False(await database.CreateUserAsync(duplicate));
            UserCredential? loaded = await database.FindUserByLoginAsync("STUDENTONE");
            Assert.NotNull(loaded);
            Assert.Equal(first.Id, loaded!.Id);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task TokenService_StoresOnlyHash_AndSupportsRevocation()
    {
        string directory = Path.Combine(Path.GetTempPath(), "CryptoCourseTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var database = new AppDatabase(Path.Combine(directory, "test.db"));
            await database.InitializeAsync();
            var user = new UserCredential(
                Guid.NewGuid(), "token-user", new byte[16], new byte[32],
                PasswordHasher.Iterations, DateTimeOffset.UtcNow);
            Assert.True(await database.CreateUserAsync(user));

            IConfiguration configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Auth:TokenLifetimeHours"] = "24"
                })
                .Build();
            var tokenService = new TokenService(database, configuration);

            IssuedToken issued = await tokenService.IssueAsync(user.Id);
            Assert.Equal<Guid?>(user.Id, await tokenService.ValidateAsync(issued.AccessToken));

            await tokenService.RevokeAsync(issued.AccessToken);
            Assert.Null(await tokenService.ValidateAsync(issued.AccessToken));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}

public sealed class FileStorageTests
{
    [Fact]
    public async Task Storage_StoresOnlyCcf1_AndSeparatesUsers()
    {
        string directory = Path.Combine(Path.GetTempPath(), "CryptoCourseTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var storage = new Crypto.Server.Storage.FileStorageService(directory, 1024 * 1024);
            Guid firstUser = Guid.NewGuid();
            Guid secondUser = Guid.NewGuid();
            byte[] container = [0x43, 0x43, 0x46, 0x31, 0x01, 0x02, 0x03, 0x04];

            UserFileRecord stored = await storage.SaveEncryptedContainerAsync(
                firstUser, "../report.txt", new MemoryStream(container));

            Assert.True(File.Exists(storage.GetAbsolutePath(stored)));
            Assert.Equal("report.txt", stored.OriginalFileName);
            Assert.NotEqual(storage.GetUserDirectory(firstUser), storage.GetUserDirectory(secondUser));
            Assert.Equal((long)container.Length, new FileInfo(storage.GetAbsolutePath(stored)).Length);

            await Assert.ThrowsAsync<InvalidDataException>(() => storage.SaveEncryptedContainerAsync(
                secondUser, "not-encrypted.bin", new MemoryStream([0x00, 0x01, 0x02, 0x03])));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task Storage_RejectsFilesAboveConfiguredLimit()
    {
        string directory = Path.Combine(Path.GetTempPath(), "CryptoCourseTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var storage = new Crypto.Server.Storage.FileStorageService(directory, 1024);
            byte[] container = new byte[2048];
            "CCF1"u8.CopyTo(container);

            await Assert.ThrowsAsync<Crypto.Server.Storage.FileTooLargeException>(() =>
                storage.SaveEncryptedContainerAsync(Guid.NewGuid(), "large.ccf", new MemoryStream(container)));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
