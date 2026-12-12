using System.Security.Cryptography;
using System.Text;

namespace Crypto.Server.Auth;

public static class PasswordHasher
{
    public const int SaltSizeBytes = 16;
    public const int HashSizeBytes = 32;
    public const int Iterations = 600_000;

    private static readonly byte[] DummySalt = new byte[SaltSizeBytes];
    private static readonly byte[] DummyHash = new byte[HashSizeBytes];

    public static (byte[] Salt, byte[] Hash) Hash(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
                passwordBytes, salt, Iterations, HashAlgorithmName.SHA256, HashSizeBytes);
            return (salt, hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public static void PerformDummyVerification(string password)
    {
        _ = Verify(password, DummySalt, DummyHash, Iterations);
    }

    public static bool Verify(string password, byte[] salt, byte[] expectedHash, int iterations)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(salt);
        ArgumentNullException.ThrowIfNull(expectedHash);
        if (iterations < 100_000 || expectedHash.Length != HashSizeBytes || salt.Length < SaltSizeBytes)
        {
            return false;
        }

        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        byte[] actualHash = Array.Empty<byte>();
        try
        {
            actualHash = Rfc2898DeriveBytes.Pbkdf2(
                passwordBytes, salt, iterations, HashAlgorithmName.SHA256, expectedHash.Length);
            return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            if (actualHash.Length > 0)
            {
                CryptographicOperations.ZeroMemory(actualHash);
            }
        }
    }
}
