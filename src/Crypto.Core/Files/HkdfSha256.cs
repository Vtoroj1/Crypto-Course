using System.Security.Cryptography;

namespace Crypto.Core.Files;

internal static class HkdfSha256
{
    private const int HashLength = 32;
    private const int MaximumOutputLength = 255 * HashLength;

    public static byte[] DeriveKey(
        ReadOnlySpan<byte> inputKeyMaterial,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> info,
        int outputLength)
    {
        if (inputKeyMaterial.IsEmpty)
        {
            throw new ArgumentException("Исходный ключевой материал не должен быть пустым.", nameof(inputKeyMaterial));
        }

        if (outputLength <= 0 || outputLength > MaximumOutputLength)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength));
        }

        byte[] pseudoRandomKey = HMACSHA256.HashData(salt, inputKeyMaterial);
        byte[] output = new byte[outputLength];
        byte[] previousBlock = Array.Empty<byte>();

        try
        {
            int written = 0;
            byte counter = 1;

            while (written < outputLength)
            {
                byte[] input = new byte[previousBlock.Length + info.Length + 1];
                previousBlock.CopyTo(input, 0);
                info.CopyTo(input.AsSpan(previousBlock.Length));
                input[^1] = counter;

                byte[] nextBlock;
                try
                {
                    nextBlock = HMACSHA256.HashData(pseudoRandomKey, input);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(input);
                }

                if (previousBlock.Length != 0)
                {
                    CryptographicOperations.ZeroMemory(previousBlock);
                }

                previousBlock = nextBlock;
                int toCopy = Math.Min(HashLength, outputLength - written);
                previousBlock.AsSpan(0, toCopy).CopyTo(output.AsSpan(written));
                written += toCopy;
                counter++;
            }

            return output;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(output);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pseudoRandomKey);
            if (previousBlock.Length != 0)
            {
                CryptographicOperations.ZeroMemory(previousBlock);
            }
        }
    }
}
