using Crypto.Core.Abstractions;
using Crypto.Core.Padding;

namespace Crypto.Core.Modes;

public static class CipherModes
{
    public static byte[] Encrypt(
        IBlockCipher cipher,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> data,
        BlockCipherMode mode,
        ReadOnlySpan<byte> iv,
        PaddingScheme paddingScheme = PaddingScheme.PKCS7,
        int delta = 1)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        byte[] padded = Paddings.AddPadding(data, cipher.BlockSizeBytes, paddingScheme);
        byte[] result = new byte[padded.Length];

        try
        {
            using var processor = new CipherModeProcessor(cipher, key, mode, iv, delta);
            int blockSize = processor.BlockSizeBytes;
            for (int offset = 0; offset < padded.Length; offset += blockSize)
            {
                processor.EncryptBlock(
                    padded.AsSpan(offset, blockSize),
                    result.AsSpan(offset, blockSize));
            }

            return result;
        }
        catch
        {
            Array.Clear(result);
            throw;
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(padded);
        }
    }

    public static byte[] Decrypt(
        IBlockCipher cipher,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> ciphertext,
        BlockCipherMode mode,
        ReadOnlySpan<byte> iv,
        PaddingScheme paddingScheme = PaddingScheme.PKCS7,
        int delta = 1)
    {
        ArgumentNullException.ThrowIfNull(cipher);

        int blockSize = cipher.BlockSizeBytes;
        if (ciphertext.IsEmpty && paddingScheme == PaddingScheme.None)
        {
            return Array.Empty<byte>();
        }

        if (ciphertext.IsEmpty || ciphertext.Length % blockSize != 0)
        {
            throw new ArgumentException(
                $"Шифротекст должен содержать целое ненулевое число блоков по {blockSize} байт.",
                nameof(ciphertext));
        }

        byte[] paddedPlaintext = new byte[ciphertext.Length];
        try
        {
            using (var processor = new CipherModeProcessor(cipher, key, mode, iv, delta))
            {
                for (int offset = 0; offset < ciphertext.Length; offset += blockSize)
                {
                    processor.DecryptBlock(
                        ciphertext.Slice(offset, blockSize),
                        paddedPlaintext.AsSpan(offset, blockSize));
                }
            }

            return Paddings.RemovePadding(paddedPlaintext, blockSize, paddingScheme);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(paddedPlaintext);
        }
    }
}
