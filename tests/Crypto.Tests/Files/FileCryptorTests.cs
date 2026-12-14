using System.Security.Cryptography;
using Crypto.Core.Abstractions;
using Crypto.Core.Camellia;
using Crypto.Core.Files;
using Crypto.Core.Metadata;
using Crypto.Core.Modes;
using Crypto.Core.Padding;
using Crypto.Core.Twofish;
using Xunit;

namespace Crypto.Tests.Files;

public sealed class FileCryptorTests
{
    public static IEnumerable<object[]> RoundTripCases()
    {
        IBlockCipher[] ciphers = [new CamelliaCipher(), new TwofishCipher()];
        BlockCipherMode[] modes = Enum.GetValues<BlockCipherMode>();
        PaddingScheme[] paddings = Enum.GetValues<PaddingScheme>();

        foreach (IBlockCipher cipher in ciphers)
        foreach (BlockCipherMode mode in modes)
        foreach (PaddingScheme padding in paddings)
        {
            yield return [cipher.Name, mode, padding];
        }
    }

    [Theory]
    [MemberData(nameof(RoundTripCases))]
    public void EncryptThenDecrypt_RestoresOriginalData(
        string cipherName,
        BlockCipherMode mode,
        PaddingScheme padding)
    {
        IBlockCipher cipher = CreateCipher(cipherName);
        byte[] key = Enumerable.Range(0, 16).Select(i => (byte)(i * 13 + 7)).ToArray();
        byte[] plaintext = padding == PaddingScheme.None
            ? [0x10, 0x20, 0x30, 0x00, 0x00, 0x00, 0x40, 0x50, 0x60, 0x00, 0x00, 0x00, 0x70, 0x80, 0x90, 0x00]
            : [0x10, 0x20, 0x30, 0x00, 0x00, 0x00];
        int delta = mode == BlockCipherMode.RandomDelta ? 9 : 1;

        byte[] container = FileCryptor.Encrypt(
            plaintext, cipher, key, mode, padding, delta);
        byte[] restored = FileCryptor.Decrypt(container, key);

        Assert.Equal(plaintext, restored);

        FileContainerMetadata metadata = FileCryptor.ReadMetadata(container);
        Assert.Equal(cipherName == "Camellia" ? CipherAlgorithm.Camellia : CipherAlgorithm.Twofish, metadata.Algorithm);
        Assert.Equal(mode, metadata.Mode);
        Assert.Equal(padding, metadata.Padding);
        Assert.Equal((long)plaintext.Length, metadata.PlaintextLength);
        Assert.Equal(delta, metadata.Delta);
    }

    [Theory]
    [InlineData("Camellia")]
    [InlineData("Twofish")]
    public void AllSupportedKeySizes_RoundTrip(string cipherName)
    {
        IBlockCipher cipher = CreateCipher(cipherName);
        byte[] plaintext = Enumerable.Range(0, 73).Select(i => (byte)(i * 5)).ToArray();

        foreach (int keySizeBits in cipher.SupportedKeySizesBits)
        {
            byte[] key = RandomNumberGenerator.GetBytes(keySizeBits / 8);
            byte[] container = FileCryptor.Encrypt(plaintext, cipher, key);
            byte[] restored = FileCryptor.Decrypt(container, key);
            Assert.Equal(plaintext, restored);
        }
    }

    [Fact]
    public void EmptyFile_RoundTripsWithDefaultPadding()
    {
        byte[] key = new byte[16];
        byte[] container = FileCryptor.Encrypt(
            ReadOnlySpan<byte>.Empty, new CamelliaCipher(), key);

        Assert.Empty(FileCryptor.Decrypt(container, key));
    }

    [Fact]
    public void EmptyFile_RoundTripsWithoutPadding()
    {
        byte[] key = new byte[16];
        byte[] container = FileCryptor.Encrypt(
            ReadOnlySpan<byte>.Empty,
            new TwofishCipher(),
            key,
            BlockCipherMode.CTR,
            PaddingScheme.None);

        Assert.Empty(FileCryptor.Decrypt(container, key));
    }

    [Fact]
    public void ExactBlockLength_AddsFullPaddingBlock()
    {
        byte[] key = new byte[16];
        byte[] plaintext = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();

        byte[] container = FileCryptor.Encrypt(plaintext, new CamelliaCipher(), key);
        FileContainerMetadata metadata = FileCryptor.ReadMetadata(container);

        Assert.Equal(32L, metadata.CiphertextLength);
        Assert.Equal(plaintext, FileCryptor.Decrypt(container, key));
    }

    [Fact]
    public void ZeroPadding_PreservesTrailingZeroBytesUsingAuthenticatedOriginalLength()
    {
        byte[] key = new byte[16];
        byte[] plaintext = [0x41, 0x42, 0x00, 0x00];

        byte[] container = FileCryptor.Encrypt(
            plaintext,
            new CamelliaCipher(),
            key,
            BlockCipherMode.CBC,
            PaddingScheme.Zeros);

        Assert.Equal(plaintext, FileCryptor.Decrypt(container, key));
    }

    [Fact]
    public void WrongKey_IsRejectedBeforeDecryption()
    {
        byte[] container = FileCryptor.Encrypt(
            [1, 2, 3, 4], new CamelliaCipher(), new byte[16]);

        byte[] wrongKey = new byte[16];
        wrongKey[0] = 1;
        Assert.Throws<CryptographicException>(() => FileCryptor.Decrypt(container, wrongKey));
    }

    [Fact]
    public void ModifiedCiphertext_IsRejectedByHmac()
    {
        byte[] container = FileCryptor.Encrypt(
            [1, 2, 3, 4], new CamelliaCipher(), new byte[16]);
        container[^33] ^= 0x80;

        Assert.Throws<CryptographicException>(() => FileCryptor.Decrypt(container, new byte[16]));
    }

    [Fact]
    public void ModifiedHeader_IsRejectedByHmacOrHeaderValidation()
    {
        byte[] container = FileCryptor.Encrypt(
            [1, 2, 3, 4], new CamelliaCipher(), new byte[16]);
        container[6] = (byte)BlockCipherMode.ECB;

        Assert.Throws<InvalidDataException>(() => FileCryptor.Decrypt(container, new byte[16]));
    }

    [Fact]
    public void ModifiedIv_IsRejectedByHmac()
    {
        byte[] container = FileCryptor.Encrypt(
            [1, 2, 3, 4], new CamelliaCipher(), new byte[16]);
        container[48] ^= 0x01;

        Assert.Throws<CryptographicException>(() => FileCryptor.Decrypt(container, new byte[16]));
    }

    [Fact]
    public async Task DecryptFileAsync_DoesNotReplaceOutputWhenAuthenticationFails()
    {
        string directory = Path.Combine(Path.GetTempPath(), "CryptoCourseTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        string encryptedPath = Path.Combine(directory, "tampered.ccf");
        string outputPath = Path.Combine(directory, "existing.bin");
        byte[] key = new byte[16];
        byte[] existingContent = [0xAA, 0xBB, 0xCC];
        byte[] container = FileCryptor.Encrypt([1, 2, 3], new CamelliaCipher(), key);
        container[^33] ^= 0x20;

        try
        {
            await File.WriteAllBytesAsync(encryptedPath, container);
            await File.WriteAllBytesAsync(outputPath, existingContent);

            await Assert.ThrowsAsync<CryptographicException>(
                () => FileCryptor.DecryptFileAsync(encryptedPath, outputPath, key));

            Assert.Equal(existingContent, await File.ReadAllBytesAsync(outputPath));
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [Fact]
    public void TwoEncryptions_UseDifferentRandomSaltAndIv()
    {
        byte[] key = new byte[16];
        byte[] plaintext = [1, 2, 3, 4, 5];

        byte[] first = FileCryptor.Encrypt(plaintext, new CamelliaCipher(), key);
        byte[] second = FileCryptor.Encrypt(plaintext, new CamelliaCipher(), key);

        Assert.False(first.SequenceEqual(second));
    }

    [Fact]
    public async Task FileMethods_EncryptAndDecryptFiles()
    {
        string directory = Path.Combine(Path.GetTempPath(), "CryptoCourseTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        string input = Path.Combine(directory, "input.bin");
        string encrypted = Path.Combine(directory, "input.ccf");
        string output = Path.Combine(directory, "restored.bin");
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] expected = Enumerable.Range(0, 257).Select(i => (byte)(i % 251)).ToArray();

        try
        {
            await File.WriteAllBytesAsync(input, expected);
            await FileCryptor.EncryptFileAsync(
                input, encrypted, new TwofishCipher(), key,
                BlockCipherMode.CTR, PaddingScheme.PKCS7);
            await FileCryptor.DecryptFileAsync(encrypted, output, key);

            Assert.Equal(expected, await File.ReadAllBytesAsync(output));
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }

            CryptographicOperations.ZeroMemory(key);
        }
    }


    public static IEnumerable<object[]> StreamingRoundTripCases()
    {
        yield return ["Camellia", BlockCipherMode.CBC, PaddingScheme.PKCS7];
        yield return ["Twofish", BlockCipherMode.CTR, PaddingScheme.Zeros];
        yield return ["Camellia", BlockCipherMode.CFB, PaddingScheme.AnsiX923];
        yield return ["Twofish", BlockCipherMode.PCBC, PaddingScheme.ISO10126];
        yield return ["Camellia", BlockCipherMode.OFB, PaddingScheme.None];
        yield return ["Twofish", BlockCipherMode.RandomDelta, PaddingScheme.PKCS7];
        yield return ["Twofish", BlockCipherMode.ECB, PaddingScheme.PKCS7];
    }

    [Theory]
    [MemberData(nameof(StreamingRoundTripCases))]
    public async Task StreamingFileMethods_ProcessMultipleChunks(
        string cipherName,
        BlockCipherMode mode,
        PaddingScheme padding)
    {
        string directory = Path.Combine(Path.GetTempPath(), "CryptoCourseStreamingTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        string input = Path.Combine(directory, "input.bin");
        string encrypted = Path.Combine(directory, "input.ccf");
        string output = Path.Combine(directory, "restored.bin");
        byte[] key = RandomNumberGenerator.GetBytes(32);
        int plaintextLength = padding == PaddingScheme.None ? 512 * 1024 : 512 * 1024 + 13;
        byte[] expected = RandomNumberGenerator.GetBytes(plaintextLength);
        const int chunkSize = 4096;
        int delta = mode == BlockCipherMode.RandomDelta ? 7 : 1;

        try
        {
            await File.WriteAllBytesAsync(input, expected);
            await FileCryptor.EncryptFileAsync(
                input,
                encrypted,
                CreateCipher(cipherName),
                key,
                mode,
                padding,
                delta,
                bufferSize: chunkSize);

            // Потоковый контейнер остаётся совместимым с обычным CCF1 API.
            byte[] encryptedBytes = await File.ReadAllBytesAsync(encrypted);
            Assert.Equal(expected, FileCryptor.Decrypt(encryptedBytes, key));
            CryptographicOperations.ZeroMemory(encryptedBytes);

            await FileCryptor.DecryptFileAsync(
                encrypted,
                output,
                key,
                bufferSize: chunkSize);

            byte[] actual = await File.ReadAllBytesAsync(output);
            Assert.Equal(expected, actual);
            CryptographicOperations.ZeroMemory(actual);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(expected);
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [Fact]
    public async Task StreamingDecrypt_AcceptsContainerCreatedByInMemoryApi()
    {
        string directory = Path.Combine(Path.GetTempPath(), "CryptoCourseStreamingTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        string encryptedPath = Path.Combine(directory, "input.ccf");
        string outputPath = Path.Combine(directory, "output.bin");
        byte[] key = RandomNumberGenerator.GetBytes(16);
        byte[] original = RandomNumberGenerator.GetBytes(777);
        byte[] container = FileCryptor.Encrypt(original, new CamelliaCipher(), key);

        try
        {
            await File.WriteAllBytesAsync(encryptedPath, container);
            await FileCryptor.DecryptFileAsync(encryptedPath, outputPath, key, bufferSize: 256);
            Assert.Equal(original, await File.ReadAllBytesAsync(outputPath));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(original);
            CryptographicOperations.ZeroMemory(container);
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [Fact]
    public async Task StreamingEncrypt_RejectsBufferThatIsNotBlockAligned()
    {
        string directory = Path.Combine(Path.GetTempPath(), "CryptoCourseStreamingTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        string input = Path.Combine(directory, "input.bin");
        string encrypted = Path.Combine(directory, "input.ccf");
        await File.WriteAllBytesAsync(input, new byte[32]);

        try
        {
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                FileCryptor.EncryptFileAsync(
                    input, encrypted, new CamelliaCipher(), new byte[16], bufferSize: 17));
            Assert.False(File.Exists(encrypted));
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    private static IBlockCipher CreateCipher(string name) => name switch
    {
        "Camellia" => new CamelliaCipher(),
        "Twofish" => new TwofishCipher(),
        _ => throw new ArgumentOutOfRangeException(nameof(name))
    };
}
