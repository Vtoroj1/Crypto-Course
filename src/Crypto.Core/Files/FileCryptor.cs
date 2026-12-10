using System.Buffers.Binary;
using System.Security.Cryptography;
using Crypto.Core.Abstractions;
using Crypto.Core.Camellia;
using Crypto.Core.Metadata;
using Crypto.Core.Modes;
using Crypto.Core.Padding;
using Crypto.Core.Twofish;

namespace Crypto.Core.Files;

public static partial class FileCryptor
{
    private static readonly byte[] Magic = [0x43, 0x43, 0x46, 0x31];
    private static readonly byte[] HkdfInfo =
        "CryptoCourse/FileCryptor/v1/key-material"u8.ToArray();

    private const byte FormatVersion = 1;
    private const int HeaderLength = 32;
    private const int SaltLength = 16;
    private const int AuthenticationTagLength = 32;
    private const int AuthenticationKeyLength = 32;

    public static byte[] Encrypt(
        ReadOnlySpan<byte> plaintext,
        IBlockCipher cipher,
        ReadOnlySpan<byte> masterKey,
        BlockCipherMode mode = BlockCipherMode.CBC,
        PaddingScheme padding = PaddingScheme.PKCS7,
        int delta = 1)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        ValidateCipherAndKey(cipher, masterKey);
        ValidateModeAndPadding(mode, padding, delta, cipher.BlockSizeBytes);

        CipherAlgorithm algorithmId = GetAlgorithmId(cipher);
        int blockSize = cipher.BlockSizeBytes;
        byte[] salt = RandomNumberGenerator.GetBytes(SaltLength);
        byte[] iv = mode == BlockCipherMode.ECB
            ? Array.Empty<byte>()
            : RandomNumberGenerator.GetBytes(blockSize);

        int keyLength = masterKey.Length;
        byte[] keyMaterial = HkdfSha256.DeriveKey(
            masterKey,
            salt,
            HkdfInfo,
            checked(keyLength + AuthenticationKeyLength));
        byte[] encryptionKey = keyMaterial.AsSpan(0, keyLength).ToArray();
        byte[] authenticationKey = keyMaterial.AsSpan(keyLength, AuthenticationKeyLength).ToArray();
        byte[]? ciphertext = null;

        try
        {
            ciphertext = CipherModes.Encrypt(
                cipher,
                encryptionKey,
                plaintext,
                mode,
                iv,
                padding,
                delta);

            byte[] header = CreateHeader(
                algorithmId,
                mode,
                padding,
                keyLength,
                iv.Length,
                delta,
                plaintext.Length,
                ciphertext.Length);

            int prefixLength = checked(header.Length + salt.Length + iv.Length);
            byte[] authenticatedPrefix = new byte[prefixLength];
            header.CopyTo(authenticatedPrefix, 0);
            salt.CopyTo(authenticatedPrefix, header.Length);
            iv.CopyTo(authenticatedPrefix, header.Length + salt.Length);

            byte[] tag = ComputeTag(authenticationKey, authenticatedPrefix, ciphertext);
            byte[] container = new byte[checked(prefixLength + ciphertext.Length + tag.Length)];
            authenticatedPrefix.CopyTo(container, 0);
            ciphertext.CopyTo(container, prefixLength);
            tag.CopyTo(container, prefixLength + ciphertext.Length);

            CryptographicOperations.ZeroMemory(authenticatedPrefix);
            CryptographicOperations.ZeroMemory(header);
            CryptographicOperations.ZeroMemory(tag);
            return container;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(salt);
            if (iv.Length != 0)
            {
                CryptographicOperations.ZeroMemory(iv);
            }

            CryptographicOperations.ZeroMemory(keyMaterial);
            CryptographicOperations.ZeroMemory(encryptionKey);
            CryptographicOperations.ZeroMemory(authenticationKey);
            if (ciphertext is not null)
            {
                CryptographicOperations.ZeroMemory(ciphertext);
            }
        }
    }

    public static byte[] Decrypt(ReadOnlySpan<byte> container, ReadOnlySpan<byte> masterKey)
    {
        ParsedContainer parsed = ParseContainer(container);
        IBlockCipher cipher = CreateCipher(parsed.Metadata.Algorithm);
        ValidateCipherAndKey(cipher, masterKey);

        if (masterKey.Length * 8 != parsed.Metadata.KeySizeBits)
        {
            throw new CryptographicException("Размер ключа не соответствует размеру, записанному в контейнере.");
        }

        ReadOnlySpan<byte> salt = container.Slice(HeaderLength, parsed.Metadata.SaltLength);
        byte[] keyMaterial = HkdfSha256.DeriveKey(
            masterKey,
            salt,
            HkdfInfo,
            checked(masterKey.Length + AuthenticationKeyLength));
        byte[] encryptionKey = keyMaterial.AsSpan(0, masterKey.Length).ToArray();
        byte[] authenticationKey = keyMaterial.AsSpan(masterKey.Length, AuthenticationKeyLength).ToArray();

        try
        {
            ReadOnlySpan<byte> authenticatedPrefix = container[..parsed.CiphertextOffset];
            ReadOnlySpan<byte> ciphertext = container.Slice(parsed.CiphertextOffset, parsed.CiphertextLength);
            ReadOnlySpan<byte> suppliedTag = container[^AuthenticationTagLength..];
            byte[] calculatedTag = ComputeTag(authenticationKey, authenticatedPrefix, ciphertext);

            try
            {
                if (!CryptographicOperations.FixedTimeEquals(calculatedTag, suppliedTag))
                {
                    throw new CryptographicException(
                        "Проверка целостности не пройдена: неверный ключ или контейнер был изменён.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(calculatedTag);
            }

            ReadOnlySpan<byte> iv = container.Slice(
                HeaderLength + parsed.Metadata.SaltLength,
                parsed.Metadata.IvLength);

            PaddingScheme effectivePadding = parsed.Metadata.Padding == PaddingScheme.Zeros
                ? PaddingScheme.None
                : parsed.Metadata.Padding;

            byte[] plaintextWithPossiblePadding = CipherModes.Decrypt(
                cipher,
                encryptionKey,
                ciphertext,
                parsed.Metadata.Mode,
                iv,
                effectivePadding,
                parsed.Metadata.Delta);

            try
            {
                if (parsed.Metadata.Padding == PaddingScheme.Zeros)
                {
                    int originalLength = checked((int)parsed.Metadata.PlaintextLength);
                    if (originalLength > plaintextWithPossiblePadding.Length)
                    {
                        throw new CryptographicException("Исходная длина в контейнере некорректна.");
                    }

                    for (int i = originalLength; i < plaintextWithPossiblePadding.Length; i++)
                    {
                        if (plaintextWithPossiblePadding[i] != 0)
                        {
                            throw new CryptographicException("Обнаружено некорректное нулевое дополнение.");
                        }
                    }

                    return plaintextWithPossiblePadding.AsSpan(0, originalLength).ToArray();
                }

                if (plaintextWithPossiblePadding.LongLength != parsed.Metadata.PlaintextLength)
                {
                    throw new CryptographicException("Длина расшифрованных данных не совпадает с метаданными контейнера.");
                }

                return plaintextWithPossiblePadding.ToArray();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintextWithPossiblePadding);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyMaterial);
            CryptographicOperations.ZeroMemory(encryptionKey);
            CryptographicOperations.ZeroMemory(authenticationKey);
        }
    }

    public static FileContainerMetadata ReadMetadata(ReadOnlySpan<byte> container) =>
        ParseContainer(container).Metadata;

    public static Task EncryptFileAsync(
        string inputPath,
        string outputPath,
        IBlockCipher cipher,
        ReadOnlyMemory<byte> masterKey,
        BlockCipherMode mode = BlockCipherMode.CBC,
        PaddingScheme padding = PaddingScheme.PKCS7,
        int delta = 1,
        CancellationToken cancellationToken = default,
        int bufferSize = DefaultBufferSize)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        ArgumentNullException.ThrowIfNull(cipher);

        byte[] keyCopy = masterKey.ToArray();
        return EncryptFileStreamingAsync(
            inputPath, outputPath, cipher, keyCopy, mode, padding, delta, bufferSize, cancellationToken);
    }

    public static Task DecryptFileAsync(
        string inputPath,
        string outputPath,
        ReadOnlyMemory<byte> masterKey,
        CancellationToken cancellationToken = default,
        int bufferSize = DefaultBufferSize)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);

        byte[] keyCopy = masterKey.ToArray();
        return DecryptFileStreamingAsync(inputPath, outputPath, keyCopy, bufferSize, cancellationToken);
    }

    private static byte[] CreateHeader(
        CipherAlgorithm algorithm,
        BlockCipherMode mode,
        PaddingScheme padding,
        int keyLengthBytes,
        int ivLength,
        int delta,
        int plaintextLength,
        int ciphertextLength)
    {
        byte[] header = new byte[HeaderLength];
        Magic.CopyTo(header, 0);
        header[4] = FormatVersion;
        header[5] = (byte)algorithm;
        header[6] = (byte)mode;
        header[7] = (byte)padding;
        header[8] = checked((byte)keyLengthBytes);
        header[9] = SaltLength;
        header[10] = checked((byte)ivLength);
        header[11] = 0;
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(12, 4), checked((uint)delta));
        BinaryPrimitives.WriteUInt64BigEndian(header.AsSpan(16, 8), checked((ulong)plaintextLength));
        BinaryPrimitives.WriteUInt64BigEndian(header.AsSpan(24, 8), checked((ulong)ciphertextLength));
        return header;
    }

    private static ParsedContainer ParseContainer(ReadOnlySpan<byte> container)
    {
        int minimumLength = HeaderLength + SaltLength + AuthenticationTagLength;
        if (container.Length < minimumLength)
        {
            throw new InvalidDataException("Файл слишком короткий и не является контейнером CCF1.");
        }

        if (!container[..Magic.Length].SequenceEqual(Magic))
        {
            throw new InvalidDataException("Неверная сигнатура файлового контейнера.");
        }

        if (container[4] != FormatVersion)
        {
            throw new InvalidDataException($"Неподдерживаемая версия контейнера: {container[4]}.");
        }

        if (container[11] != 0)
        {
            throw new InvalidDataException("В контейнере установлены неизвестные зарезервированные флаги.");
        }

        CipherAlgorithm algorithm = (CipherAlgorithm)container[5];
        BlockCipherMode mode = (BlockCipherMode)container[6];
        PaddingScheme padding = (PaddingScheme)container[7];
        int keyLengthBytes = container[8];
        int saltLength = container[9];
        int ivLength = container[10];
        uint deltaValue = BinaryPrimitives.ReadUInt32BigEndian(container.Slice(12, 4));
        ulong plaintextLengthValue = BinaryPrimitives.ReadUInt64BigEndian(container.Slice(16, 8));
        ulong ciphertextLengthValue = BinaryPrimitives.ReadUInt64BigEndian(container.Slice(24, 8));

        if (!Enum.IsDefined(typeof(CipherAlgorithm), algorithm)
            || !Enum.IsDefined(typeof(BlockCipherMode), mode)
            || !Enum.IsDefined(typeof(PaddingScheme), padding))
        {
            throw new InvalidDataException("Контейнер содержит неизвестный алгоритм, режим или схему набивки.");
        }

        if (keyLengthBytes is not (16 or 24 or 32))
        {
            throw new InvalidDataException("В контейнере указан недопустимый размер ключа.");
        }

        if (saltLength != SaltLength)
        {
            throw new InvalidDataException("Неподдерживаемая длина соли.");
        }

        int expectedIvLength = mode == BlockCipherMode.ECB ? 0 : 16;
        if (ivLength != expectedIvLength)
        {
            throw new InvalidDataException("Длина IV не соответствует выбранному режиму.");
        }

        if (deltaValue > int.MaxValue || (mode == BlockCipherMode.RandomDelta && deltaValue == 0))
        {
            throw new InvalidDataException("В контейнере указан недопустимый шаг счётчика.");
        }

        int delta = checked((int)deltaValue);
        if (mode != BlockCipherMode.RandomDelta && delta != 1)
        {
            throw new InvalidDataException("Для выбранного режима поле delta должно быть равно 1.");
        }

        if (plaintextLengthValue > int.MaxValue || ciphertextLengthValue > int.MaxValue)
        {
            throw new InvalidDataException("Контейнер превышает поддерживаемый размер массива данных.");
        }

        long plaintextLength = (long)plaintextLengthValue;
        long ciphertextLength = (long)ciphertextLengthValue;
        long expectedCiphertextLength;
        if (padding == PaddingScheme.None)
        {
            if (plaintextLength % 16 != 0)
            {
                throw new InvalidDataException("Для Padding=None исходная длина должна быть кратна размеру блока.");
            }

            expectedCiphertextLength = plaintextLength;
        }
        else
        {
            expectedCiphertextLength = checked(plaintextLength + (16 - (plaintextLength % 16)));
        }

        if (ciphertextLength != expectedCiphertextLength || ciphertextLength % 16 != 0)
        {
            throw new InvalidDataException("Длина шифротекста не соответствует исходной длине и схеме набивки.");
        }

        long ciphertextOffsetLong = checked((long)HeaderLength + saltLength + ivLength);
        long expectedTotalLength = checked(ciphertextOffsetLong + ciphertextLength + AuthenticationTagLength);
        if (expectedTotalLength != container.Length)
        {
            throw new InvalidDataException("Размер контейнера не соответствует длинам, записанным в заголовке.");
        }

        var metadata = new FileContainerMetadata(
            algorithm,
            mode,
            padding,
            keyLengthBytes * 8,
            delta,
            plaintextLength,
            ciphertextLength,
            saltLength,
            ivLength);

        return new ParsedContainer(metadata, checked((int)ciphertextOffsetLong), checked((int)ciphertextLength));
    }

    private static byte[] ComputeTag(
        ReadOnlySpan<byte> authenticationKey,
        ReadOnlySpan<byte> authenticatedPrefix,
        ReadOnlySpan<byte> ciphertext)
    {
        using IncrementalHash hmac = IncrementalHash.CreateHMAC(
            HashAlgorithmName.SHA256,
            authenticationKey);
        hmac.AppendData(authenticatedPrefix);
        hmac.AppendData(ciphertext);
        return hmac.GetHashAndReset();
    }

    private static void ValidateCipherAndKey(IBlockCipher cipher, ReadOnlySpan<byte> key)
    {
        if (cipher.BlockSizeBytes != 16)
        {
            throw new ArgumentException("Формат CCF1 рассчитан на блочные алгоритмы с размером блока 16 байт.", nameof(cipher));
        }

        if (!cipher.SupportedKeySizesBits.Contains(checked(key.Length * 8)))
        {
            throw new ArgumentException("Размер ключа не поддерживается выбранным алгоритмом.", nameof(key));
        }
    }

    private static void ValidateModeAndPadding(
        BlockCipherMode mode,
        PaddingScheme padding,
        int delta,
        int blockSize)
    {
        if (!Enum.IsDefined(typeof(BlockCipherMode), mode))
        {
            throw new ArgumentOutOfRangeException(nameof(mode));
        }

        if (!Enum.IsDefined(typeof(PaddingScheme), padding))
        {
            throw new ArgumentOutOfRangeException(nameof(padding));
        }

        if (mode == BlockCipherMode.RandomDelta)
        {
            if (delta <= 0)
            {
                throw new ArgumentOutOfRangeException(nameof(delta), "Для RandomDelta требуется положительный шаг.");
            }
        }
        else if (delta != 1)
        {
            throw new ArgumentException("Параметр delta используется только режимом RandomDelta.", nameof(delta));
        }

        if ((padding is PaddingScheme.AnsiX923 or PaddingScheme.PKCS7 or PaddingScheme.ISO10126)
            && blockSize > byte.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(blockSize));
        }
    }

    private static CipherAlgorithm GetAlgorithmId(IBlockCipher cipher) => cipher.Name switch
    {
        "Camellia" => CipherAlgorithm.Camellia,
        "Twofish" => CipherAlgorithm.Twofish,
        _ => throw new ArgumentException("В контейнер CCF1 можно записывать только Camellia или Twofish.", nameof(cipher))
    };

    private static IBlockCipher CreateCipher(CipherAlgorithm algorithm) => algorithm switch
    {
        CipherAlgorithm.Camellia => new CamelliaCipher(),
        CipherAlgorithm.Twofish => new TwofishCipher(),
        _ => throw new InvalidDataException("Алгоритм не поддерживается этим приложением.")
    };

    private sealed record ParsedContainer(
        FileContainerMetadata Metadata,
        int CiphertextOffset,
        int CiphertextLength);
}
