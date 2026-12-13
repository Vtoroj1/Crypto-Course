using System.Buffers.Binary;
using System.Security.Cryptography;
using Crypto.Core.Abstractions;
using Crypto.Core.Metadata;
using Crypto.Core.Modes;
using Crypto.Core.Padding;

namespace Crypto.Core.Files;

public static partial class FileCryptor
{
    public const int DefaultBufferSize = 64 * 1024;

    private const int StreamingBlockSize = 16;
    private const int MaximumBufferSize = 4 * 1024 * 1024;

    public static async Task<FileContainerMetadata> ReadMetadataAsync(
        string containerPath,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(containerPath);

        await using var input = new FileStream(
            containerPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: DefaultBufferSize,
            options: FileOptions.Asynchronous | FileOptions.SequentialScan);

        byte[] header = new byte[HeaderLength];

        try
        {
            await input.ReadExactlyAsync(
                header.AsMemory(),
                cancellationToken).ConfigureAwait(false);

            return ParseStreamingHeader(header, input.Length).Metadata;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(header);
        }
    }

    private static async Task EncryptFileStreamingAsync(
        string inputPath,
        string outputPath,
        IBlockCipher cipher,
        byte[] masterKey,
        BlockCipherMode mode,
        PaddingScheme padding,
        int delta,
        int bufferSize,
        CancellationToken cancellationToken)
    {
        string temporaryPath = string.Empty;
        try
        {
            ValidateBufferSize(bufferSize);
            string fullOutputPath = PrepareOutputPath(outputPath, out temporaryPath);
            using (var input = new FileStream(
                inputPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: bufferSize,
                options: FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                await using (var output = new FileStream(
                    temporaryPath,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None,
                    bufferSize: bufferSize,
                    options: FileOptions.Asynchronous | FileOptions.SequentialScan))
                {
                    await EncryptStreamCoreAsync(
                        input, output, cipher, masterKey, mode, padding, delta, bufferSize, cancellationToken)
                        .ConfigureAwait(false);
                    await output.FlushAsync(cancellationToken).ConfigureAwait(false);
                }
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporaryPath, fullOutputPath, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
            if (temporaryPath.Length > 0)
            {
                TryDelete(temporaryPath);
            }
        }
    }

    private static async Task DecryptFileStreamingAsync(
        string inputPath,
        string outputPath,
        byte[] masterKey,
        int bufferSize,
        CancellationToken cancellationToken)
    {
        string temporaryPath = string.Empty;
        try
        {
            ValidateBufferSize(bufferSize);
            string fullOutputPath = PrepareOutputPath(outputPath, out temporaryPath);
            using (var input = new FileStream(
                inputPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: bufferSize,
                options: FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                await using (var output = new FileStream(
                    temporaryPath,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None,
                    bufferSize: bufferSize,
                    options: FileOptions.Asynchronous | FileOptions.SequentialScan))
                {
                    await DecryptStreamCoreAsync(input, output, masterKey, bufferSize, cancellationToken)
                        .ConfigureAwait(false);
                    await output.FlushAsync(cancellationToken).ConfigureAwait(false);
                }
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporaryPath, fullOutputPath, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
            if (temporaryPath.Length > 0)
            {
                TryDelete(temporaryPath);
            }
        }
    }

    private static async Task EncryptStreamCoreAsync(
        Stream input,
        Stream output,
        IBlockCipher cipher,
        byte[] masterKey,
        BlockCipherMode mode,
        PaddingScheme padding,
        int delta,
        int bufferSize,
        CancellationToken cancellationToken)
    {
        ValidateBufferSize(bufferSize);
        ValidateCipherAndKey(cipher, masterKey);
        ValidateModeAndPadding(mode, padding, delta, cipher.BlockSizeBytes);

        if (!input.CanRead || !input.CanSeek || !output.CanWrite)
        {
            throw new ArgumentException("Потоковый FileCryptor требует читаемый перематываемый входной поток и выходной поток для записи.");
        }

        input.Position = 0;
        long plaintextLength = input.Length;
        int blockSize = cipher.BlockSizeBytes;
        long ciphertextLength = GetCiphertextLength(plaintextLength, blockSize, padding);
        CipherAlgorithm algorithmId = GetAlgorithmId(cipher);

        byte[] salt = RandomNumberGenerator.GetBytes(SaltLength);
        byte[] iv = mode == BlockCipherMode.ECB
            ? Array.Empty<byte>()
            : RandomNumberGenerator.GetBytes(blockSize);
        byte[] header = CreateStreamingHeader(
            algorithmId, mode, padding, masterKey.Length, iv.Length, delta, plaintextLength, ciphertextLength);
        byte[] authenticatedPrefix = new byte[checked(header.Length + salt.Length + iv.Length)];
        byte[] keyMaterial = HkdfSha256.DeriveKey(
            masterKey, salt, HkdfInfo, checked(masterKey.Length + AuthenticationKeyLength));
        byte[] encryptionKey = new byte[masterKey.Length];
        byte[] authenticationKey = new byte[AuthenticationKeyLength];
        Buffer.BlockCopy(keyMaterial, 0, encryptionKey, 0, encryptionKey.Length);
        Buffer.BlockCopy(keyMaterial, masterKey.Length, authenticationKey, 0, authenticationKey.Length);
        byte[] inputBuffer = new byte[bufferSize];
        byte[] outputBuffer = new byte[bufferSize];
        byte[] finalBlock = new byte[blockSize];
        byte[] finalCipherBlock = new byte[blockSize];

        try
        {
            header.CopyTo(authenticatedPrefix, 0);
            salt.CopyTo(authenticatedPrefix, header.Length);
            iv.CopyTo(authenticatedPrefix, header.Length + salt.Length);

            await output.WriteAsync(authenticatedPrefix, cancellationToken).ConfigureAwait(false);

            using IncrementalHash hmac = IncrementalHash.CreateHMAC(
                HashAlgorithmName.SHA256, authenticationKey);
            hmac.AppendData(authenticatedPrefix);

            using var processor = new CipherModeProcessor(cipher, encryptionKey, mode, iv, delta);
            long fullPlaintextLength = plaintextLength - (plaintextLength % blockSize);
            long processedPlaintext = 0;
            long writtenCiphertext = 0;

            while (processedPlaintext < fullPlaintextLength)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int chunkLength = (int)Math.Min(bufferSize, fullPlaintextLength - processedPlaintext);
                await input.ReadExactlyAsync(inputBuffer.AsMemory(0, chunkLength), cancellationToken)
                    .ConfigureAwait(false);

                TransformBlocks(processor, inputBuffer, outputBuffer, chunkLength, encrypt: true);

                hmac.AppendData(outputBuffer, 0, chunkLength);
                await output.WriteAsync(outputBuffer.AsMemory(0, chunkLength), cancellationToken)
                    .ConfigureAwait(false);

                processedPlaintext += chunkLength;
                writtenCiphertext += chunkLength;
            }

            int tailLength = checked((int)(plaintextLength - fullPlaintextLength));
            if (padding != PaddingScheme.None)
            {
                if (tailLength > 0)
                {
                    await input.ReadExactlyAsync(finalBlock.AsMemory(0, tailLength), cancellationToken)
                        .ConfigureAwait(false);
                }

                ApplyFinalPadding(finalBlock, tailLength, padding);
                processor.EncryptBlock(finalBlock, finalCipherBlock);
                hmac.AppendData(finalCipherBlock);
                await output.WriteAsync(finalCipherBlock, cancellationToken).ConfigureAwait(false);
                writtenCiphertext += blockSize;
            }

            if (writtenCiphertext != ciphertextLength)
            {
                throw new IOException("Число обработанных байтов не совпало с ожидаемой длиной контейнера.");
            }

            byte[] tag = hmac.GetHashAndReset();
            try
            {
                await output.WriteAsync(tag, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(tag);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(iv);
            CryptographicOperations.ZeroMemory(header);
            CryptographicOperations.ZeroMemory(authenticatedPrefix);
            CryptographicOperations.ZeroMemory(keyMaterial);
            CryptographicOperations.ZeroMemory(encryptionKey);
            CryptographicOperations.ZeroMemory(authenticationKey);
            CryptographicOperations.ZeroMemory(inputBuffer);
            CryptographicOperations.ZeroMemory(outputBuffer);
            CryptographicOperations.ZeroMemory(finalBlock);
            CryptographicOperations.ZeroMemory(finalCipherBlock);
        }
    }

    private static async Task DecryptStreamCoreAsync(
        Stream input,
        Stream output,
        byte[] masterKey,
        int bufferSize,
        CancellationToken cancellationToken)
    {
        ValidateBufferSize(bufferSize);
        if (!input.CanRead || !input.CanSeek || !output.CanWrite)
        {
            throw new ArgumentException("Потоковый FileCryptor требует читаемый перематываемый входной поток и выходной поток для записи.");
        }

        input.Position = 0;
        if (input.Length < HeaderLength + SaltLength + AuthenticationTagLength)
        {
            throw new InvalidDataException("Файл слишком короткий и не является контейнером CCF1.");
        }

        byte[] header = new byte[HeaderLength];
        await input.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        StreamingParsedContainer parsed = ParseStreamingHeader(header, input.Length);
        IBlockCipher cipher = CreateCipher(parsed.Metadata.Algorithm);
        ValidateCipherAndKey(cipher, masterKey);

        if (masterKey.Length * 8 != parsed.Metadata.KeySizeBits)
        {
            throw new CryptographicException("Размер ключа не соответствует размеру, записанному в контейнере.");
        }

        byte[] salt = new byte[parsed.Metadata.SaltLength];
        byte[] iv = new byte[parsed.Metadata.IvLength];
        await input.ReadExactlyAsync(salt, cancellationToken).ConfigureAwait(false);
        if (iv.Length > 0)
        {
            await input.ReadExactlyAsync(iv, cancellationToken).ConfigureAwait(false);
        }

        byte[] authenticatedPrefix = new byte[checked(HeaderLength + salt.Length + iv.Length)];
        header.CopyTo(authenticatedPrefix, 0);
        salt.CopyTo(authenticatedPrefix, HeaderLength);
        iv.CopyTo(authenticatedPrefix, HeaderLength + salt.Length);

        byte[] keyMaterial = HkdfSha256.DeriveKey(
            masterKey, salt, HkdfInfo, checked(masterKey.Length + AuthenticationKeyLength));
        byte[] encryptionKey = new byte[masterKey.Length];
        byte[] authenticationKey = new byte[AuthenticationKeyLength];
        Buffer.BlockCopy(keyMaterial, 0, encryptionKey, 0, encryptionKey.Length);
        Buffer.BlockCopy(keyMaterial, masterKey.Length, authenticationKey, 0, authenticationKey.Length);
        byte[] inputBuffer = new byte[bufferSize];
        byte[] outputBuffer = new byte[bufferSize];
        byte[] suppliedTag = new byte[AuthenticationTagLength];

        try
        {
            byte[] firstPassTag = await ComputeStreamTagAsync(
                input,
                parsed.CiphertextOffset,
                parsed.CiphertextLength,
                authenticatedPrefix,
                authenticationKey,
                inputBuffer,
                cancellationToken).ConfigureAwait(false);

            try
            {
                input.Position = checked(parsed.CiphertextOffset + parsed.CiphertextLength);
                await input.ReadExactlyAsync(suppliedTag, cancellationToken).ConfigureAwait(false);
                if (!CryptographicOperations.FixedTimeEquals(firstPassTag, suppliedTag))
                {
                    throw new CryptographicException(
                        "Проверка целостности не пройдена: неверный ключ или контейнер был изменён.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(firstPassTag);
            }

            input.Position = parsed.CiphertextOffset;
            using IncrementalHash secondPassHmac = IncrementalHash.CreateHMAC(
                HashAlgorithmName.SHA256, authenticationKey);
            secondPassHmac.AppendData(authenticatedPrefix);

            using var processor = new CipherModeProcessor(
                cipher, encryptionKey, parsed.Metadata.Mode, iv, parsed.Metadata.Delta);

            long processedCiphertext = 0;
            long writtenPlaintext = 0;
            int blockSize = cipher.BlockSizeBytes;

            while (processedCiphertext < parsed.CiphertextLength)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int chunkLength = (int)Math.Min(bufferSize, parsed.CiphertextLength - processedCiphertext);
                await input.ReadExactlyAsync(inputBuffer.AsMemory(0, chunkLength), cancellationToken)
                    .ConfigureAwait(false);
                secondPassHmac.AppendData(inputBuffer, 0, chunkLength);

                TransformBlocks(processor, inputBuffer, outputBuffer, chunkLength, encrypt: false);

                bool containsLastBlock = processedCiphertext + chunkLength == parsed.CiphertextLength;
                long remainingPlaintext = parsed.Metadata.PlaintextLength - writtenPlaintext;
                int bytesToWrite = checked((int)Math.Min(chunkLength, remainingPlaintext));

                if (containsLastBlock && parsed.Metadata.Padding != PaddingScheme.None)
                {
                    int lastBlockOffset = chunkLength - blockSize;
                    int lastBlockPlaintextBytes = checked((int)(parsed.Metadata.PlaintextLength % blockSize));
                    ValidateFinalPadding(
                        outputBuffer, lastBlockOffset, blockSize,
                        lastBlockPlaintextBytes, parsed.Metadata.Padding);
                }

                if (bytesToWrite > 0)
                {
                    await output.WriteAsync(outputBuffer.AsMemory(0, bytesToWrite), cancellationToken)
                        .ConfigureAwait(false);
                    writtenPlaintext += bytesToWrite;
                }

                processedCiphertext += chunkLength;
            }

            if (writtenPlaintext != parsed.Metadata.PlaintextLength)
            {
                throw new CryptographicException("Длина расшифрованных данных не совпадает с метаданными контейнера.");
            }

            byte[] secondPassTag = secondPassHmac.GetHashAndReset();
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(secondPassTag, suppliedTag))
                {
                    throw new CryptographicException(
                        "Контейнер был изменён во время чтения; результат дешифрования отброшен.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secondPassTag);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(header);
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(iv);
            CryptographicOperations.ZeroMemory(authenticatedPrefix);
            CryptographicOperations.ZeroMemory(keyMaterial);
            CryptographicOperations.ZeroMemory(encryptionKey);
            CryptographicOperations.ZeroMemory(authenticationKey);
            CryptographicOperations.ZeroMemory(inputBuffer);
            CryptographicOperations.ZeroMemory(outputBuffer);
            CryptographicOperations.ZeroMemory(suppliedTag);
        }
    }

    private static async Task<byte[]> ComputeStreamTagAsync(
        Stream input,
        long ciphertextOffset,
        long ciphertextLength,
        byte[] authenticatedPrefix,
        byte[] authenticationKey,
        byte[] buffer,
        CancellationToken cancellationToken)
    {
        input.Position = ciphertextOffset;
        using IncrementalHash hmac = IncrementalHash.CreateHMAC(
            HashAlgorithmName.SHA256, authenticationKey);
        hmac.AppendData(authenticatedPrefix);

        long remaining = ciphertextLength;
        while (remaining > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int chunkLength = (int)Math.Min(buffer.Length, remaining);
            await input.ReadExactlyAsync(buffer.AsMemory(0, chunkLength), cancellationToken)
                .ConfigureAwait(false);
            hmac.AppendData(buffer, 0, chunkLength);
            remaining -= chunkLength;
        }

        return hmac.GetHashAndReset();
    }

    private static void TransformBlocks(
        CipherModeProcessor processor,
        byte[] input,
        byte[] output,
        int length,
        bool encrypt)
    {
        int blockSize = processor.BlockSizeBytes;
        if (length < 0 || length > input.Length || length > output.Length || length % blockSize != 0)
        {
            throw new ArgumentException("Размер порции должен быть кратен размеру блока и помещаться в буферы.");
        }

        for (int offset = 0; offset < length; offset += blockSize)
        {
            if (encrypt)
            {
                processor.EncryptBlock(input.AsSpan(offset, blockSize), output.AsSpan(offset, blockSize));
            }
            else
            {
                processor.DecryptBlock(input.AsSpan(offset, blockSize), output.AsSpan(offset, blockSize));
            }
        }
    }

    private static void ApplyFinalPadding(Span<byte> finalBlock, int dataLength, PaddingScheme padding)
    {
        int paddingLength = finalBlock.Length - dataLength;
        switch (padding)
        {
            case PaddingScheme.Zeros:
                finalBlock[dataLength..].Clear();
                break;
            case PaddingScheme.AnsiX923:
                finalBlock[dataLength..].Clear();
                finalBlock[^1] = (byte)paddingLength;
                break;
            case PaddingScheme.PKCS7:
                finalBlock[dataLength..].Fill((byte)paddingLength);
                break;
            case PaddingScheme.ISO10126:
                if (paddingLength > 1)
                {
                    RandomNumberGenerator.Fill(finalBlock.Slice(dataLength, paddingLength - 1));
                }
                finalBlock[^1] = (byte)paddingLength;
                break;
            case PaddingScheme.None:
                throw new InvalidOperationException("Для Padding=None финальный блок дополнения не создаётся.");
            default:
                throw new ArgumentOutOfRangeException(nameof(padding));
        }
    }

    private static void ValidateFinalPadding(
        byte[] buffer,
        int blockOffset,
        int blockSize,
        int dataLength,
        PaddingScheme padding)
    {
        ValidateFinalPadding(buffer.AsSpan(blockOffset, blockSize), dataLength, padding);
    }

    private static void ValidateFinalPadding(
        ReadOnlySpan<byte> finalBlock,
        int dataLength,
        PaddingScheme padding)
    {
        int paddingLength = finalBlock.Length - dataLength;
        if (paddingLength is < 1 or > StreamingBlockSize)
        {
            throw new CryptographicException("Некорректная длина финальной набивки.");
        }

        switch (padding)
        {
            case PaddingScheme.Zeros:
                if (!IsAllZero(finalBlock[dataLength..]))
                {
                    throw new CryptographicException("Некорректная нулевая набивка.");
                }
                break;
            case PaddingScheme.AnsiX923:
                if (finalBlock[^1] != paddingLength || !IsAllZero(finalBlock.Slice(dataLength, paddingLength - 1)))
                {
                    throw new CryptographicException("Некорректная набивка ANSI X9.23.");
                }
                break;
            case PaddingScheme.PKCS7:
            {
                int mismatch = 0;
                for (int i = dataLength; i < finalBlock.Length; i++)
                {
                    mismatch |= finalBlock[i] ^ paddingLength;
                }
                if (mismatch != 0)
                {
                    throw new CryptographicException("Некорректная набивка PKCS#7.");
                }
                break;
            }
            case PaddingScheme.ISO10126:
                if (finalBlock[^1] != paddingLength)
                {
                    throw new CryptographicException("Некорректная набивка ISO 10126.");
                }
                break;
            case PaddingScheme.None:
                break;
            default:
                throw new InvalidDataException("Неизвестная схема набивки.");
        }
    }

    private static bool IsAllZero(ReadOnlySpan<byte> data)
    {
        int aggregate = 0;
        foreach (byte value in data)
        {
            aggregate |= value;
        }
        return aggregate == 0;
    }

    private static long GetCiphertextLength(long plaintextLength, int blockSize, PaddingScheme padding)
    {
        if (plaintextLength < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(plaintextLength));
        }

        if (padding == PaddingScheme.None)
        {
            if (plaintextLength % blockSize != 0)
            {
                throw new ArgumentException(
                    $"При PaddingScheme.None размер файла должен быть кратен размеру блока ({blockSize}).");
            }

            return plaintextLength;
        }

        return checked(plaintextLength + (blockSize - (plaintextLength % blockSize)));
    }

    private static byte[] CreateStreamingHeader(
        CipherAlgorithm algorithm,
        BlockCipherMode mode,
        PaddingScheme padding,
        int keyLengthBytes,
        int ivLength,
        int delta,
        long plaintextLength,
        long ciphertextLength)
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

    private static StreamingParsedContainer ParseStreamingHeader(byte[] header, long totalLength) =>
        ParseStreamingHeader(header.AsSpan(), totalLength);

    private static void ValidateCipherAndKey(IBlockCipher cipher, byte[] key) =>
        ValidateCipherAndKey(cipher, key.AsSpan());

    private static StreamingParsedContainer ParseStreamingHeader(ReadOnlySpan<byte> header, long totalLength)
    {
        if (header.Length != HeaderLength)
        {
            throw new InvalidDataException("Неполный заголовок контейнера CCF1.");
        }
        if (!header[..Magic.Length].SequenceEqual(Magic))
        {
            throw new InvalidDataException("Неверная сигнатура файлового контейнера.");
        }
        if (header[4] != FormatVersion)
        {
            throw new InvalidDataException($"Неподдерживаемая версия контейнера: {header[4]}.");
        }
        if (header[11] != 0)
        {
            throw new InvalidDataException("В контейнере установлены неизвестные зарезервированные флаги.");
        }

        CipherAlgorithm algorithm = (CipherAlgorithm)header[5];
        BlockCipherMode mode = (BlockCipherMode)header[6];
        PaddingScheme padding = (PaddingScheme)header[7];
        int keyLengthBytes = header[8];
        int saltLength = header[9];
        int ivLength = header[10];
        uint deltaValue = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(12, 4));
        ulong plaintextLengthValue = BinaryPrimitives.ReadUInt64BigEndian(header.Slice(16, 8));
        ulong ciphertextLengthValue = BinaryPrimitives.ReadUInt64BigEndian(header.Slice(24, 8));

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

        int expectedIvLength = mode == BlockCipherMode.ECB ? 0 : StreamingBlockSize;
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
        if (plaintextLengthValue > (ulong)long.MaxValue || ciphertextLengthValue > (ulong)long.MaxValue)
        {
            throw new InvalidDataException("Размер файла превышает поддерживаемый диапазон Int64.");
        }

        long plaintextLength = (long)plaintextLengthValue;
        long ciphertextLength = (long)ciphertextLengthValue;
        if (padding == PaddingScheme.None && plaintextLength % StreamingBlockSize != 0)
        {
            throw new InvalidDataException("Для Padding=None исходная длина должна быть кратна размеру блока.");
        }

        long expectedCiphertextLength;
        try
        {
            expectedCiphertextLength = GetCiphertextLength(plaintextLength, StreamingBlockSize, padding);
        }
        catch (OverflowException exception)
        {
            throw new InvalidDataException("Переполнение длины данных в контейнере.", exception);
        }
        if (ciphertextLength != expectedCiphertextLength || ciphertextLength % StreamingBlockSize != 0)
        {
            throw new InvalidDataException("Длина шифротекста не соответствует исходной длине и схеме набивки.");
        }

        long ciphertextOffset;
        long expectedTotalLength;
        try
        {
            ciphertextOffset = checked((long)HeaderLength + saltLength + ivLength);
            expectedTotalLength = checked(ciphertextOffset + ciphertextLength + AuthenticationTagLength);
        }
        catch (OverflowException exception)
        {
            throw new InvalidDataException("Размер контейнера выходит за допустимый диапазон.", exception);
        }
        if (expectedTotalLength != totalLength)
        {
            throw new InvalidDataException("Размер контейнера не соответствует длинам, записанным в заголовке.");
        }

        var metadata = new FileContainerMetadata(
            algorithm, mode, padding, keyLengthBytes * 8, delta,
            plaintextLength, ciphertextLength, saltLength, ivLength);
        return new StreamingParsedContainer(metadata, ciphertextOffset, ciphertextLength);
    }

    private static void ValidateBufferSize(int bufferSize)
    {
        if (bufferSize < StreamingBlockSize
            || bufferSize > MaximumBufferSize
            || bufferSize % StreamingBlockSize != 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(bufferSize),
                $"Размер буфера должен находиться в диапазоне от {StreamingBlockSize} до {MaximumBufferSize} байт и быть кратен размеру блока {StreamingBlockSize}.");
        }
    }

    private static string PrepareOutputPath(string outputPath, out string temporaryPath)
    {
        string fullPath = Path.GetFullPath(outputPath);
        string directory = Path.GetDirectoryName(fullPath)
            ?? throw new ArgumentException("Не удалось определить каталог выходного файла.", nameof(outputPath));
        Directory.CreateDirectory(directory);
        temporaryPath = Path.Combine(
            directory,
            $".{Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp");
        return fullPath;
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
        catch
        {
        }
    }

    private sealed record StreamingParsedContainer(
        FileContainerMetadata Metadata,
        long CiphertextOffset,
        long CiphertextLength);
}
