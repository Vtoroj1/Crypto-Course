using System.Security.Cryptography;

namespace Crypto.Core.Padding;

public static class Paddings
{
    public static byte[] AddPadding(
        ReadOnlySpan<byte> data,
        int blockSize,
        PaddingScheme paddingScheme)
    {
        ValidateBlockSize(blockSize);

        if (paddingScheme == PaddingScheme.None)
        {
            if (data.Length % blockSize != 0)
            {
                throw new ArgumentException(
                    $"При PaddingScheme.None длина данных должна быть кратна размеру блока ({blockSize}).",
                    nameof(data));
            }

            return data.ToArray();
        }

        if ((paddingScheme is PaddingScheme.AnsiX923 or PaddingScheme.PKCS7 or PaddingScheme.ISO10126)
            && blockSize > byte.MaxValue)
        {
            throw new ArgumentOutOfRangeException(
                nameof(blockSize),
                "Выбранная схема набивки поддерживает размер блока не более 255 байт.");
        }

        int paddingLength = blockSize - (data.Length % blockSize);
        byte[] result = new byte[checked(data.Length + paddingLength)];
        data.CopyTo(result);

        switch (paddingScheme)
        {
            case PaddingScheme.Zeros:
                break;

            case PaddingScheme.AnsiX923:
                result[^1] = (byte)paddingLength;
                break;

            case PaddingScheme.PKCS7:
                result.AsSpan(data.Length, paddingLength).Fill((byte)paddingLength);
                break;

            case PaddingScheme.ISO10126:
                if (paddingLength > 1)
                {
                    RandomNumberGenerator.Fill(result.AsSpan(data.Length, paddingLength - 1));
                }

                result[^1] = (byte)paddingLength;
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(paddingScheme), paddingScheme, "Неизвестная схема набивки.");
        }

        return result;
    }

    public static byte[] RemovePadding(
        ReadOnlySpan<byte> data,
        int blockSize,
        PaddingScheme paddingScheme)
    {
        ValidateBlockSize(blockSize);

        if (data.Length % blockSize != 0)
        {
            throw new ArgumentException(
                $"Длина дополненных данных должна быть кратна размеру блока ({blockSize}).",
                nameof(data));
        }

        if (paddingScheme == PaddingScheme.None)
        {
            return data.ToArray();
        }

        if (data.IsEmpty)
        {
            throw new InvalidOperationException("Невозможно удалить набивку из пустого массива.");
        }

        int dataLength = paddingScheme switch
        {
            PaddingScheme.Zeros => RemoveZeros(data),
            PaddingScheme.AnsiX923 => RemoveAnsiX923(data, blockSize),
            PaddingScheme.PKCS7 => RemovePkcs7(data, blockSize),
            PaddingScheme.ISO10126 => RemoveIso10126(data, blockSize),
            _ => throw new ArgumentOutOfRangeException(nameof(paddingScheme), paddingScheme, "Неизвестная схема набивки.")
        };

        return data[..dataLength].ToArray();
    }

    private static int RemoveZeros(ReadOnlySpan<byte> data)
    {
        int end = data.Length - 1;
        while (end >= 0 && data[end] == 0)
        {
            end--;
        }

        return end + 1;
    }

    private static int RemoveAnsiX923(ReadOnlySpan<byte> data, int blockSize)
    {
        int paddingLength = ReadAndValidateLength(data, blockSize, "ANSI X9.23");
        int firstPaddingByte = data.Length - paddingLength;

        for (int i = firstPaddingByte; i < data.Length - 1; i++)
        {
            if (data[i] != 0)
            {
                throw new InvalidOperationException(
                    $"Некорректная набивка ANSI X9.23: байт {i} должен быть равен 0.");
            }
        }

        return firstPaddingByte;
    }

    private static int RemovePkcs7(ReadOnlySpan<byte> data, int blockSize)
    {
        int paddingLength = ReadAndValidateLength(data, blockSize, "PKCS#7");
        int mismatch = 0;

        for (int i = data.Length - paddingLength; i < data.Length; i++)
        {
            mismatch |= data[i] ^ paddingLength;
        }

        if (mismatch != 0)
        {
            throw new InvalidOperationException("Некорректная набивка PKCS#7: байты набивки не совпадают.");
        }

        return data.Length - paddingLength;
    }

    private static int RemoveIso10126(ReadOnlySpan<byte> data, int blockSize)
    {
        int paddingLength = ReadAndValidateLength(data, blockSize, "ISO 10126");
        return data.Length - paddingLength;
    }

    private static int ReadAndValidateLength(ReadOnlySpan<byte> data, int blockSize, string schemeName)
    {
        int paddingLength = data[^1];
        if (paddingLength == 0 || paddingLength > blockSize || paddingLength > data.Length)
        {
            throw new InvalidOperationException(
                $"Некорректная набивка {schemeName}: длина набивки {paddingLength}, размер блока {blockSize}.");
        }

        return paddingLength;
    }

    private static void ValidateBlockSize(int blockSize)
    {
        if (blockSize <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(blockSize), "Размер блока должен быть положительным.");
        }
    }
}
