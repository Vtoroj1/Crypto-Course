namespace Crypto.Client.Security;

public static class KeyHex
{
    private static readonly int[] SupportedKeySizesBits = [128, 192, 256];

    public static byte[] Parse(string value, int expectedKeySizeBits)
    {
        ArgumentNullException.ThrowIfNull(value);

        if (!SupportedKeySizesBits.Contains(expectedKeySizeBits))
        {
            throw new ArgumentOutOfRangeException(
                nameof(expectedKeySizeBits), "Допустимые размеры ключа: 128, 192 или 256 бит.");
        }

        string normalized = new(value
            .Where(character => !char.IsWhiteSpace(character) && character != '-')
            .ToArray());

        if (normalized.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            normalized = normalized[2..];
        }

        int expectedHexLength = expectedKeySizeBits / 4;
        if (normalized.Length != expectedHexLength)
        {
            throw new FormatException(
                $"Для ключа {expectedKeySizeBits} бит требуется {expectedHexLength} шестнадцатеричных символов; " +
                $"получено: {normalized.Length}.");
        }

        try
        {
            return Convert.FromHexString(normalized);
        }
        catch (FormatException exception)
        {
            throw new FormatException("Ключ должен содержать только шестнадцатеричные символы 0-9 и A-F.", exception);
        }
    }

    public static string ToHex(ReadOnlySpan<byte> key) => Convert.ToHexString(key);
}
