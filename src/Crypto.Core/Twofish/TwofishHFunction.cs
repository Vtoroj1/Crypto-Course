namespace Crypto.Core.Twofish;

internal static class TwofishHFunction
{
    private const uint ByteMask = 0xFF;

    public static uint Compute(uint input, ReadOnlySpan<uint> keyWords)
    {
        ValidateKeyWordCount(keyWords.Length);

        Span<byte> substituted = stackalloc byte[4];
        for (int byteIndex = 0; byteIndex < 4; byteIndex++)
        {
            byte inputByte = (byte)((input >> (8 * byteIndex)) & ByteMask);
            substituted[byteIndex] = ComputeSubstitutedByte(byteIndex, inputByte, keyWords);
        }

        return TwofishMds.Multiply(substituted);
    }

    public static byte ComputeSubstitutedByte(
        int byteIndex,
        byte input,
        ReadOnlySpan<uint> keyWords)
    {
        if ((uint)byteIndex >= 4)
        {
            throw new ArgumentOutOfRangeException(nameof(byteIndex));
        }

        ValidateKeyWordCount(keyWords.Length);

        byte value = input;

        if (keyWords.Length == 4)
        {
            value = (byte)(ApplyQ(value, byteIndex, Stage.Four) ^ GetWordByte(keyWords[3], byteIndex));
        }

        if (keyWords.Length >= 3)
        {
            value = (byte)(ApplyQ(value, byteIndex, Stage.Three) ^ GetWordByte(keyWords[2], byteIndex));
        }

        value = (byte)(ApplyQ(value, byteIndex, Stage.One) ^ GetWordByte(keyWords[1], byteIndex));
        value = (byte)(ApplyQ(value, byteIndex, Stage.Zero) ^ GetWordByte(keyWords[0], byteIndex));

        return byteIndex switch
        {
            0 => TwofishQPermutations.Q1(value),
            1 => TwofishQPermutations.Q0(value),
            2 => TwofishQPermutations.Q1(value),
            3 => TwofishQPermutations.Q0(value),
            _ => throw new ArgumentOutOfRangeException(nameof(byteIndex))
        };
    }

    private static byte ApplyQ(byte value, int byteIndex, Stage stage)
    {
        bool useQ1 = stage switch
        {
            Stage.Four => byteIndex is 0 or 3,
            Stage.Three => byteIndex is 0 or 1,
            Stage.One => byteIndex is 1 or 3,
            Stage.Zero => byteIndex is 2 or 3,
            _ => throw new ArgumentOutOfRangeException(nameof(stage))
        };

        return useQ1
            ? TwofishQPermutations.Q1(value)
            : TwofishQPermutations.Q0(value);
    }

    private static byte GetWordByte(uint word, int byteIndex) =>
        (byte)((word >> (8 * byteIndex)) & ByteMask);

    private static void ValidateKeyWordCount(int count)
    {
        if (count is < 2 or > 4)
        {
            throw new ArgumentOutOfRangeException(
                nameof(count),
                "Функция h принимает список ровно из 2, 3 или 4 слов.");
        }
    }

    private enum Stage
    {
        Four,
        Three,
        One,
        Zero
    }
}
