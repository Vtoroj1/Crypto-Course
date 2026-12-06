namespace Crypto.Core.Twofish;

internal static class TwofishMds
{
    private static readonly byte[,] Matrix =
    {
        { 0x01, 0xEF, 0x5B, 0x5B },
        { 0x5B, 0xEF, 0xEF, 0x01 },
        { 0xEF, 0x5B, 0x01, 0xEF },
        { 0xEF, 0x01, 0xEF, 0x5B }
    };

    public static uint Multiply(ReadOnlySpan<byte> input)
    {
        if (input.Length != 4)
        {
            throw new ArgumentException("Для MDS-преобразования требуется ровно четыре байта.", nameof(input));
        }

        Span<byte> output = stackalloc byte[4];

        for (int row = 0; row < 4; row++)
        {
            byte value = 0;
            for (int column = 0; column < 4; column++)
            {
                value ^= TwofishField.Multiply(Matrix[row, column], input[column]);
            }

            output[row] = value;
        }

        return (uint)output[0]
            | ((uint)output[1] << 8)
            | ((uint)output[2] << 16)
            | ((uint)output[3] << 24);
    }

    public static byte[,] GetMatrix()
    {
        var copy = new byte[4, 4];
        Array.Copy(Matrix, copy, Matrix.Length);
        return copy;
    }
}
