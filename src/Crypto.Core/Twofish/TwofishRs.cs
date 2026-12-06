namespace Crypto.Core.Twofish;

internal static class TwofishRs
{
    private static readonly byte[,] Matrix =
    {
        { 0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E },
        { 0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5 },
        { 0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19 },
        { 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03 }
    };

    public static uint MultiplyToWord(ReadOnlySpan<byte> input)
    {
        if (input.Length != 8)
        {
            throw new ArgumentException("Для RS-преобразования требуется ровно восемь байтов.", nameof(input));
        }

        Span<byte> output = stackalloc byte[4];

        for (int row = 0; row < 4; row++)
        {
            byte value = 0;
            for (int column = 0; column < 8; column++)
            {
                value ^= TwofishField.Multiply(
                    Matrix[row, column],
                    input[column],
                    TwofishField.RsReductionPolynomial);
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
        var copy = new byte[4, 8];
        Array.Copy(Matrix, copy, Matrix.Length);
        return copy;
    }
}
