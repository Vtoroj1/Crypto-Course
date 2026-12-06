namespace Crypto.Core.Twofish;

internal static class TwofishQPermutations
{
    private static readonly byte[] Q0Table = Build(
        t0: [0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4],
        t1: [0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD],
        t2: [0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1],
        t3: [0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA]);

    private static readonly byte[] Q1Table = Build(
        t0: [0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5],
        t1: [0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8],
        t2: [0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF],
        t3: [0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA]);

    public static byte Q0(byte value) => Q0Table[value];

    public static byte Q1(byte value) => Q1Table[value];

    public static byte[] GetQ0Table() => (byte[])Q0Table.Clone();

    public static byte[] GetQ1Table() => (byte[])Q1Table.Clone();

    private static byte[] Build(
        ReadOnlySpan<byte> t0,
        ReadOnlySpan<byte> t1,
        ReadOnlySpan<byte> t2,
        ReadOnlySpan<byte> t3)
    {
        ValidateNibbleSBox(t0, nameof(t0));
        ValidateNibbleSBox(t1, nameof(t1));
        ValidateNibbleSBox(t2, nameof(t2));
        ValidateNibbleSBox(t3, nameof(t3));

        var result = new byte[256];

        for (int value = 0; value < result.Length; value++)
        {
            int a0 = value >> 4;
            int b0 = value & 0x0F;

            int a1 = a0 ^ b0;
            int b1 = a0 ^ RotateRight4(b0, 1) ^ ((a0 << 3) & 0x0F);

            int a2 = t0[a1];
            int b2 = t1[b1];

            int a3 = a2 ^ b2;
            int b3 = a2 ^ RotateRight4(b2, 1) ^ ((a2 << 3) & 0x0F);

            int a4 = t2[a3];
            int b4 = t3[b3];

            result[value] = (byte)((b4 << 4) | a4);
        }

        return result;
    }

    private static int RotateRight4(int value, int count)
    {
        count &= 3;
        return ((value >> count) | (value << (4 - count))) & 0x0F;
    }

    private static void ValidateNibbleSBox(ReadOnlySpan<byte> table, string parameterName)
    {
        if (table.Length != 16)
        {
            throw new ArgumentException("4-битный S-блок должен содержать ровно 16 значений.", parameterName);
        }

        foreach (byte value in table)
        {
            if (value > 0x0F)
            {
                throw new ArgumentException("Значения 4-битного S-блока должны находиться в диапазоне от 0 до 15.", parameterName);
            }
        }
    }
}
