namespace Crypto.Core.Twofish;

internal static class TwofishField
{
    public const byte MdsReductionPolynomial = 0x69;

    public const byte RsReductionPolynomial = 0x4D;

    public static byte Multiply(byte left, byte right, byte reductionPolynomial = MdsReductionPolynomial)
    {
        int a = left;
        int b = right;
        int result = 0;

        for (int bit = 0; bit < 8; bit++)
        {
            if ((b & 1) != 0)
            {
                result ^= a;
            }

            bool hasHighBit = (a & 0x80) != 0;
            a = (a << 1) & 0xFF;
            if (hasHighBit)
            {
                a ^= reductionPolynomial;
            }

            b >>= 1;
        }

        return (byte)result;
    }
}
