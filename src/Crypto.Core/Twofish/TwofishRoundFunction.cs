using System.Numerics;

namespace Crypto.Core.Twofish;

internal readonly record struct TwofishFOutput(uint First, uint Second);

internal static class TwofishRoundFunction
{
    public static TwofishFOutput Compute(
        uint input0,
        uint input1,
        int round,
        TwofishKeySchedule keySchedule)
    {
        ArgumentNullException.ThrowIfNull(keySchedule);
        if ((uint)round >= 16)
        {
            throw new ArgumentOutOfRangeException(nameof(round), "Номер раунда должен находиться в диапазоне 0..15.");
        }

        ReadOnlySpan<uint> subkeys = keySchedule.Subkeys;
        TwofishSBoxes sBoxes = keySchedule.SBoxes;

        uint t0 = sBoxes.ComputeG(input0);
        uint t1 = sBoxes.ComputeG(BitOperations.RotateLeft(input1, 8));

        uint f0 = unchecked(t0 + t1 + subkeys[2 * round + 8]);
        uint f1 = unchecked(t0 + 2u * t1 + subkeys[2 * round + 9]);

        return new TwofishFOutput(f0, f1);
    }
}
