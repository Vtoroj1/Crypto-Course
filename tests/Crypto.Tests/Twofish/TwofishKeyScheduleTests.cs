using Crypto.Core.Twofish;
using Xunit;

namespace Crypto.Tests.Twofish;

public sealed class TwofishKeyScheduleTests
{
    [Fact]
    public void Zero128BitKey_ProducesAllFortyPublishedSubkeys()
    {
        uint[] expected =
        [
            0x52C54DDE, 0x11F0626D, 0x7CAC9D4A, 0x4D1B4AAA,
            0xB7B83A10, 0x1E7D0BEB, 0xEE9C341F, 0xCFE14BE4,
            0xF98FFEF9, 0x9C5B3C17, 0x15A48310, 0x342A4D81,
            0x424D89FE, 0xC14724A7, 0x311B834C, 0xFDE87320,
            0x3302778F, 0x26CD67B4, 0x7A6C6362, 0xC2BAF60E,
            0x3411B994, 0xD972C87F, 0x84ADB1EA, 0xA7DEE434,
            0x54D2960F, 0xA2F7CAA8, 0xA6B8FF8C, 0x8014C425,
            0x6A748D1C, 0xEDBAF720, 0x928EF78C, 0x0338EE13,
            0x9949D6BE, 0xC8314176, 0x07C07D68, 0xECAE7EA7,
            0x1FE71844, 0x85C05C89, 0xF298311E, 0x696EA672
        ];

        using TwofishKeySchedule schedule = TwofishKeySchedule.Create(new byte[16]);

        Assert.Equal(40, schedule.Subkeys.Length);
        Assert.Equal(expected, schedule.Subkeys.ToArray());
    }

    [Fact]
    public void Published192BitKey_ProducesAllFortyPublishedSubkeys()
    {
        byte[] key = Convert.FromHexString(
            "0123456789ABCDEFFEDCBA98765432100011223344556677");

        uint[] expected =
        [
            0x38394A24, 0xC36D1175, 0xE802528F, 0x219BFEB4,
            0xB9141AB4, 0xBD3E70CD, 0xAF609383, 0xFD36908A,
            0x03EFB931, 0x1D2EE7EC, 0xA7489D55, 0x6E44B6E8,
            0x714AD667, 0x653AD51F, 0xB6315B66, 0xB27C05AF,
            0xA06C8140, 0x9853D419, 0x4016E346, 0x8D1C0DD4,
            0xF05480BE, 0xB6AF816F, 0x2D7DC789, 0x45B7BD3A,
            0x57F8A163, 0x2BEFDA69, 0x26AE7271, 0xC2900D79,
            0xED323794, 0x3D3FFD80, 0x5DE68E49, 0x9C3D2478,
            0xDF326FE3, 0x5911F70D, 0xC229F13B, 0xB1364772,
            0x4235364D, 0x0CEC363A, 0x57C8DD1F, 0x6A1AD61E
        ];

        using TwofishKeySchedule schedule = TwofishKeySchedule.Create(key);

        Assert.Equal(expected, schedule.Subkeys.ToArray());
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void KeySchedule_AlwaysProducesFortySubkeysAndFourBijectiveSBoxes(int keyLength)
    {
        byte[] key = Enumerable.Range(0, keyLength).Select(value => (byte)value).ToArray();
        using TwofishKeySchedule schedule = TwofishKeySchedule.Create(key);

        Assert.Equal(40, schedule.Subkeys.Length);

        for (int i = 0; i < 4; i++)
        {
            byte[] table = schedule.SBoxes.GetTable(i);
            Assert.Equal(256, table.Length);
            Assert.Equal(256, table.Distinct().Count());
        }
    }

    [Fact]
    public void Zero128BitKey_GFunctionMatchesPublishedIntermediateValues()
    {
        using TwofishKeySchedule schedule = TwofishKeySchedule.Create(new byte[16]);

        Assert.Equal(0xC06D4949u, schedule.SBoxes.ComputeG(0x52C54DDEu));
        Assert.Equal(0x41B9BFC1u, schedule.SBoxes.ComputeG(0xF0626D11u));
    }

    [Fact]
    public void Zero128BitKey_RoundFunctionMatchesPublishedRoundZeroValues()
    {
        using TwofishKeySchedule schedule = TwofishKeySchedule.Create(new byte[16]);

        TwofishFOutput result = TwofishRoundFunction.Compute(
            0x52C54DDEu,
            0x11F0626Du,
            round: 0,
            schedule);

        Assert.Equal(0xFBB70803u, result.First);
        Assert.Equal(0xE03C04E2u, result.Second);
    }

    [Fact]
    public void KeySchedule_RejectsUnsupportedKeyLength()
    {
        Assert.Throws<ArgumentException>(() => TwofishKeySchedule.Create(new byte[15]));
        Assert.Throws<ArgumentException>(() => TwofishKeySchedule.Create(new byte[33]));
    }

    [Fact]
    public void KeySchedule_ClearsSubkeysAndSBoxesOnDispose()
    {
        TwofishKeySchedule schedule = TwofishKeySchedule.Create(new byte[16]);
        TwofishSBoxes sBoxes = schedule.SBoxes;

        schedule.Dispose();

        Assert.Throws<ObjectDisposedException>(() => _ = schedule.Subkeys.Length);
        Assert.Throws<ObjectDisposedException>(() => sBoxes.ComputeG(0));
    }
}
