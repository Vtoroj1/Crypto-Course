using Crypto.Core.Files;
using Xunit;

namespace Crypto.Tests.Files;

public sealed class HkdfSha256Tests
{
    [Fact]
    public void DeriveKey_MatchesRfc5869TestCaseOne()
    {
        byte[] ikm = Enumerable.Repeat((byte)0x0b, 22).ToArray();
        byte[] salt = Convert.FromHexString("000102030405060708090A0B0C");
        byte[] info = Convert.FromHexString("F0F1F2F3F4F5F6F7F8F9");

        byte[] actual = HkdfSha256.DeriveKey(ikm, salt, info, 42);

        Assert.Equal(
            Convert.FromHexString("3CB25F25FAACD57A90434F64D0362F2A2D2D0A90CF1A5A4C5DB02D56ECC4C5BF34007208D5B887185865"),
            actual);
    }
}
