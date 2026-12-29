using LibSsh2CS.Transport;
using LibSsh2CS.UnitTests.Session;

namespace LibSsh2CS.UnitTests.UserAuth;

public class AuthResponseTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("password")]
    [InlineData("publickey")]
    [InlineData("hostbased")]
    [InlineData("keyboard-interactive")]
    public async Task DirectAuthentication_CapturesBannerDuringAnyStage(string method)
    {
        using var server = new MockSshServer();
        await using var session = new SshSession();
        await HandshakeAsync(session, server);
        OpenSshKey key = SshPemParser.ParseOpenSshPrivateKey(FixtureLoader.LoadBytes("ed25519_plain_key"), null);
        Task auth = method switch
        {
            "password" => session.AuthenticateWithPasswordAsync("user", "pass", cancellationToken: Token),
            "publickey" => session.AuthenticateWithPublicKeyAsync("user", key, Token),
            "hostbased" => session.AuthenticateWithHostBasedAsync("user", key, "host", "local", Token),
            "keyboard-interactive" => session.AuthenticateWithKeyboardInteractiveAsync("user",
                (_, _, _, _) => Task.FromResult(Array.Empty<string>()), Token),
            _ => throw new ArgumentOutOfRangeException(nameof(method)),
        };
        using RawPacket initial = await server.ServerPacketReader!.ReadPacketAsync(Token);
        Assert.Equal(PacketType.UserauthRequest, initial.Type);
        if (method is "publickey" or "keyboard-interactive")
        {
            byte[] challenge = method == "publickey"
                ? [PacketType.UserauthPkOk, 0, 0, 0, 11, .. "ssh-ed25519"u8, 0, 0, 0, 51, .. key.PublicKeyBlob]
                : [PacketType.UserauthInfoRequest, .. new byte[16]];
            await server.ServerPacketWriter!.WritePacketAsync(challenge[0], challenge, Token);
            using RawPacket second = await server.ServerPacketReader.ReadPacketAsync(Token);
            Assert.Equal(method == "publickey" ? PacketType.UserauthRequest : PacketType.UserauthInfoResponse, second.Type);
        }

        byte[] banner = [PacketType.UserauthBanner, 0, 0, 0, 2, .. "Hi"u8, 0, 0, 0, 0];
        await server.ServerPacketWriter!.WritePacketAsync(PacketType.UserauthBanner, banner, Token);
        await server.ServerPacketWriter.WriteControlPacketAsync(PacketType.UserauthSuccess, Token);
        await auth;

        Assert.True(session.IsAuthenticated);
        Assert.Equal("Hi", await session.GetBannerAsync(Token));
        Assert.False(session.Queue!.TryTakeStashed(PacketType.UserauthBanner, out _));
    }

    [Theory]
    [InlineData("ed25519_plain_key", "ssh-ed25519")]
    [InlineData("ecdsa_p256_plain_key", "ecdsa-sha2-nistp256")]
    [InlineData("rsa_plain_key", "rsa-sha2-512")]
    public async Task SignerUnsupported_RetriesOnlyUpgradedRsa_AndOnlyOnce(string fixture, string algorithm)
    {
        using var server = new MockSshServer();
        await using var session = new SshSession();
        await HandshakeAsync(session, server);
        session.SetServerSignatureAlgorithmsForTest(["rsa-sha2-512"]);
        byte[] blob = SshPemParser.ParseOpenSshPrivateKey(FixtureLoader.LoadBytes(fixture), null).PublicKeyBlob;
        var attempted = new List<string>();
        var error = new SshException(SshErrorCode.AlgoUnsupported, "Unsupported by signer");
        long before = session.OutboundPackets;
        Task auth = session.AuthenticateWithPublicKeyAsync("user", blob, (_, name, _) =>
        {
            attempted.Add(name);
            throw error;
        }, Token);

        using RawPacket probe = await server.ServerPacketReader!.ReadPacketAsync(Token);
        Assert.Equal(PacketType.UserauthRequest, probe.Type);
        await server.ServerPacketWriter!.WriteControlPacketAsync(PacketType.UserauthPkOk, Token);
        bool rsa = algorithm == "rsa-sha2-512";
        if (rsa)
        {
            using RawPacket retry = await server.ServerPacketReader.ReadPacketAsync(Token);
            Assert.Equal(PacketType.UserauthRequest, retry.Type);
            await server.ServerPacketWriter.WriteControlPacketAsync(PacketType.UserauthPkOk, Token);
        }
        else
        {
            // A spurious retry would consume this rejection and mask the signer error.
            await server.ServerPacketWriter.WritePacketAsync(PacketType.UserauthFailure,
                new byte[] { PacketType.UserauthFailure, 0, 0, 0, 0, 0 }, Token);
        }

        SshException ex = await Assert.ThrowsAsync<SshException>(() => auth);
        Assert.Equal(SshErrorCode.PublicKeyUnverified, ex.ErrorCode);
        Assert.Same(error, ex.InnerException);
        Assert.Equal(rsa ? [algorithm, "ssh-rsa"] : new[] { algorithm }, attempted);
        Assert.Equal(rsa ? 2 : 1, session.OutboundPackets - before);
    }

    private static async Task HandshakeAsync(SshSession session, MockSshServer server)
    {
        Task run = server.RunAsync("SSH-2.0-LibSsh2CS_" + LibSsh2Version.Version, Token);
        await session.HandshakeAsync(new DuplexPipeFromPipes(server.ClientReader, server.ClientWriter),
            (_, _, _) => Task.FromResult(true), Token);
        await run;
    }
}
