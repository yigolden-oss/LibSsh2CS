using System.Buffers.Binary;
using System.IO.Pipelines;

using LibSsh2CS.Transport;
using LibSsh2CS.UnitTests;

namespace LibSsh2CS.IntegrationTests.Session;

/// <summary>
/// Drive complete encrypted sessions with a peer that can delay replies or
/// withhold consumption of a client frame until several replies are ready.
/// </summary>
public sealed class EncryptedSessionOrderingTests
{
    private const string Host = "127.0.0.1";
    private const int Port = 23456;
    private static readonly TimeSpan s_limit = TimeSpan.FromSeconds(10);

    [Fact]
    public async Task CanceledEnvironmentRequest_LateSuccessCannotApproveDeniedCommand()
    {
        await using var peer = new Peer();
        await peer.ConnectAsync();
        SshChannel channel = await peer.OpenAsync();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(peer.Token);
        Task env = channel.SetEnvAsync("LANG", "C", stop.Token);
        await peer.ExpectAsync(PacketType.ChannelRequest);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => env);

        await peer.Writer.WriteChannelControlPacketAsync(PacketType.ChannelSuccess, channel.LocalId, peer.Token);
        Task exec = channel.ExecAsync("test-command", peer.Token);
        await peer.ExpectAsync(PacketType.ChannelRequest);
        Assert.False(exec.IsCompleted);
        await peer.Writer.WriteChannelControlPacketAsync(PacketType.ChannelFailure, channel.LocalId, peer.Token);
        SshException ex = await Assert.ThrowsAsync<SshException>(() => exec);
        Assert.Equal(SshErrorCode.ChannelRequestDenied, ex.ErrorCode);
    }

    [Fact]
    public async Task CanceledForward_LatePortAssignmentCannotCompleteTheNextRequest()
    {
        await using var peer = new Peer();
        await peer.ConnectAsync();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(peer.Token);
        Task<SshListener> canceled = peer.Session.ListenForwardAsync(Host, 0, cancellationToken: stop.Token);
        await peer.ExpectAsync(PacketType.GlobalRequest);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled);

        await peer.AssignPortAsync(Port);
        Task<SshListener> next = peer.Session.ListenForwardAsync(Host, 0, cancellationToken: peer.Token);
        await peer.ExpectAsync(PacketType.GlobalRequest);
        Assert.False(next.IsCompleted);
        await peer.AssignPortAsync(Port + 1);
        Assert.Equal(Port + 1, (await next).BoundPort);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Forward_OverlapsChannelRead_ReceivesReplyOnEitherSideOfFlush(bool earlyReply)
    {
        await using var peer = new Peer(backpressure: earlyReply);
        await peer.ConnectAsync();
        SshChannel channel = await peer.OpenAsync();
        byte[] data = new byte[1];
        Task<int> read = channel.ReadAsync(data, peer.Token).AsTask();
        Task<SshListener> listen = peer.Session.ListenForwardAsync(Host, 0, cancellationToken: peer.Token);
        if (earlyReply)
        {
            // The channel reader routes success before the client's flush returns.
            peer.CheckPendingFrame();
            await peer.AssignPortAsync(Port);
        }
        else
        {
            await peer.ExpectAsync(PacketType.GlobalRequest);
        }

        await peer.Writer.WriteChannelDataPacketAsync(0, channel.LocalId, new byte[] { 42 }, peer.Token);
        Assert.Equal(1, await read);
        Assert.Equal(42, data[0]);
        Assert.False(listen.IsCompleted);
        if (earlyReply)
        {
            await peer.ExpectAsync(PacketType.GlobalRequest);
        }
        else
        {
            // No channel operation remains to read this reply.
            await peer.AssignPortAsync(Port);
        }
        Assert.Equal(Port, (await listen).BoundPort);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(Port)]
    public async Task ForwardSuccess_ImmediatelyFollowedByOpen_ConfirmsFirstConnection(int requestedPort)
    {
        await using var peer = new Peer(backpressure: true);
        await peer.ConnectAsync();
        Task<SshListener> listen = peer.Session.ListenForwardAsync(Host, requestedPort, cancellationToken: peer.Token);
        peer.CheckPendingFrame();
        if (requestedPort == 0)
        {
            await peer.AssignPortAsync(Port);
        }
        else
        {
            await peer.Writer.WriteControlPacketAsync(PacketType.RequestSuccess, peer.Token);
        }

        int size = GlobalRequest.GetForwardExtraLength(Host);
        byte[] endpoints = new byte[2 * size];
        GlobalRequest.WriteForwardExtra(endpoints, (Host, Port));
        GlobalRequest.WriteForwardExtra(endpoints.AsSpan(size), (Host, 34567));
        byte[] open = SshChannel.BuildChannelOpenPayload("forwarded-tcpip", 7, 65536, 32768, endpoints);
        await peer.Writer.WritePacketAsync(PacketType.ChannelOpen, open, peer.Token);

        // Release the client send with both encrypted replies already buffered.
        await peer.ExpectAsync(PacketType.GlobalRequest);
        byte[] confirmation = await peer.ExpectAsync(PacketType.ChannelOpenConfirmation);
        Assert.Equal(7u, BinaryPrimitives.ReadUInt32BigEndian(confirmation.AsSpan(1)));
        SshListener listener = await listen;
        SshChannel accepted = await listener.AcceptAsync(peer.Token);
        Assert.Equal(7u, accepted.RemoteId);
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(16u)]
    public async Task OpenAndImmediateAdjustment_AllowWritingAllAdvertisedCredit(uint initial)
    {
        await using var peer = new Peer(backpressure: true);
        await peer.ConnectAsync();
        Task<SshChannel> open = peer.Session.OpenSessionAsync(peer.Token);
        peer.CheckPendingFrame();
        await peer.Writer.WriteChannelOpenConfirmationAsync(0, 7, initial, 32768, peer.Token);
        await peer.Writer.WriteWindowAdjustPacketAsync(0, 32, peer.Token);
        await peer.ExpectAsync(PacketType.ChannelOpen);

        SshChannel channel = await open;
        byte[] bytes = Enumerable.Range(0, (int)initial + 32).Select(n => (byte)n).ToArray();
        Task write = channel.WriteAsync(bytes, peer.Token);
        byte[] received = await peer.ExpectAsync(PacketType.ChannelData);
        Assert.Equal(bytes, received[9..]);
        await write;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OutputStopsDuringEncryptedWrite_NoSuccessfulWriteOrRetry(bool cancel)
    {
        await using var peer = new Peer(backpressure: true);
        await peer.ConnectAsync();
        SshChannel channel = await peer.OpenAsync();
        Task write = channel.WriteAsync("once"u8.ToArray(), peer.Token);
        peer.CheckPendingFrame();
        Assert.False(write.IsCompleted);
        if (cancel)
        {
            peer.Output.CancelPendingFlush();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => write);
        }
        else
        {
            await peer.Server.ServerReader.CompleteAsync();
            SshException ex = await Assert.ThrowsAsync<SshException>(() => write);
            Assert.Equal(SshErrorCode.SocketSend, ex.ErrorCode);
        }

        SshException retry = await Assert.ThrowsAsync<SshException>(
            () => channel.WriteAsync("next"u8.ToArray(), peer.Token));
        Assert.Equal(SshErrorCode.SocketSend, retry.ErrorCode);
    }

    private sealed class Peer(bool backpressure = false) : IDuplexPipe, IAsyncDisposable
    {
        private readonly CancellationTokenSource _stop = CancellationTokenSource.CreateLinkedTokenSource(
            TestContext.Current.CancellationToken);

        public MockSshServer Server { get; } = new(backpressure
            ? new PipeOptions(pauseWriterThreshold: 1, resumeWriterThreshold: 1) : null);
        public SshSession Session { get; } = new();
        public PipeReader Input => Server.ClientReader;
        public PipeWriter Output => Server.ClientWriter;
        public PacketWriter Writer => Server.ServerPacketWriter!;
        public CancellationToken Token => _stop.Token;

        public async Task ConnectAsync()
        {
            _stop.CancelAfter(s_limit);
            Task server = Server.RunAsync("SSH-2.0-LibSsh2CS_" + LibSsh2Version.Version, Token);
            Task client = Session.HandshakeAsync(this,
                (key, _, _) => Task.FromResult(key.Span.SequenceEqual(Server.HostKeyBlob)), Token);
            await Task.WhenAll(client, server);
            Task auth = Session.AuthenticateWithPasswordAsync("test", "password", cancellationToken: Token);
            await ExpectAsync(PacketType.UserauthRequest);
            await Writer.WriteControlPacketAsync(PacketType.UserauthSuccess, Token);
            await auth;
        }

        public async Task<SshChannel> OpenAsync()
        {
            Task<SshChannel> open = Session.OpenSessionAsync(Token);
            await ExpectAsync(PacketType.ChannelOpen);
            await Writer.WriteChannelOpenConfirmationAsync(0, 7, 65536, 32768, Token);
            return await open;
        }

        public Task AssignPortAsync(int port)
        {
            byte[] success = new byte[5];
            success[0] = PacketType.RequestSuccess;
            BinaryPrimitives.WriteInt32BigEndian(success.AsSpan(1), port);
            return Writer.WritePacketAsync(PacketType.RequestSuccess, success, Token);
        }

        // Peek without consuming. With a one-byte backpressure threshold,
        // only ExpectAsync releases the client's corresponding flush.
        public void CheckPendingFrame()
        {
            Assert.True(Server.ServerReader.TryRead(out ReadResult result));
            Assert.False(result.Buffer.IsEmpty);
            Server.ServerReader.AdvanceTo(result.Buffer.Start, result.Buffer.Start);
        }

        public async Task<byte[]> ExpectAsync(int type)
        {
            using RawPacket packet = await Server.ServerPacketReader!.ReadPacketAsync(Token);
            Assert.Equal(type, packet.Type);
            return packet.Payload.ToArray();
        }

        public async ValueTask DisposeAsync()
        {
            // End the script and release backpressure on a final disconnect.
            await Server.ServerReader.CompleteAsync();
            await Session.DisposeAsync();
            if (Server.ServerPacketWriter is not null)
            {
                await Server.ServerPacketWriter.DisposeAsync();
            }
            if (Server.ServerPacketReader is not null)
            {
                await Server.ServerPacketReader.DisposeAsync();
            }
            Server.Dispose();
            _stop.Dispose();
        }
    }
}
