using System.Buffers.Binary;
using System.IO.Pipelines;

using LibSsh2CS.Transport;
using LibSsh2CS.UnitTests.Transport;

using Microsoft.Extensions.Time.Testing;

namespace LibSsh2CS.UnitTests.Channel;

public class ForwardingOrderingTests
{
    private const string Host = "127.0.0.1";
    private const int Port = 8123;
    private static CancellationToken Token => TestContext.Current.CancellationToken;
    private static readonly TimeSpan s_limit = TimeSpan.FromSeconds(3);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task KeepAlive_DoesNotConsumeForwardReplyOrWaitForItsOwn(bool success)
    {
        using var h = new ChannelTestHarness();
        SshSession session = h.CreateSession();
        session.ConfigureKeepAlive(true, 5);
        Assert.Equal(5, await session.SendKeepAliveAsync(Token).AsTask().WaitAsync(s_limit, Token));
        await ExpectAsync(h, PacketType.GlobalRequest);

        await h.FeedInboundAsync(success ? Success() : Failure(), Success(Port));
        h.CompleteInbound();
        SshListener listener = await session.ListenForwardAsync(Host, 0, cancellationToken: Token);
        Assert.Equal(Port, listener.BoundPort);
        await listener.DisposeAsync();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CanceledListen_LateSuccessDoesNotCompleteNextListen(bool secondSucceeds)
    {
        using var h = new ChannelTestHarness();
        SshSession session = h.CreateSession();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Token);
        Task<SshListener> abandoned = session.ListenForwardAsync(Host, 0, cancellationToken: stop.Token);
        await ExpectAsync(h, PacketType.GlobalRequest);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => abandoned);

        await h.FeedInboundAsync(Success(Port));
        Task<SshListener> next = session.ListenForwardAsync(Host, 0, cancellationToken: Token);
        Assert.False(next.IsCompleted);
        await ExpectAsync(h, PacketType.GlobalRequest);
        await h.FeedInboundAsync(secondSucceeds ? Success(Port + 1) : Failure());
        h.CompleteInbound();

        if (secondSucceeds)
        {
            SshListener listener = await next;
            Assert.Equal(Port + 1, listener.BoundPort);
            await listener.DisposeAsync();
        }
        else
        {
            SshException ex = await Assert.ThrowsAsync<SshException>(() => next);
            Assert.Equal(SshErrorCode.RequestDenied, ex.ErrorCode);
        }
        Assert.Null(session.TryGetListener(Host, Port));
    }

    [Fact]
    public async Task Accept_WithoutAnotherReader_HandlesFirstConnectionAndCancellation()
    {
        using var h = new ChannelTestHarness();
        SshSession session = h.CreateSession();
        SshListener listener = await ListenAsync(h, session);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Token);
        Task<SshChannel> canceled = listener.AcceptAsync(stop.Token);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled);

        Task<SshChannel> accept = listener.AcceptAsync(Token);
        await h.FeedInboundAsync(Open(7));
        SshChannel channel = await accept.WaitAsync(s_limit, Token);
        Assert.Equal(7u, channel.RemoteId);
        await ExpectAsync(h, PacketType.ChannelOpenConfirmation);
        await listener.DisposeAsync();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Listen_TakesOverFromActiveChannelReader(bool cancelReader)
    {
        using var h = new ChannelTestHarness();
        SshSession session = h.CreateSession();
        SshChannel channel = h.CreateChannel();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Token);
        Task<int> read = channel.ReadAsync(new byte[1], stop.Token).AsTask();
        Task<SshListener> listen = session.ListenForwardAsync(Host, 0, cancellationToken: Token);
        await ExpectAsync(h, PacketType.GlobalRequest);
        if (cancelReader)
        {
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => read);
        }
        else
        {
            await h.FeedInboundAsync(Frame(ChannelTestHarness.BuildChannelDataPayload(channel.LocalId, [1])));
            Assert.Equal(1, await read);
        }

        await h.FeedInboundAsync(Success(Port));
        SshListener listener = await listen.WaitAsync(s_limit, Token);
        Assert.Equal(Port, listener.BoundPort);
        await listener.DisposeAsync();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CancelActiveAccept_HandoffPreservesPartialGlobalReply(bool cancelPipeRead)
    {
        using var h = new ChannelTestHarness();
        SshSession session = h.CreateSession();
        SshListener listener = await ListenAsync(h, session);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Token);
        // Preload the partial length prefix so AcceptAsync examines it
        // synchronously before parking for the rest of the frame.
        byte[] success = Success(Port + 1);
        await h.FeedInboundAsync(success[..3]);
        Task<SshChannel> accept = listener.AcceptAsync(stop.Token);
        Task<SshListener> listen = session.ListenForwardAsync(Host, 0, cancellationToken: Token);
        await ExpectAsync(h, PacketType.GlobalRequest);
        if (cancelPipeRead)
        {
            h.ClientReader.CancelPendingRead();
        }
        else
        {
            await stop.CancelAsync();
        }

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => accept.WaitAsync(s_limit, Token));
        await h.FeedInboundAsync(success[3..]);
        Assert.Equal(Port + 1, (await listen.WaitAsync(s_limit, Token)).BoundPort);
        await session.DisposeAsync();
    }

    [Fact]
    public async Task GlobalTimeout_DoesNotCancelIdleAcceptOrShiftTheNextReply()
    {
        using var h = new ChannelTestHarness();
        SshSession session = h.CreateSession();
        SshListener first = await ListenAsync(h, session);
        var clock = new FakeTimeProvider();
        h.Queue.TimeProvider = clock;
        h.Queue.ReadTimeout = TimeSpan.FromSeconds(1);

        Task<SshChannel> accept = first.AcceptAsync(Token);
        Task<SshListener> expired = session.ListenForwardAsync(Host, 0, cancellationToken: Token);
        await ExpectAsync(h, PacketType.GlobalRequest);
        clock.Advance(TimeSpan.FromSeconds(2));
        SshException ex = await Assert.ThrowsAsync<SshException>(() => expired.WaitAsync(s_limit, Token));
        Assert.Equal(SshErrorCode.Timeout, ex.ErrorCode);
        Assert.False(accept.IsCompleted);

        Task<SshListener> next = session.ListenForwardAsync(Host, 0, cancellationToken: Token);
        await ExpectAsync(h, PacketType.GlobalRequest);
        await h.FeedInboundAsync(Success(Port + 1), Success(Port + 2), Open(7));
        Assert.Equal(Port + 2, (await next.WaitAsync(s_limit, Token)).BoundPort);
        Assert.Null(session.TryGetListener(Host, Port + 1));
        Assert.Equal(7u, (await accept.WaitAsync(s_limit, Token)).RemoteId);
        await session.DisposeAsync();
    }

    [Fact]
    public async Task Listen_CancellationBeforeWriterAcquisition_LeavesNoReplyPosition()
    {
        using ChannelTestHarness h = WithBackpressure();
        SshSession session = h.CreateSession();
        Task busy = h.ClientWriter.WriteControlPacketAsync(PacketType.Ignore, Token);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Token);
        Task<SshListener> canceled = session.ListenForwardAsync(Host, 0, cancellationToken: stop.Token);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled);
        await ExpectAsync(h, PacketType.Ignore);
        await busy;

        Task<SshListener> retry = session.ListenForwardAsync(Host, 0, cancellationToken: Token);
        await ExpectAsync(h, PacketType.GlobalRequest);
        await h.FeedInboundAsync(Success(Port));
        Assert.Equal(Port, (await retry.WaitAsync(s_limit, Token)).BoundPort);
        Assert.Equal(2, h.ClientWriter.OutboundPackets);
    }

    [Fact]
    public async Task Listen_ReplyBeforeFailedFlush_RollsBackBinding()
    {
        using ChannelTestHarness h = WithBackpressure();
        SshSession session = h.CreateSession();
        Task<SshListener> listen = session.ListenForwardAsync(Host, 0, cancellationToken: Token);
        await h.FeedInboundAsync(Success(Port));
        await h.Router.PumpOneBatchForTestAsync(Token);
        Assert.NotNull(session.TryGetListener(Host, Port));
        h.CompleteOutboundReader();

        SshException ex = await Assert.ThrowsAsync<SshException>(() => listen.WaitAsync(s_limit, Token));
        Assert.Equal(SshErrorCode.SocketSend, ex.ErrorCode);
        Assert.Null(session.TryGetListener(Host, Port));
        await session.DisposeAsync();
    }

    [Fact]
    public async Task Listen_ReplyDuringRequestFlush_IsNotLost()
    {
        using ChannelTestHarness h = WithBackpressure();
        SshSession session = h.CreateSession();
        Task<SshListener> listen = session.ListenForwardAsync(Host, 0, cancellationToken: Token);
        Assert.False(listen.IsCompleted);

        // Keep the request flush pending until a different reader dispatches success.
        await h.FeedInboundAsync(Success(Port));
        await h.Router.PumpOneBatchForTestAsync(Token);
        Assert.False(listen.IsCompleted);
        await ExpectAsync(h, PacketType.GlobalRequest);
        h.CompleteInbound();
        SshListener listener = await listen.WaitAsync(s_limit, Token);
        Assert.Equal(Port, listener.BoundPort);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(Port)]
    public async Task Listen_SuccessAndFirstOpenInOneBatch_AcceptsOnBoundPort(int requested)
    {
        using var h = new ChannelTestHarness();
        SshSession session = h.CreateSession();
        await h.FeedInboundAsync(requested == 0 ? Success(Port) : Success(), Open(7));

        SshListener listener = await session.ListenForwardAsync(Host, requested, cancellationToken: Token);
        await ExpectAsync(h, PacketType.GlobalRequest);
        await ExpectAsync(h, PacketType.ChannelOpenConfirmation);
        Assert.Equal(1, listener.QueuedCount);
        Assert.Equal(7u, (await listener.AcceptAsync(Token)).RemoteId);
        await listener.DisposeAsync();
    }

    [Theory]
    [InlineData(0u, 0)]
    [InlineData(1234u, 3)]
    [InlineData(0u, 4)]
    [InlineData(65536u, 4)]
    [InlineData(uint.MaxValue, 4)]
    public async Task Listen_InvalidAssignedPort_ThrowsBeforeRegistration(uint port, int length)
    {
        using var h = new ChannelTestHarness();
        SshSession session = h.CreateSession();
        byte[] body = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(body, port);
        await h.FeedInboundAsync(Frame([PacketType.RequestSuccess, .. body.AsSpan(0, length)]));

        SshException ex = await Assert.ThrowsAsync<SshException>(() => session.ListenForwardAsync(Host, 0, cancellationToken: Token));
        Assert.Equal(SshErrorCode.Proto, ex.ErrorCode);
        Assert.Null(session.TryGetListener(Host, unchecked((int)port)));
        Assert.Null(session.TryGetListener(Host, 0));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SessionDispose_LiveListenersAndQueuedChannels_ReleaseBuffersAndLeaveTransportOpen(bool failedOutput)
    {
        var pool = new TrackingPayloadPool();
        using var h = new ChannelTestHarness(pool);
        SshSession session = h.CreateSession();
        SshListener first = await ListenAsync(h, session);
        SshListener second = await ListenAsync(h, session, Port + 1);
        await h.FeedInboundAsync(Open(7), Frame(ChannelTestHarness.BuildChannelDataPayload(0, [1, 2, 3])));
        await h.Router.PumpOneBatchForTestAsync(Token);
        await ExpectAsync(h, PacketType.ChannelOpenConfirmation);
        Assert.Equal(1, first.QueuedCount);
        Assert.Equal(1, pool.Outstanding);
        Task<SshChannel> accept = second.AcceptAsync(Token);

        if (failedOutput)
        {
            h.CompleteOutboundReader();
        }
        await session.DisposeAsync().AsTask().WaitAsync(s_limit, Token);
        await session.DisposeAsync();
        if (!failedOutput)
        {
            await ExpectAsync(h, PacketType.Disconnect);
        }
        Assert.True(first.IsDisposed);
        Assert.True(second.IsDisposed);
        Assert.Equal(0, first.QueuedCount);
        Assert.Null(session.TryGetListener(Host, Port));
        Assert.Null(session.TryGetListener(Host, Port + 1));
        Assert.Equal(0, pool.Outstanding);
        Assert.False(h.Router.TryGet(0, out _));
        SshException ex = await Assert.ThrowsAsync<SshException>(() => accept.WaitAsync(s_limit, Token));
        Assert.Equal(SshErrorCode.ChannelUnknown, ex.ErrorCode);
        Assert.False((await h.ServerWriter.WriteAsync(new byte[1], Token)).IsCompleted);
    }

    [Fact]
    public async Task ListenerDispose_CancelSendFails_ReleasesQueuedChannelsAndRejectsAccepts()
    {
        var pool = new TrackingPayloadPool();
        using var h = new ChannelTestHarness(pool);
        SshSession session = h.CreateSession();
        SshListener listener = await ListenAsync(h, session);
        await h.FeedInboundAsync(Open(7), Frame(ChannelTestHarness.BuildChannelDataPayload(0, [42])));
        await h.Router.PumpOneBatchForTestAsync(Token);
        Assert.Equal(1, pool.Outstanding);
        h.CompleteOutboundReader();

        await listener.DisposeAsync().AsTask().WaitAsync(s_limit, Token);
        Assert.Null(session.TryGetListener(Host, Port));
        Assert.Equal(0, listener.QueuedCount);
        Assert.False(h.Router.TryGet(0, out _));
        Assert.Equal(0, pool.Outstanding);
        SshException ex = await Assert.ThrowsAsync<SshException>(() => listener.AcceptAsync(Token));
        Assert.Equal(SshErrorCode.ChannelUnknown, ex.ErrorCode);
        await session.DisposeAsync();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SessionDispose_ActiveReaderAndParkedAccept_ReturnInputToCaller(bool pendingForward)
    {
        using var h = new ChannelTestHarness();
        SshSession session = h.CreateSession();
        SshListener listener = await ListenAsync(h, session);
        Task reader = pendingForward
            ? session.ListenForwardAsync(Host, 0, cancellationToken: Token)
            : h.CreateChannel().ReadAsync(new byte[1], Token).AsTask();
        Task<SshChannel> accept = listener.AcceptAsync(Token);
        Assert.False(reader.IsCompleted);
        Assert.False(accept.IsCompleted);

        await session.DisposeAsync().AsTask().WaitAsync(s_limit, Token);
        SshException ex = await Assert.ThrowsAsync<SshException>(() => accept.WaitAsync(s_limit, Token));
        Assert.Equal(SshErrorCode.ChannelUnknown, ex.ErrorCode);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reader.WaitAsync(s_limit, Token));

        // The session owns neither side of the transport. Its old reader
        // must never consume bytes written after disposal.
        await h.ServerWriter.WriteAsync(new byte[] { 42 }, Token);
        ReadResult result = await h.ClientReader.ReadAsync(Token).AsTask().WaitAsync(s_limit, Token);
        Assert.False(result.IsCanceled);
        Assert.Equal(42, Assert.Single(result.Buffer.FirstSpan.ToArray()));
        h.ClientReader.AdvanceTo(result.Buffer.End);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Accept_InterruptedRead_ReturnsTheInputToTheCaller(bool cancel)
    {
        using var h = new ChannelTestHarness();
        SshSession session = h.CreateSession();
        SshListener listener = await ListenAsync(h, session);
        Task<SshChannel> accept = listener.AcceptAsync(Token);
        if (cancel)
        {
            h.ClientReader.CancelPendingRead();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => accept.WaitAsync(s_limit, Token));
            h.CompleteInbound();
        }
        else
        {
            h.CompleteInbound();
            SshException ex = await Assert.ThrowsAsync<SshException>(() => accept.WaitAsync(s_limit, Token));
            Assert.Equal(SshErrorCode.SocketDisconnect, ex.ErrorCode);
        }

        await session.DisposeAsync();
        ReadResult eof = await h.ClientReader.ReadAsync(Token);
        Assert.True(eof.IsCompleted);
        h.ClientReader.AdvanceTo(eof.Buffer.End);
    }

    [Fact]
    public async Task SessionDispose_QueuedGlobalRequests_NoSendsAfterDisconnect()
    {
        using ChannelTestHarness h = WithBackpressure();
        SshSession session = h.CreateSession();
        SshListener listener = await ListenAsync(h, session);

        // The first request is flushing, the others still need the send
        // lock. Once disposal starts they must all settle without pumping.
        Task<SshListener>[] requests = Enumerable.Range(0, 4)
            .Select(_ => session.ListenForwardAsync(Host, 0, cancellationToken: Token)).ToArray();
        Task dispose = session.DisposeAsync().AsTask();
        await ExpectAsync(h, PacketType.GlobalRequest);
        await ExpectAsync(h, PacketType.Disconnect);
        await dispose.WaitAsync(s_limit, Token);

        foreach (Task<SshListener> request in requests)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => request.WaitAsync(s_limit, Token));
        }
        Assert.True(listener.IsDisposed);
        Assert.Equal(3, h.ClientWriter.OutboundPackets);
    }

    [Fact]
    public async Task SessionDispose_AcceptWaitingForRekey_ReleasesTheReader()
    {
        using var h = new ChannelTestHarness();
        SshSession session = h.CreateSession();
        SshListener listener = await ListenAsync(h, session);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        h.Router.ConfigureRekeyTrigger(new RekeyPolicy { MaxPackets = 1 }, async ct =>
        {
            started.SetResult();
            using RawPacket reply = await h.Queue.WaitForTypeAsync(PacketType.KexInit, ct);
        });

        Task<SshChannel> accept = listener.AcceptAsync(Token);
        await started.Task.WaitAsync(s_limit, Token);
        await session.DisposeAsync().AsTask().WaitAsync(s_limit, Token);
        SshException ex = await Assert.ThrowsAsync<SshException>(() => accept.WaitAsync(s_limit, Token));
        Assert.Equal(SshErrorCode.ChannelUnknown, ex.ErrorCode);
        await ExpectAsync(h, PacketType.Disconnect);
    }

    [Fact]
    public async Task SessionDispose_ConfirmationInFlight_FinishesDispatchBeforeDisconnect()
    {
        using ChannelTestHarness h = WithBackpressure();
        SshSession session = h.CreateSession();
        SshListener listener = await ListenAsync(h, session);
        await h.FeedInboundAsync(Open(7));
        Task dispatch = h.Router.PumpOneBatchForTestAsync(Token);
        Assert.True(h.Router.TryGet(0, out _));

        Task dispose = session.DisposeAsync().AsTask();
        await ExpectAsync(h, PacketType.ChannelOpenConfirmation);
        await ExpectAsync(h, PacketType.ChannelClose);
        await ExpectAsync(h, PacketType.Disconnect);
        await Task.WhenAll(dispatch, dispose).WaitAsync(s_limit, Token);
        Assert.True(listener.IsDisposed);
        Assert.Equal(0, listener.QueuedCount);
        Assert.Equal(4, h.ClientWriter.OutboundPackets);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DisposeDuringConfirmation_ClosesConfirmedChannelWithoutWaitingForPeer(bool acceptOwnsReader)
    {
        using ChannelTestHarness h = WithBackpressure();
        SshSession session = h.CreateSession();
        SshListener listener = await ListenAsync(h, session);
        await h.FeedInboundAsync(Open(7));
        Task pump = acceptOwnsReader ? listener.AcceptAsync(Token) : h.Router.PumpOneBatchForTestAsync(Token);
        Assert.True(h.Router.TryGet(0, out _));
        Assert.False(pump.IsCompleted);

        Task dispose = listener.DisposeAsync().AsTask();
        await ExpectAsync(h, PacketType.ChannelOpenConfirmation);
        // The independent cancel and close sends can acquire the writer in
        // either order. Each must occur exactly once for its own recipient.
        using RawPacket first = await h.ServerReader.ReadPacketAsync(Token).AsTask().WaitAsync(s_limit, Token);
        using RawPacket second = await h.ServerReader.ReadPacketAsync(Token).AsTask().WaitAsync(s_limit, Token);
        RawPacket close = first.Type == PacketType.ChannelClose ? first : second;
        RawPacket cancel = first.Type == PacketType.ChannelClose ? second : first;
        Assert.Equal(ChannelTestHarness.BuildClosePayload(7), close.Payload.ToArray());
        byte[] binding = new byte[GlobalRequest.GetForwardExtraLength(Host)];
        GlobalRequest.WriteForwardExtra(binding, (Host, Port));
        Assert.Equal(GlobalRequest.BuildPayload("cancel-tcpip-forward", binding, wantReply: false), cancel.Payload.ToArray());
        await dispose.WaitAsync(s_limit, Token);
        if (acceptOwnsReader)
        {
            SshException ex = await Assert.ThrowsAsync<SshException>(() => pump.WaitAsync(s_limit, Token));
            Assert.Equal(SshErrorCode.ChannelUnknown, ex.ErrorCode);
        }
        else
        {
            await pump.WaitAsync(s_limit, Token);
        }
        Assert.False(h.Router.TryGet(0, out _));
        Assert.Equal(0, listener.QueuedCount);
        Assert.Equal(4, h.ClientWriter.OutboundPackets);
    }

    [Fact]
    public async Task Accept_FastDrainLeavesNoSignals_ConcurrentWaitersWakeOnOpenAndDisposal()
    {
        using var h = new ChannelTestHarness();
        SshSession session = h.CreateSession();
        SshListener listener = await ListenAsync(h, session);
        for (int i = 0; i < 1024; i++)
        {
            SshChannel channel = h.CreateChannel();
            Assert.True(listener.TryEnqueueAccept(channel));
            Assert.Same(channel, await listener.AcceptAsync(Token));
            h.Router.Unregister(channel);
        }
        Assert.Equal(0, listener.QueuedCount);
        // Three concurrent calls must all park on the empty queue. The
        // first connection belongs to exactly one caller, even after the
        // previous 1024 channels were all taken through the fast path.
        Task<SshChannel>[] waiting = [listener.AcceptAsync(Token), listener.AcceptAsync(Token), listener.AcceptAsync(Token)];
        Assert.All(waiting, task => Assert.False(task.IsCompleted));
        await h.FeedInboundAsync(Open(7));
        Task<SshChannel> accepted = await Task.WhenAny(waiting).WaitAsync(s_limit, Token);
        Assert.Equal(7u, (await accepted).RemoteId);
        await listener.DisposeAsync();
        foreach (Task<SshChannel> pending in waiting.Where(task => task != accepted))
        {
            SshException ex = await Assert.ThrowsAsync<SshException>(() => pending.WaitAsync(s_limit, Token));
            Assert.Equal(SshErrorCode.ChannelUnknown, ex.ErrorCode);
        }
    }

    private static ChannelTestHarness WithBackpressure()
        => new(outboundOptions: new PipeOptions(pauseWriterThreshold: 1, resumeWriterThreshold: 1));

    private static async Task<SshListener> ListenAsync(ChannelTestHarness h, SshSession session, int port = Port)
    {
        await h.FeedInboundAsync(Success());
        Task<SshListener> listen = session.ListenForwardAsync(Host, port, cancellationToken: Token);
        await ExpectAsync(h, PacketType.GlobalRequest);
        return await listen.WaitAsync(s_limit, Token);
    }

    private static async Task ExpectAsync(ChannelTestHarness h, int type)
    {
        using RawPacket sent = await h.ServerReader.ReadPacketAsync(Token).AsTask().WaitAsync(s_limit, Token);
        Assert.Equal(type, sent.Type);
    }

    private static byte[] Open(uint sender) => Frame(ForwardedChannelOpenTests.BuildForwardedTcpipPayload(
        sender, ChannelConstants.WindowDefault, ChannelConstants.PacketDefault, Host, Port, Host, 1234));

    private static byte[] Success(int? port = null)
    {
        byte[] payload = new byte[port.HasValue ? 5 : 1];
        payload[0] = PacketType.RequestSuccess;
        if (port.HasValue)
        {
            BinaryPrimitives.WriteInt32BigEndian(payload.AsSpan(1), port.Value);
        }
        return Frame(payload);
    }

    private static byte[] Failure() => Frame([PacketType.RequestFailure]);
    private static byte[] Frame(byte[] payload) => ChannelTestHarness.BuildCleartextPacket(payload[0], payload);
}
