using LibSsh2CS.Transport;

using Microsoft.Extensions.Time.Testing;

namespace LibSsh2CS.UnitTests.Channel;

public class ChannelOrderingTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(0u)]
    [InlineData(16u)]
    public async Task OpenConfirmation_ImmediatelyFollowedByAdjust_PreservesCredit(uint initial)
    {
        using var h = new ChannelTestHarness();
        await h.FeedInboundAsync(
            Frame(ChannelTestHarness.BuildOpenConfirmationPayload(0, 7, initial, 1024)),
            Frame(ChannelTestHarness.BuildWindowAdjustPayload(0, 32)));
        SshChannel channel = await SshChannel.OpenAsync(h.ClientWriter, h.Router, Token);
        Assert.Equal(initial + 32, channel.OutboundWindow);

        await channel.WriteAsync(new byte[32], Token);
        Assert.Equal(initial, channel.OutboundWindow);
        using RawPacket open = await h.ServerReader.ReadPacketAsync(Token);
        using RawPacket data = await h.ServerReader.ReadPacketAsync(Token);
        Assert.Equal(ChannelTestHarness.BuildChannelDataPayload(7, new byte[32]), data.Payload.ToArray());
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task CancelAfterSend_LateReplyDoesNotCompleteNextRequest(bool firstSucceeded, bool coalesced)
    {
        using var h = new ChannelTestHarness();
        SshChannel channel = h.CreateChannel();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Token);
        Task env = channel.SetEnvAsync("NAME", "value", stop.Token);
        using RawPacket sent = await h.ServerReader.ReadPacketAsync(Token);
        Assert.Equal(PacketType.ChannelRequest, sent.Type);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => env);

        await h.FeedInboundAsync(Reply(firstSucceeded));
        if (coalesced)
        {
            await h.FeedInboundAsync(Reply(!firstSucceeded));
        }

        Task exec = channel.ExecAsync("true", Token);
        using RawPacket startup = await h.ServerReader.ReadPacketAsync(Token);
        Assert.Equal(PacketType.ChannelRequest, startup.Type);
        if (!coalesced)
        {
            Assert.False(exec.IsCompleted);
            await h.FeedInboundAsync(Reply(!firstSucceeded));
        }

        h.CompleteInbound();
        if (firstSucceeded)
        {
            SshException ex = await Assert.ThrowsAsync<SshException>(() => exec);
            Assert.Equal(SshErrorCode.ChannelRequestDenied, ex.ErrorCode);
        }
        else
        {
            await exec;
        }
    }

    [Fact]
    public async Task CancellationAfterDispatch_RetiresTheReplyAlreadyInTheSlot()
    {
        using var h = new ChannelTestHarness();
        SshChannel channel = h.CreateChannel();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Token);

        // The first reply has been routed. Interrupt the same batch before
        // SetEnvAsync can consume it, then deliver only the next request's reply.
        h.Queue.IgnoreCallback = _ =>
        {
            stop.Cancel();
            stop.Token.ThrowIfCancellationRequested();
        };
        await h.FeedInboundAsync(Reply(true), Frame([PacketType.Ignore, 0, 0, 0, 0]));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            channel.SetEnvAsync("NAME", "value", stop.Token));

        await h.FeedInboundAsync(Reply(false));
        h.CompleteInbound();
        SshException denied = await Assert.ThrowsAsync<SshException>(() => channel.ExecAsync("true", Token));
        Assert.Equal(SshErrorCode.ChannelRequestDenied, denied.ErrorCode);
    }

    [Fact]
    public async Task MultipleCanceledSends_EachConsumeExactlyOneReply()
    {
        using var h = new ChannelTestHarness();
        SshChannel channel = h.CreateChannel();
        for (int i = 0; i < 3; i++)
        {
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(Token);
            Task environment = channel.SetEnvAsync("NAME", "value", stop.Token);
            using RawPacket sent = await h.ServerReader.ReadPacketAsync(Token);
            Assert.Equal(PacketType.ChannelRequest, sent.Type);
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => environment);
        }

        // Route all abandoned replies before the denial for this command.
        await h.FeedInboundAsync(Reply(true), Reply(false), Reply(true));
        Task exec = channel.ExecAsync("true", Token);
        Assert.False(exec.IsCompleted);
        await h.FeedInboundAsync(Reply(false));
        h.CompleteInbound();
        SshException denied = await Assert.ThrowsAsync<SshException>(() => exec);
        Assert.Equal(SshErrorCode.ChannelRequestDenied, denied.ErrorCode);
    }

    [Fact]
    public async Task CancelBeforeSend_LeavesChannelReusable()
    {
        using var h = new ChannelTestHarness();
        SshChannel channel = h.CreateChannel();
        using var stop = new CancellationTokenSource();
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => channel.ExecAsync("first", stop.Token));

        await h.FeedInboundAsync(Reply(true));
        h.CompleteInbound();
        await channel.ShellAsync(Token);
        Assert.Equal(1, h.ClientWriter.OutboundPackets);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConcurrentProcessRequests_OnlyOneStartupOnWire_EvenAfterDenial(bool success)
    {
        using var h = new ChannelTestHarness();
        SshChannel channel = h.CreateChannel();
        Task first = channel.ExecAsync("true", Token);
        Task second = channel.ShellAsync(Token);
        Task third = channel.SubsystemAsync("sftp", Token);

        using RawPacket request = await h.ServerReader.ReadPacketAsync(Token);
        Assert.Equal(PacketType.ChannelRequest, request.Type);
        await h.FeedInboundAsync(Reply(success));
        h.CompleteInbound();

        if (success)
        {
            await first;
        }
        else
        {
            SshException ex = await Assert.ThrowsAsync<SshException>(() => first);
            Assert.Equal(SshErrorCode.ChannelRequestDenied, ex.ErrorCode);
        }

        await Assert.ThrowsAsync<InvalidOperationException>(() => second);
        await Assert.ThrowsAsync<InvalidOperationException>(() => third);
        Assert.Equal(1, h.ClientWriter.OutboundPackets);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RemoteClose_TerminatesPendingOperation(bool write)
    {
        using var h = new ChannelTestHarness();
        SshChannel channel = h.CreateChannel(outboundWindow: 0);
        Task pending = write ? channel.WriteAsync(new byte[1], Token) : channel.ExecAsync("true", Token);
        Assert.False(pending.IsCompleted);
        await h.FeedInboundAsync(Frame(ChannelTestHarness.BuildClosePayload(channel.LocalId)));
        h.CompleteInbound();

        SshException ex = await Assert.ThrowsAsync<SshException>(() => pending);
        Assert.Equal(SshErrorCode.ChannelClosed, ex.ErrorCode);
    }

    [Fact]
    public async Task RemoteClose_RejectsWritesAndRequests_ButEofAloneAllowsWrites()
    {
        using var h = new ChannelTestHarness();
        SshChannel channel = h.CreateChannel();
        channel.DeliverEof();
        await channel.WriteAsync(new byte[1], Token);
        channel.DeliverClose();
        h.CompleteInbound();

        SshException write = await Assert.ThrowsAsync<SshException>(() => channel.WriteAsync(new byte[1], Token));
        Assert.Equal(SshErrorCode.ChannelClosed, write.ErrorCode);
        SshException request = await Assert.ThrowsAsync<SshException>(() => channel.SetEnvAsync("A", "B", Token));
        Assert.Equal(SshErrorCode.ChannelClosed, request.ErrorCode);
        SshException startup = await Assert.ThrowsAsync<SshException>(() => channel.ShellAsync(Token));
        Assert.Equal(SshErrorCode.ChannelClosed, startup.ErrorCode);
        Assert.Equal(1, h.ClientWriter.OutboundPackets);
    }

    [Fact]
    public async Task RemoteClose_DoesNotOverridePriorReply()
    {
        using var h = new ChannelTestHarness();
        SshChannel channel = h.CreateChannel();
        await h.FeedInboundAsync(Reply(true), Frame(ChannelTestHarness.BuildClosePayload(channel.LocalId)));
        await channel.ExecAsync("true", Token);
        Assert.True(channel.RemoteClose);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RemoteClose_DisposalDuringDispatch_PreservesRequestOutcome(bool replied)
    {
        using var h = new ChannelTestHarness();
        SshChannel channel = h.CreateChannel();
        Task? dispose = null;
        // Dispose after the reader routes CLOSE but before the request can
        // consume its reply or release the request lock.
        h.Queue.IgnoreCallback = _ => dispose = channel.DisposeAsync().AsTask();
        if (replied)
        {
            await h.FeedInboundAsync(Reply(true));
        }
        await h.FeedInboundAsync(Frame(ChannelTestHarness.BuildClosePayload(channel.LocalId)),
            Frame([PacketType.Ignore, 0, 0, 0, 0]));

        Task request = channel.ExecAsync("true", Token);
        if (replied)
        {
            await request;
        }
        else
        {
            SshException ex = await Assert.ThrowsAsync<SshException>(() => request);
            Assert.Equal(SshErrorCode.ChannelClosed, ex.ErrorCode);
        }
        Assert.NotNull(dispose);
        await dispose.WaitAsync(TimeSpan.FromSeconds(3), Token);
        Assert.False(h.Router.TryGet(channel.LocalId, out _));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IdleRead_SurvivesConcurrentRequestDeadline(bool requestFirst)
    {
        using var h = new ChannelTestHarness();
        var time = new FakeTimeProvider();
        h.Queue.TimeProvider = time;
        h.Queue.ReadTimeout = TimeSpan.FromSeconds(5);
        SshChannel reader = h.CreateChannel();
        SshChannel requester = h.CreateChannel();
        byte[] buffer = new byte[1];

        Task? request = requestFirst ? requester.ExecAsync("true", Token) : null;
        Task<int> read = reader.ReadAsync(buffer, Token).AsTask();
        request ??= requester.ExecAsync("true", Token);
        time.Advance(TimeSpan.FromSeconds(6));

        SshException ex = await Assert.ThrowsAsync<SshException>(() => request.WaitAsync(TimeSpan.FromSeconds(3), Token));
        Assert.Equal(SshErrorCode.Timeout, ex.ErrorCode);
        Assert.False(read.IsCompleted);
        await h.FeedInboundAsync(Frame(ChannelTestHarness.BuildChannelDataPayload(reader.LocalId, [7])));
        Assert.Equal(1, await read.WaitAsync(TimeSpan.FromSeconds(3), Token));
        Assert.Equal(7, buffer[0]);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task FinalDataAndEofBetweenEmptyDrainAndWait_ReturnsBytesBeforeZero(bool stderr, bool merge)
    {
        using var h = new ChannelTestHarness();
        SshChannel channel = h.CreateChannel();
        if (merge)
        {
            await channel.SetExtendedDataModeAsync(SshExtendedDataMode.Merge, Token);
        }

        // Pause exactly after the empty drain releases the window lock. Model
        // another channel's pump delivering the final payload and EOF here.
        bool extended = stderr || merge;
        byte[] finalData = extended
            ? ChannelTestHarness.BuildChannelExtendedDataPayload(channel.LocalId, 1, [42])
            : ChannelTestHarness.BuildChannelDataPayload(channel.LocalId, [42]);
        channel.AfterEmptyDrainForTest = () =>
        {
            channel.AfterEmptyDrainForTest = null;
            channel.DeliverDataPayload(finalData, extended);
            channel.DeliverEof();
        };

        byte[] buffer = new byte[2];
        ValueTask<int> Read() => stderr ? channel.ReadStderrAsync(buffer, Token) : channel.ReadAsync(buffer, Token);
        Assert.Equal(1, await Read());
        Assert.Equal(42, buffer[0]);
        Assert.Equal(0, await Read());
        Assert.True(channel.IsEof);
    }

    private static byte[] Reply(bool success)
        => Frame([(byte)(success ? PacketType.ChannelSuccess : PacketType.ChannelFailure), 0, 0, 0, 0]);

    private static byte[] Frame(byte[] payload) => ChannelTestHarness.BuildCleartextPacket(payload[0], payload);
}
