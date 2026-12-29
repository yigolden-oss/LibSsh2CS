using System.IO.Pipelines;

using LibSsh2CS.Transport;
using LibSsh2CS.UnitTests.Session;

namespace LibSsh2CS.UnitTests.Transport;

public class PacketFlushTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task CompletedReader_FailsPacketWithoutAdvancingCounters()
    {
        var pipe = new Pipe();
        await pipe.Reader.CompleteAsync();
        await using var writer = new PacketWriter(pipe.Writer);

        SshException ex = await Assert.ThrowsAsync<SshException>(() => writer.WriteControlPacketAsync(PacketType.Ignore, Token));
        Assert.Equal(SshErrorCode.SocketSend, ex.ErrorCode);
        AssertNoProgress(writer);
    }

    [Fact]
    public async Task CanceledFlush_FailsPacketAndPreventsFurtherWrites()
    {
        var pipe = new Pipe(new PipeOptions(pauseWriterThreshold: 1, resumeWriterThreshold: 1));
        await using var writer = new PacketWriter(pipe.Writer);
        Task write = writer.WriteControlPacketAsync(PacketType.Ignore, Token);
        Assert.False(write.IsCompleted);
        pipe.Writer.CancelPendingFlush();

        // The frame may already have been exposed, so a retry would be unsafe.
        ReadResult result = await pipe.Reader.ReadAsync(Token);
        pipe.Reader.AdvanceTo(result.Buffer.End);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => write);
        AssertNoProgress(writer);
        await Assert.ThrowsAsync<SshException>(() => writer.WriteControlPacketAsync(PacketType.Ignore, Token));
        Assert.False(pipe.Reader.TryRead(out _));
    }

    [Fact]
    public async Task Backpressure_AccountsForFrameOnceAfterSuccessfulFlush()
    {
        var pipe = new Pipe(new PipeOptions(pauseWriterThreshold: 1, resumeWriterThreshold: 1));
        await using var writer = new PacketWriter(pipe.Writer);
        Task write = writer.WriteControlPacketAsync(PacketType.Ignore, Token);
        Assert.False(write.IsCompleted);
        AssertNoProgress(writer);
        ReadResult result = await pipe.Reader.ReadAsync(Token);
        long size = result.Buffer.Length;
        pipe.Reader.AdvanceTo(result.Buffer.End);
        await write;
        Assert.Equal(1u, writer.Seqno);
        Assert.Equal(1, writer.OutboundPackets);
        Assert.Equal(size, writer.OutboundBytes);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Banner_FailedFlush_StopsBeforeReadingServerBanner(bool cancel)
    {
        var input = new Pipe();
        var output = new Pipe();
        await input.Writer.CompleteAsync();
        if (cancel)
        {
            output.Writer.CancelPendingFlush();
        }
        else
        {
            await output.Reader.CompleteAsync();
        }

        await using var session = new SshSession();
        Task handshake = session.HandshakeAsync(new DuplexPipeFromPipes(input.Reader, output.Writer),
            (_, _, _) => Task.FromResult(false), Token);
        if (cancel)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => handshake);
        }
        else
        {
            SshException ex = await Assert.ThrowsAsync<SshException>(() => handshake);
            Assert.Equal(SshErrorCode.BannerSend, ex.ErrorCode);
        }
    }

    private static void AssertNoProgress(PacketWriter writer)
    {
        Assert.Equal(0u, writer.Seqno);
        Assert.Equal(0, writer.OutboundBytes);
        Assert.Equal(0, writer.OutboundPackets);
    }
}
