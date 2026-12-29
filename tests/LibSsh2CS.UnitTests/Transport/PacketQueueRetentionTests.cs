using System.Buffers;
using System.Buffers.Binary;
using System.IO.Pipelines;

using LibSsh2CS.Transport;
using LibSsh2CS.UnitTests.Channel;

namespace LibSsh2CS.UnitTests.Transport;

/// <summary>
/// Regression tests for the bounded unexpected-packet stash: per-type and total
/// caps, suppression of repeated EXT_INFO, and disposal of dropped payloads.
/// </summary>
public class PacketQueueRetentionTests
{
    private const int MaxStashedPerType = 8;
    private const int MaxStashedTotal = 64;

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EmptyPayload_DuringRekeyOrDrain_ReportsProtocolError(bool drain)
    {
        // The padding fills the whole frame, leaving no message number.
        byte[] empty = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(empty, 12);
        empty[4] = 11;
        using PacketQueue queue = BuildQueueWith(empty);
        SshException ex = await Assert.ThrowsAsync<SshException>(async () =>
        {
            using RawPacket packet = drain
                ? await queue.TryTakeAvailableAsync(Token)
                : await queue.WaitForTypeAsync(PacketType.KexInit, Token);
        });

        Assert.Equal(SshErrorCode.Proto, ex.ErrorCode);
    }

    [Fact]
    public async Task InlineRekey_DeliversDeferredDataWithoutWaitingForAnotherPacket()
    {
        var pool = new TrackingPayloadPool();
        using var h = new ChannelTestHarness(pool);
        SshChannel channel = h.CreateChannel();
        h.Queue.InitialKex = false;
        h.Queue.RekeyTriggerAsync = async ct =>
        {
            using RawPacket kex = await h.Queue.WaitForTypeAsync(PacketType.KexInit, ct);
            using RawPacket keys = await h.Queue.WaitForTypeAsync(PacketType.NewKeys, ct);
        };

        await h.FeedInboundAsync(
            BuildCleartextPacket(PacketType.KexInit, [PacketType.KexInit]),
            BuildCleartextPacket(PacketType.ChannelData, ChannelTestHarness.BuildChannelDataPayload(channel.LocalId, [42])),
            BuildCleartextPacket(PacketType.NewKeys, [PacketType.NewKeys]));
        h.CompleteInbound();

        byte[] output = new byte[1];
        Assert.Equal(1, await channel.ReadAsync(output, Token));
        Assert.Equal(42, output[0]);
        Assert.Equal(0, pool.Outstanding);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(9)]
    [InlineData(128)]
    public async Task RekeyWait_DrainsEarlierChannelPacketsBeforeNewPipeInput(int count)
    {
        var pool = new TrackingPayloadPool();
        using var h = new ChannelTestHarness(pool);
        h.Queue.InitialKex = false;
        SshChannel channel = h.CreateChannel();
        byte[] expected = Enumerable.Range(1, count).Select(n => (byte)n).ToArray();
        foreach (byte b in expected)
        {
            await h.FeedInboundAsync(BuildCleartextPacket(PacketType.ChannelData,
                ChannelTestHarness.BuildChannelDataPayload(channel.LocalId, [b])));
        }

        await h.FeedInboundAsync(BuildCleartextPacket(PacketType.KexInit, [PacketType.KexInit]));
        using RawPacket kex = await h.Queue.WaitForTypeAsync(PacketType.KexInit, Token);
        await h.FeedInboundAsync(BuildCleartextPacket(PacketType.ChannelEof,
            ChannelTestHarness.BuildEofPayload(channel.LocalId)));

        var data = new List<byte>();
        byte[] buffer = new byte[7];
        int read;
        while ((read = await channel.ReadAsync(buffer, Token)) != 0)
        {
            data.AddRange(buffer.AsSpan(0, read));
        }

        Assert.Equal(expected, data);
        Assert.Equal(channel.InboundWindowInitial - (uint)count, channel.InboundWindow);
        Assert.Equal(0u, channel.ReadAvail);
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(count, pool.Returns);
    }

    [Fact]
    public async Task RekeyWait_DeferredStdoutAndStderrShareReceiveCredit_OverflowFailsAndReturnsLeases()
    {
        var pool = new TrackingPayloadPool();
        using var h = new ChannelTestHarness(pool);
        h.Queue.InitialKex = false;
        SshChannel channel = h.CreateChannel(inboundWindow: 3);
        await h.FeedInboundAsync(
            BuildCleartextPacket(PacketType.ChannelData,
                ChannelTestHarness.BuildChannelDataPayload(channel.LocalId, [1, 2])),
            BuildCleartextPacket(PacketType.ChannelExtendedData,
                ChannelTestHarness.BuildChannelExtendedDataPayload(channel.LocalId, 1, [3, 4])),
            BuildCleartextPacket(PacketType.KexInit, [PacketType.KexInit]));

        SshException ex = await Assert.ThrowsAsync<SshException>(
            async () => await h.Queue.WaitForTypeAsync(PacketType.KexInit, Token));
        Assert.Equal(SshErrorCode.Proto, ex.ErrorCode);
        h.Router.Dispose();
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(2, pool.Returns);
    }

    [Theory]
    [InlineData(4097, 1)]      // Packet count bound.
    [InlineData(256, 32768)]   // Eight MiB plus channel headers.
    public async Task RekeyWait_AggregateLimitFailsExplicitlyAndReleasesAllLeases(int count, int size)
    {
        // Spread the load over independently valid receive windows. A limit
        // on a single channel cannot bound the total retained by a session.
        var pool = new TrackingPayloadPool();
        var frames = new List<byte[]>();
        for (int i = 0; i < count; i++)
        {
            byte[] payload = ChannelTestHarness.BuildChannelDataPayload((uint)(i % 4), new byte[size]);
            frames.Add(BuildCleartextPacket(PacketType.ChannelData, payload));
        }
        frames.Add(BuildCleartextPacket(PacketType.KexInit, [PacketType.KexInit]));

        using PacketQueue queue = BuildQueueWith(Concat(frames), pool);
        SshException ex = await Assert.ThrowsAsync<SshException>(
            async () => await queue.WaitForTypeAsync(PacketType.KexInit, Token));
        Assert.Equal(SshErrorCode.Proto, ex.ErrorCode);
        Assert.Equal(count - 1, pool.Outstanding);
        queue.Dispose();
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(count, pool.Returns);
    }

    [Fact]
    public async Task RekeyWait_MultipleWindowAdjustments_AreAllAppliedBeforeData()
    {
        using var h = new ChannelTestHarness();
        h.Queue.InitialKex = false;
        SshChannel channel = h.CreateChannel(outboundWindow: 0);
        for (int i = 0; i < 9; i++)
        {
            await h.FeedInboundAsync(BuildCleartextPacket(PacketType.ChannelWindowAdjust,
                ChannelTestHarness.BuildWindowAdjustPayload(channel.LocalId, 1)));
        }
        await h.FeedInboundAsync(BuildCleartextPacket(PacketType.KexInit, [PacketType.KexInit]));
        using RawPacket kex = await h.Queue.WaitForTypeAsync(PacketType.KexInit, Token);
        await h.FeedInboundAsync(BuildCleartextPacket(PacketType.ChannelData,
            ChannelTestHarness.BuildChannelDataPayload(channel.LocalId, [42])));

        Assert.Equal(1, await channel.ReadAsync(new byte[1], Token));
        Assert.Equal(9u, channel.OutboundWindow);
    }

    [Fact]
    public async Task RekeyWait_MixedPacketTypesRetainArrivalOrder()
    {
        using var h = new ChannelTestHarness();
        h.Queue.InitialKex = false;
        SshChannel channel = h.CreateChannel();
        await h.FeedInboundAsync(
            BuildCleartextPacket(PacketType.ChannelExtendedData,
                ChannelTestHarness.BuildChannelExtendedDataPayload(channel.LocalId, 1, [42])),
            BuildCleartextPacket(PacketType.ChannelData,
                ChannelTestHarness.BuildChannelDataPayload(channel.LocalId, [43])),
            BuildCleartextPacket(PacketType.KexInit, [PacketType.KexInit]));

        using RawPacket kex = await h.Queue.WaitForTypeAsync(PacketType.KexInit, Token);
        await h.Router.PumpOnceAsync(Token);
        Assert.Equal(new byte[] { 42 }, Assert.Single(channel.PeekStderr()));
        await h.Router.PumpOnceAsync(Token);
        Assert.Equal(new byte[] { 43 }, channel.TryDequeueStdout());
    }

    [Fact]
    public async Task WaitForTypeAsync_UnexpectedPacketsOfOneType_StashIsBounded()
    {
        const int unexpectedCount = 100;
        byte[] unexpected = BuildCleartextPacket(PacketType.ChannelData, [94, 0, 0, 0, 0]);
        using PacketQueue queue = BuildQueueWith(
            RepeatThen(unexpected, unexpectedCount, BuildCleartextPacket(PacketType.KexInit, [20])));

        using RawPacket kex = await queue.WaitForTypeAsync(PacketType.KexInit, Token);

        Assert.Equal(MaxStashedPerType, DrainStashed(queue, PacketType.ChannelData));
    }

    [Fact]
    public async Task WaitForTypeAsync_TotalUnexpectedPacketLimit_ThrowsProto()
    {
        const int packetsPerType = MaxStashedTotal / MaxStashedPerType;
        const int typeCount = 9;
        var chunks = new List<byte[]>(packetsPerType * typeCount + 1);
        for (int t = 0; t < typeCount; t++)
        {
            byte type = (byte)(60 + t);
            byte[] packet = BuildCleartextPacket(type, [type, 0, 0, 0, 0]);
            for (int i = 0; i < packetsPerType; i++)
            {
                chunks.Add(packet);
            }
        }

        chunks.Add(BuildCleartextPacket(PacketType.KexInit, [20]));
        using PacketQueue queue = BuildQueueWith(Concat(chunks));

        SshException ex = await Assert.ThrowsAsync<SshException>(
            async () => await queue.WaitForTypeAsync(PacketType.KexInit, Token));

        Assert.Equal(SshErrorCode.Proto, ex.ErrorCode);
        Assert.Contains("stash limit", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task WaitForTypeAsync_RepeatedExtInfo_RetainsOnlyOne()
    {
        const int extInfoCount = 20;
        byte[] extInfo = BuildCleartextPacket(PacketType.ExtInfo, [7, 0, 0, 0, 0]);
        using PacketQueue queue = BuildQueueWith(
            RepeatThen(extInfo, extInfoCount, BuildCleartextPacket(PacketType.KexInit, [20])));

        using RawPacket kex = await queue.WaitForTypeAsync(PacketType.KexInit, Token);

        Assert.True(queue.TryTakeStashed(PacketType.ExtInfo, out RawPacket first));
        first.Dispose();
        Assert.False(queue.TryTakeStashed(PacketType.ExtInfo, out _));
    }

    [Fact]
    public async Task WaitForTypeAsync_OverflowPackets_ReturnPayloadLeases()
    {
        const int unexpectedCount = 18;
        var pool = new TrackingPayloadPool();
        byte[] unexpected = BuildCleartextPacket(PacketType.ChannelData, [94, 0, 0, 0, 0]);
        using PacketQueue queue = BuildQueueWith(
            RepeatThen(unexpected, unexpectedCount, BuildCleartextPacket(PacketType.KexInit, [20])), pool);

        RawPacket kex = await queue.WaitForTypeAsync(PacketType.KexInit, Token);
        kex.Dispose();

        Assert.Equal(MaxStashedPerType, pool.Outstanding);
        Assert.Equal(unexpectedCount - MaxStashedPerType, pool.Returns);

        queue.Dispose();

        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(unexpectedCount, pool.Returns);
    }

    [Fact]
    public async Task WaitForTypeAsync_Flood_DoesNotEvictEarlierControlPacket()
    {
        const int floodCount = 100;
        byte[] flood = BuildCleartextPacket(PacketType.ChannelData, [94, 0, 0, 0, 0]);
        byte[] newKeys = BuildCleartextPacket(PacketType.NewKeys, [21]);
        using PacketQueue queue = BuildQueueWith(
            [.. newKeys, .. RepeatThen(flood, floodCount, BuildCleartextPacket(PacketType.KexInit, [20]))]);

        using RawPacket kex = await queue.WaitForTypeAsync(PacketType.KexInit, Token);

        Assert.True(queue.TryTakeStashed(PacketType.NewKeys, out RawPacket stashed));
        Assert.Equal(PacketType.NewKeys, stashed.Type);
        stashed.Dispose();
    }

    private static int DrainStashed(PacketQueue queue, int type)
    {
        int count = 0;
        while (queue.TryTakeStashed(type, out RawPacket packet))
        {
            packet.Dispose();
            count++;
        }

        return count;
    }

    private static byte[] RepeatThen(byte[] packet, int count, byte[] tail)
    {
        byte[] data = new byte[(packet.Length * count) + tail.Length];
        for (int i = 0; i < count; i++)
        {
            Buffer.BlockCopy(packet, 0, data, i * packet.Length, packet.Length);
        }

        Buffer.BlockCopy(tail, 0, data, packet.Length * count, tail.Length);
        return data;
    }

    private static byte[] Concat(List<byte[]> chunks)
    {
        int length = 0;
        foreach (byte[] chunk in chunks)
        {
            length += chunk.Length;
        }

        byte[] data = new byte[length];
        int offset = 0;
        foreach (byte[] chunk in chunks)
        {
            Buffer.BlockCopy(chunk, 0, data, offset, chunk.Length);
            offset += chunk.Length;
        }

        return data;
    }

    private static PacketQueue BuildQueueWith(byte[] data, ArrayPool<byte>? payloadPool = null)
    {
        var pipe = new Pipe();
        pipe.Writer.Write(data);
        pipe.Writer.Complete();
        var reader = new PacketReader(pipe.Reader, payloadPool);
        return new PacketQueue(reader)
        {
            InitialKex = false,
            ReadTimeout = TimeSpan.FromSeconds(10),
        };
    }

    private static byte[] BuildCleartextPacket(int type, byte[] payload)
    {
        if (payload.Length == 0 || payload[0] != type)
        {
            byte[] withType = new byte[payload.Length + 1];
            withType[0] = (byte)type;
            Buffer.BlockCopy(payload, 0, withType, 1, payload.Length);
            payload = withType;
        }

        int withHeader = payload.Length + 1 + 4;
        int padding = 8 - (withHeader % 8);
        if (padding < 4)
        {
            padding += 8;
        }

        int packetLength = payload.Length + 1 + padding;
        byte[] wire = new byte[4 + packetLength];
        BinaryPrimitives.WriteUInt32BigEndian(wire, (uint)packetLength);
        wire[4] = (byte)padding;
        Buffer.BlockCopy(payload, 0, wire, 5, payload.Length);
        return wire;
    }
}
