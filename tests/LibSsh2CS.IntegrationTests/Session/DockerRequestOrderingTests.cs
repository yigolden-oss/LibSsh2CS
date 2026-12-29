using System.Net.Sockets;

using LibSsh2CS.IntegrationTests.DockerFixture;
using LibSsh2CS.IntegrationTests.TestKit.Logger;

using Microsoft.Extensions.Logging;

namespace LibSsh2CS.IntegrationTests.Session;

/// <summary>
/// Delay one socket read without changing any SSH frames. The client has
/// sent the request, but the real OpenSSH reply stays in the socket until
/// another operation reads it.
/// </summary>
public sealed class DockerRequestOrderingTests(AlpineNoKeySshImageFixture image, ITestOutputHelper output)
{
    private const string Host = "127.0.0.1";

    [Fact]
    public Task CanceledEnv_LateSuccessDoesNotApproveDeniedRequest()
        => WithSessionAsync(async (session, stream, ct) =>
        {
            await using SshChannel channel = await session.OpenSessionAsync(ct);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            Task reading = stream.PauseNextRead();
            Task first = channel.SetEnvAsync("LIBSSH2CS_TEST", "sent", stop.Token);
            await reading.WaitAsync(ct);
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);

            // The channel open pumps the older success before we send a
            // variable outside sshd's AcceptEnv LIBSSH2CS_* pattern.
            await using SshChannel other = await session.OpenSessionAsync(ct);
            SshException denied = await Assert.ThrowsAsync<SshException>(() =>
                channel.SetEnvAsync("REFUSED_VARIABLE", "value", ct));
            Assert.Equal(SshErrorCode.ChannelRequestDenied, denied.ErrorCode);

            await channel.ExecAsync("test \"$LIBSSH2CS_TEST\" = sent", ct);
            Assert.Equal(0, await channel.GetExitStatusAsync(ct));
        });

    [Fact]
    public Task CanceledForward_LateAssignmentCannotApproveDuplicateBinding()
        => WithSessionAsync(async (session, stream, ct) =>
        {
            await using SshListener bound = await session.ListenForwardAsync(Host, 0, cancellationToken: ct);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            Task reading = stream.PauseNextRead();
            Task<SshListener> canceled = session.ListenForwardAsync(Host, 0, cancellationToken: stop.Token);
            await reading.WaitAsync(ct);
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled);

            SshException denied = await Assert.ThrowsAsync<SshException>(() =>
                session.ListenForwardAsync(Host, bound.BoundPort, cancellationToken: ct));
            Assert.Equal(SshErrorCode.RequestDenied, denied.ErrorCode);
            Assert.Same(bound, session.TryGetListener(Host, bound.BoundPort));
        });

    [Fact]
    public Task CancelChannelRead_PendingForwardTakesOverTheSocket()
        => WithSessionAsync(async (session, stream, ct) =>
        {
            await using SshChannel idle = await session.OpenSessionAsync(ct);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            Task reading = stream.PauseNextRead();
            Task<int> read = idle.ReadAsync(new byte[1], stop.Token).AsTask();
            await reading.WaitAsync(ct);

            Task<SshListener> listen = session.ListenForwardAsync(Host, 0, cancellationToken: ct);
            Assert.False(listen.IsCompleted);
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => read);
            await using SshListener listener = await listen;
            Assert.InRange(listener.BoundPort, 1, 65535);
        });

    private async Task WithSessionAsync(Func<SshSession, PausedReadStream, CancellationToken, Task> test)
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var logger = new LoggerFactory([new XunitTestOutputLoggerProvider(output)]);
        await using SshDockerContainer container = await image.StartContainerAsync(logger, ct);
        byte[] key = Convert.FromBase64String((await container.GetHostKeyAsync("ed25519", ct)).Split(' ')[1]);
        using TcpClient tcp = await container.ConnectTcpAsync(ct);
        await using var stream = new PausedReadStream(tcp.Client);
        await using var session = new SshSession();
        session[SshMethodType.HostKey] = "ssh-ed25519";
        await session.HandshakeAsync(stream, (actual, _, _) => Task.FromResult(actual.Span.SequenceEqual(key)), ct);
        await session.AuthenticateWithPasswordAsync(SshDockerFixture.TestUser, SshDockerFixture.TestPassword,
            cancellationToken: ct);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        await test(session, stream, timeout.Token);
    }

    private sealed class PausedReadStream(Socket socket) : NetworkStream(socket, ownsSocket: false)
    {
        private TaskCompletionSource? _nextRead;

        public Task PauseNextRead()
        {
            _nextRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            return _nextRead.Task;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Interlocked.Exchange(ref _nextRead, null) is { } entered)
            {
                entered.SetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }

            return await base.ReadAsync(buffer, cancellationToken);
        }
    }
}
