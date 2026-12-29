using LibSsh2CS.Transport;

namespace LibSsh2CS;

/// <summary>
/// A remote TCP port forward listener. Mirrors libssh2's
/// <c>LIBSSH2_LISTENER</c> + <c>libssh2_channel_forward_listen_ex</c> /
/// <c>libssh2_channel_forward_cancel</c> / <c>libssh2_channel_forward_accept</c>
/// (<c>channel.c:541-874</c>). The listener holds a queue of incoming
/// <c>"forwarded-tcpip"</c> channels (populated by
/// <see cref="ChannelRouter"/> when the server sends a
/// <c>SSH_MSG_CHANNEL_OPEN "forwarded-tcpip"</c> for this listener's
/// <c>(host, port)</c>).
/// </summary>
/// <remarks>
/// <para>
/// <b>Lifecycle.</b> Create via <see cref="SshSession.ListenForwardAsync"/>.
/// Callers <see cref="AcceptAsync">accept</see> incoming channels from the
/// queue. <see cref="DisposeAsync"/> unregisters the listener, stops
/// pending accepts and drains the queue. While the session is open it
/// also sends <c>cancel-tcpip-forward</c> to the server.
/// </para>
/// <para>
/// <b>Handle base.</b> <see cref="IAsyncDisposable"/> (not
/// <see cref="IDisposable"/>) because <see cref="DisposeAsync"/> performs
/// network I/O (sending <c>cancel-tcpip-forward</c>). This matches
/// <see cref="SshSession"/> /
/// <see cref="SshChannel"/> / <see cref="Agent.SshAgent"/>.
/// </para>
/// <para>
/// <b>Bound port.</b> When the caller passes <c>port=0</c> to
/// <see cref="SshSession.ListenForwardAsync(string?, int, int, CancellationToken)"/>,
/// the server assigns a port and returns it in the <c>REQUEST_SUCCESS</c>
/// body (a u32). <see cref="BoundPort"/> exposes this server-assigned value.
/// </para>
/// </remarks>
public sealed class SshListener : IAsyncDisposable
{
    private readonly SshSession _session;
    private readonly ChannelRouter _router;
    private readonly object _acceptGate = new();
    private readonly Queue<SshChannel> _acceptQueue = new();
    private readonly CancellationTokenSource _stopAccepts = new();
    private volatile bool _disposed;

    /// <summary>
    /// Internal constructor — listeners are created exclusively by
    /// <see cref="SshSession.ListenForwardAsync"/>. The <paramref name="port"/>
    /// passed here is the EFFECTIVE port (already replaced with the server-
    /// assigned port from the reply body when the caller originally passed 0).
    /// </summary>
    internal SshListener(SshSession session, string host, int port, int queueMaxSize)
    {
        _session = session;
        _router = session.ChannelRouter!;
        Host = host;
        BoundPort = port;
        QueueMaxSize = queueMaxSize;
    }

    /// <summary>The host the listener is bound to on the server side.</summary>
    public string Host { get; }

    /// <summary>
    /// The port the listener is bound to. When the caller passed
    /// <c>port=0</c> to <see cref="SshSession.ListenForwardAsync(string?, int, int, CancellationToken)"/>,
    /// this is the server-assigned port (parsed from the
    /// <c>REQUEST_SUCCESS</c> body).
    /// </summary>
    public int BoundPort { get; }

    /// <summary>
    /// The maximum number of un-Accept()ed channels that may be queued before
    /// the router starts refusing inbound <c>"forwarded-tcpip"</c> opens with
    /// <c>SSH_OPEN_RESOURCE_SHORTAGE</c> (parity <c>packet.c:147-155</c>).
    /// </summary>
    public int QueueMaxSize { get; }

    /// <summary>Number of channels currently waiting in the accept queue.</summary>
    public int QueuedCount
    {
        get
        {
            lock (_acceptGate)
            {
                return _acceptQueue.Count;
            }
        }
    }

    /// <summary>True after <see cref="DisposeAsync"/> has been called.</summary>
    public bool IsDisposed => _disposed;

    /// <summary>
    /// Returns <c>true</c> if the accept queue has room for one more channel.
    /// <c>queueMaxSize == 0</c> means unlimited (parity with packet.c:147-148's
    /// <c>queue_maxsize &amp;&amp; queue_maxsize &lt;= queue_size</c> guard — the
    /// C idiom where 0 disables the limit).
    /// </summary>
    internal bool CanAcceptMore()
    {
        lock (_acceptGate)
        {
            return CanEnqueue;
        }
    }

    private bool CanEnqueue => !_disposed && (QueueMaxSize == 0 || _acceptQueue.Count < QueueMaxSize);

    // The router checks capacity before confirming the open. Disposal can
    // still win while that write is in flight, so check again under the gate.
    internal bool TryEnqueueAccept(SshChannel channel)
    {
        lock (_acceptGate)
        {
            if (!CanEnqueue)
            {
                return false;
            }

            _acceptQueue.Enqueue(channel);
            return true;
        }
    }

    /// <summary>
    /// Accepts the next incoming <c>"forwarded-tcpip"</c> channel from the
    /// queue. Mirrors <c>libssh2_channel_forward_accept</c>
    /// (<c>channel.c:822-856</c>). Blocks if the queue is empty until either
    /// a channel arrives (via <see cref="TryEnqueueAccept"/>) or the
    /// cancellation token fires.
    /// </summary>
    /// <param name="cancellationToken">Cooperative cancellation.</param>
    /// <returns>The next incoming channel from the queue.</returns>
    /// <exception cref="SshException">Thrown with
    /// <see cref="SshErrorCode.ChannelUnknown"/> if the listener is disposed
    /// while waiting.</exception>
    public async Task<SshChannel> AcceptAsync(CancellationToken cancellationToken = default)
    {
        CancellationToken stop;
        lock (_acceptGate)
        {
            if (_disposed)
            {
                throw ListenerClosed();
            }
            if (_acceptQueue.TryDequeue(out SshChannel? channel))
            {
                return channel;
            }
            stop = _stopAccepts.Token;
        }

        // The queue is the only record of available channels. An empty
        // accept can own the session's next read or wait for another reader
        // to publish an open. Disposal must interrupt either kind of wait.
        using CancellationTokenSource? linked = cancellationToken.CanBeCanceled
            ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, stop) : null;
        try
        {
            while (true)
            {
                await _router.WaitForAcceptAsync(this, linked?.Token ?? stop, cancellationToken).ConfigureAwait(false);
                lock (_acceptGate)
                {
                    if (_disposed)
                    {
                        throw ListenerClosed();
                    }
                    if (_acceptQueue.TryDequeue(out SshChannel? channel))
                    {
                        return channel;
                    }
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException(cancellationToken);
        }
        catch (OperationCanceledException) when (_disposed)
        {
            throw ListenerClosed();
        }
        catch (ObjectDisposedException) when (_disposed)
        {
            throw ListenerClosed();
        }

        static SshException ListenerClosed() => new(SshErrorCode.ChannelUnknown,
            "Listener was disposed while waiting for an incoming channel.");
    }

    /// <summary>
    /// Stops the listener, wakes pending accepts and closes queued channels.
    /// Sends <c>cancel-tcpip-forward</c> with <c>want_reply=0</c> unless the
    /// entire session is closing. Safe to call multiple times.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        SshChannel[] queued;
        lock (_acceptGate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            queued = _acceptQueue.ToArray();
            _acceptQueue.Clear();
        }

        _session.UnregisterListener(this);
        await _stopAccepts.CancelAsync().ConfigureAwait(false);
        _stopAccepts.Dispose();

        // A session disconnect tears down all forwards and channels. Never
        // start a channel close handshake against a session that is exiting.
        bool canSend = false;
        try
        {
            if (!_session.IsDisposed)
            {
                await _router.SendGlobalRequestAsync("cancel-tcpip-forward", GlobalRequest.GetForwardExtraLength(Host),
                    (Host, BoundPort), GlobalRequest.WriteForwardExtra, wantReply: false, discardReply: false,
                    onSuccess: null, CancellationToken.None).ConfigureAwait(false);
                canSend = true;
            }
        }
        catch (Exception ex) when (ex is SshException or OperationCanceledException or ObjectDisposedException)
        {
            // The server cannot acknowledge further cleanup on a failed transport.
        }
        finally
        {
            foreach (SshChannel channel in queued)
            {
                if (canSend && !_session.IsDisposed)
                {
                    try
                    {
                        await channel.DisposeAsync().ConfigureAwait(false);
                        continue;
                    }
                    catch (Exception ex) when (ex is SshException or OperationCanceledException or ObjectDisposedException)
                    {
                        canSend = false;
                    }
                }
                _router.Unregister(channel);
            }
        }
    }
}
