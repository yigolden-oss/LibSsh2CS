using System.Text;

namespace LibSsh2CS.IO;

/// <summary>
/// Async filesystem IO helper for LibSsh2CS, used by
/// <see cref="SshKnownHosts.ReadFileAsync"/> and <see cref="SshKnownHosts.WriteFileAsync"/>.
/// </summary>
/// <remarks>
/// <para>
/// Mirrors the design of <c>LibGit2CS.IO.AsyncFileIO</c>: every method returns
/// <see cref="ValueTask"/> / <see cref="ValueTask{TResult}"/> so small-file
/// reads and writes can complete synchronously without allocating a
/// <see cref="Task"/>.
/// </para>
/// <para>
/// <b>ConfigureAwait</b>: every <c>await</c> uses
/// <c>.ConfigureAwait(false)</c> per the CA2007 convention enforced in
/// <c>source/LibSsh2CS/</c>.
/// </para>
/// <para>
/// <b>Encoding</b>: text helpers use UTF-8 without BOM, matching the on-disk
/// convention for OpenSSH <c>known_hosts</c> (ASCII-only in practice, but
/// UTF-8 is the safe superset).
/// </para>
/// <para>
/// <b>Convention-test allowlist:</b> this file is listed in
/// <c>AsyncConventionTests.s_bufferedFileIoAllowlist</c> as the designated
/// chokepoint for <see cref="File"/> IO. All other files in
/// <c>source/LibSsh2CS/</c> must not call <c>File.Read*</c> / <c>File.Write*</c>
/// directly.
/// </para>
/// </remarks>
internal static class AsyncFileIO
{
    private static readonly Encoding s_utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    /// <summary>
    /// Reads a file as UTF-8 text. Returns an empty string for an empty file.
    /// </summary>
    /// <param name="path">File path.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The file contents as a string.</returns>
    /// <exception cref="FileNotFoundException">Thrown if the file does not exist.</exception>
    public static Task<string> ReadAllTextAsync(string path, CancellationToken cancellationToken)
    {
        return File.ReadAllTextAsync(path, s_utf8NoBom, cancellationToken);
    }

    /// <summary>
    /// Writes text to a file as UTF-8 (no BOM). Overwrites the file if it
    /// already exists; creates it if it does not.
    /// </summary>
    /// <param name="path">File path.</param>
    /// <param name="content">The text to write.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public static Task WriteAllTextAsync(string path, string content, CancellationToken cancellationToken)
    {
        return WriteAtomicallyAsync(path, async (stream, token) =>
        {
            var writer = new StreamWriter(stream, s_utf8NoBom, leaveOpen: true);
            await using (writer.ConfigureAwait(false))
            {
                await writer.WriteAsync(content.AsMemory(), token).ConfigureAwait(false);
            }
        }, cancellationToken);
    }

    internal static async Task WriteAtomicallyAsync(string path, Func<Stream, CancellationToken, Task> writeAsync,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string destination = Path.GetFullPath(path);
        string temporary = Path.Combine(Path.GetDirectoryName(destination)!, Path.GetRandomFileName());
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            Options = FileOptions.Asynchronous,
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        // Only clean up a file we actually created. Closing the sibling must
        // succeed before the atomic rename can make it visible to readers.
        var stream = new FileStream(temporary, options);
        try
        {
            await using (stream.ConfigureAwait(false))
            {
                await writeAsync(stream, cancellationToken).ConfigureAwait(false);
            }

            cancellationToken.ThrowIfCancellationRequested();
            if (File.Exists(destination))
            {
                if (!OperatingSystem.IsWindows())
                {
                    File.SetUnixFileMode(temporary, File.GetUnixFileMode(destination));
                }
                // On Windows Replace also preserves the destination ACL.
                File.Replace(temporary, destination, destinationBackupFileName: null);
            }
            else
            {
                File.Move(temporary, destination);
            }
        }
        catch
        {
            File.Delete(temporary);
            throw;
        }
    }
}
