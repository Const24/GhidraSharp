namespace Const24.GhidraSharp;

public sealed partial class GhidraServer
{
    /// <summary>
    /// The JVM's output, kept to a bounded tail. The pipes must go on being drained for the whole
    /// process lifetime or a full pipe blocks the JVM, and only its end is ever read, into a message about
    /// a failure — so keeping all of it is a steady leak per server, for hours, times N in a pool.
    /// </summary>
    private sealed class ProcessLog
    {
        private const int MaxLines = 200;
        private const int MaxTailLines = 20;
        private const int MaxTailChars = 4096;
        private readonly Queue<string> _lines = new();

        public void Append(string? line)
        {
            if (line is null)
            {
                return;
            }
            lock (_lines)
            {
                _lines.Enqueue(line);
                while (_lines.Count > MaxLines)
                {
                    _lines.Dequeue();
                }
            }
        }

        public override string ToString()
        {
            lock (_lines)
            {
                return string.Join(Environment.NewLine, _lines);
            }
        }

        public string Tail()
        {
            string tail;
            lock (_lines)
            {
                tail = string.Join(Environment.NewLine, _lines.TakeLast(MaxTailLines));
            }
            return tail.Length <= MaxTailChars ? tail : tail[^MaxTailChars..];
        }
    }
}
