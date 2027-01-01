//! How a trace tells of a stream's two sides.
const Stream = @import("../connection/Stream.zig");
const Trace = @import("Trace.zig");

/// Tells that a new stream is open, on the sides it has.
pub fn opened(trace: *Trace, stream: *const Stream) void {
    if (stream.sending != null) trace.streamChanged(stream.id, .sending, .open);
    if (stream.receiving != null) trace.streamChanged(stream.id, .receiving, .open);
}

/// Tells of each side that is done, once.
pub fn note(trace: *Trace, stream: *Stream) void {
    if (stream.sending) |*sending| if (sending.isDone()) close(trace, stream, .sending);
    if (stream.receiving) |*receiving| if (receiving.isDone()) close(trace, stream, .receiving);
}

fn close(trace: *Trace, stream: *Stream, side: Trace.Side) void {
    if (stream.told_closed.contains(side)) return;
    stream.told_closed.insert(side);
    trace.streamChanged(stream.id, side, .closed);
}
