//! The one place where datagrams are received.
const std = @import("std");
const control = @import("control.zig");
const Io = std.Io;

/// The bytes each datagram of a call has to have room for: the most UDP carries, or a larger one would come cut.
pub const max_datagram = 65535;

/// What to do after a call.
pub const Outcome = enum {
    /// Receive again.
    fine,
    /// The system is short of something: receive again a little later.
    strained,
    /// An error std has no name for. The next call may go well, but not if it happens again and again.
    strange,
    /// The socket is no good any more.
    broken,
};

/// How to go on, and how many messages came.
pub const Received = struct { Outcome, usize };

/// The datagrams of one message: itself, or those of one sender that the system joined, all of one length but the last.
pub const Parts = struct {
    whole: Io.net.IncomingMessage,
    /// What is left of it.
    rest: []u8,
    len: usize,
    is_over: bool = false,

    /// Where nobody says how long each was, or 0 is said, the whole is one.
    pub fn init(message: *const Io.net.IncomingMessage) Parts {
        const len = control.lengthOf(message.control) orelse message.data.len;
        return .{ .whole = message.*, .rest = message.data, .len = if (len == 0) message.data.len else len };
    }

    /// Each with the control data of the whole: only datagrams with the same mark are joined.
    pub fn next(parts: *Parts) ?Io.net.IncomingMessage {
        if (parts.is_over) return null;
        var part = parts.whole;
        part.data = parts.rest[0..@min(parts.len, parts.rest.len)];
        parts.rest = parts.rest[part.data.len..];
        parts.is_over = parts.rest.len == 0;
        return part;
    }
};

/// Waits for datagrams, as many as the system gives in one call. `controls` is room for what the system says of each, one for each message, or none.
///
/// It is not timed: a datagram socket's receive cannot be on Windows. The task is canceled instead.
pub fn receive(io: Io, socket: *const Io.net.Socket, messages: []Io.net.IncomingMessage, controls: []control.Incoming, buffer: []u8) Io.Cancelable!Received {
    for (messages) |*message| message.* = .init;
    for (controls, messages[0..controls.len]) |*room, *message| message.control = room;
    const failure, const count = socket.receiveManyTimeout(io, messages, buffer, .{}, .none);
    const err = failure orelse return .{ .fine, count };
    return switch (err) {
        error.Canceled => error.Canceled,
        // About one datagram, or one that was sent before: the next is another matter.
        error.ConnectionResetByPeer, error.PortUnreachable, error.MessageOversize, error.ConnectionTimedOut, error.Timeout => .{ .fine, count },
        error.SystemResources, error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded, error.NetworkDown => .{ .strained, count },
        error.Unexpected => .{ .strange, count },
        else => .{ .broken, count },
    };
}
