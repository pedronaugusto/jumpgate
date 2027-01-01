//! One stream of a connection: bytes that arrive all and in order, or not at all.
//!
//! It is a handle: a copy is the same stream. It is good until `deinit`, which comes before its connection's. Another task
//! that waits on the stream then, or asks for something after, hears that it has ended: `StreamEnded`.
//!
//! For a task of its own a stream has `read`, `write`, `reader` and `writer`, which wait. For a loop that looks after many
//! things there are `tryRead`, `take`, `release` and `tryWrite`, which do not, and `Connection.wait` for all of them.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const Machine = @import("../connection/Connection.zig");
const Streams = @import("../connection/Streams.zig");
const Urgency = @import("../connection/Urgency.zig").Urgency;
const Hub = @import("Hub.zig");
const Link = @import("Link.zig");
const Io = std.Io;

/// Private: the endpoint and the connection.
hub: *Hub,
link: *Link,
id: wire.StreamId,
/// Whether it began before the handshake was done. What a server reads of such a one may be a copy of what its client said
/// once, until `Connection.confirmed`. At a client it was opened with the word, and the server may not take it:
/// `EarlyRejected`.
early: bool = false,

const Stream = @This();

/// The connection is over, and `Connection.ending` says why; or `Connection.finish` was called: then nothing new begins,
/// and `ending` is null until what was finished has gone.
const Closed = error{
    ConnectionClosed,
    /// The stream was opened early, and the server took none of that and did nothing with it. The same can be sent on a new
    /// stream. This one is over, and only to be let go.
    EarlyRejected,
};
/// This end ended the stream itself: `finish`, `reset` or `resetAt` for what it sends, `stop` for what it reads, `deinit`
/// for both.
const Over = error{StreamEnded};
/// The peer does not want what is sent; `fate` gives its code. Or this end ended the stream itself.
const Ended = Over || error{Stopped};
/// The stream only goes the other way.
const Way = error{WrongDirection};

pub const ReadError = Io.Cancelable || TakeError || error{
    /// The peer gave the stream up. `fate` gives its code. Where it still delivered the beginning, that was read before.
    Reset,
};
pub const WriteError = Io.Cancelable || TryWriteError;
pub const TakeError = Closed || Way || Over;
pub const TryWriteError = Closed || Way || Ended || std.mem.Allocator.Error;
pub const ResetAtError = Closed || Way || Ended || error{
    /// The peer did not say that it takes such a reset. Nothing was sent, and the stream is as it was: `reset` still can
    /// give it up.
    ResetAtUnsupported,
    /// More is promised than was written.
    SizeNotWritten,
    /// More is promised than by the reset before.
    SizeRaised,
};
/// What comes after bytes that are written: more, or nothing, so that they are the stream's last.
pub const After = Streams.After;
/// What there was to read: so many bytes, nothing now, the end, or the code the peer gave the stream up with.
pub const Taken = Streams.Copied;
/// How a stream stands, each way.
pub const Fate = Machine.Fate;
/// How much of a stream is delivered though it is reset: all that was `written` so far, or so many `bytes`.
pub const Reliable = Machine.Reliable;

/// The program is done with the stream. What was finished still goes, and so does what `resetAt` promised; what was not is
/// reset, and what was not read is refused, both with code 0.
pub fn deinit(stream: Stream, io: Io) void {
    stream.deinitWith(io, 0);
}

/// `deinit` that gives up what was not finished or read with a code of the program's: for a protocol whose codes say why,
/// as HTTP/3's do. Called in place of `deinit`.
pub fn deinitWith(stream: Stream, io: Io, code: u62) void {
    {
        var guard = stream.link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        // It went with all others, and its id may be a new one's. The connection may be settled now.
        if (stream.isRejected(&guard)) {
            if (stream.id.direction() == .bidirectional) machineOf(&guard).letGoRefused();
            return guard.value().hear(io);
        }
        machineOf(&guard).letGo(stream.id, code) catch |err| switch (err) {
            error.UnknownStream => aegis.assert.never("a stream is let go once"),
        };
        guard.value().hear(io);
        guard.value().wakeAll(io, .{ .readable = stream.id });
        guard.value().wakeAll(io, .{ .writable = stream.id });
        guard.value().wakeChanged(io, stream.id);
    }
    stream.wake(io);
}

fn machineOf(guard: *Link.Guarded.Guard) *Machine {
    return guard.value().machine orelse aegis.assert.never("a stream is of a connection that was made");
}

/// Whether it was opened early and the server took none of that.
fn isRejected(stream: Stream, guard: *Link.Guarded.Guard) bool {
    return stream.early and machineOf(guard).early() == .refused;
}

/// The connection, for a call that names the stream by its id.
fn machineFor(stream: Stream, guard: *Link.Guarded.Guard) error{EarlyRejected}!*Machine {
    return if (stream.isRejected(guard)) error.EarlyRejected else machineOf(guard);
}

/// Has the sending task look at the connection.
fn wake(stream: Stream, io: Io) void {
    stream.hub.schedule.ready(io, &stream.link.node);
}

fn wait(stream: Stream, guard: *Link.Guarded.Guard, io: Io, wanted: Link.Wanted) (Io.Cancelable || Closed)!void {
    return stream.link.waitFor(guard, io, &stream.hub.schedule, wanted);
}

/// Waits for bytes and copies what there is, as many as fit. 0 is the end, and only that; `into` has room for one at
/// least.
pub fn read(stream: Stream, io: Io, into: []u8) ReadError!usize {
    const count, const is_credit_due = blk: {
        var guard = try stream.link.core.acquire(io);
        defer guard.deinit(io);
        while (true) switch (try stream.copy(&guard, io, into, .given)) {
            .data => |many| break :blk .{ many, machineOf(&guard).isControlDue() },
            .end => return 0,
            .reset => return error.Reset,
            .empty => try stream.wait(&guard, io, .{ .readable = stream.id }),
        };
    };
    if (is_credit_due) stream.wake(io);
    return count;
}

/// `read` that does not wait: it says what there is now. `into` has room for a byte at least.
pub fn tryRead(stream: Stream, io: Io, into: []u8) TakeError!Taken {
    const taken, const is_credit_due = blk: {
        var guard = stream.link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        const taken = try stream.copy(&guard, io, into, .given);
        break :blk .{ taken, taken == .data and machineOf(&guard).isControlDue() };
    };
    if (is_credit_due) stream.wake(io);
    return taken;
}

/// `tryRead` that gives the peer no credit for the bytes yet: `release` does, once what they became is gone too.
pub fn take(stream: Stream, io: Io, into: []u8) TakeError!Taken {
    var guard = stream.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return stream.copy(&guard, io, into, .owed);
}

/// Gives the peer credit for `count` bytes that `take` gave: once for each byte, and before `deinit`, which gives back what
/// is left. To give back more than was taken is a mistake of the program's, and stops it.
///
/// On a stream that was reset, stopped, rejected or let go it does nothing, as the peer had its credit then, and on a
/// connection that is over it does no harm.
pub fn release(stream: Stream, io: Io, count: usize) Way!void {
    const is_credit_due = blk: {
        var guard = stream.link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        if (stream.isRejected(&guard)) return;
        const machine = machineOf(&guard);
        machine.release(stream.id, count) catch |err| switch (err) {
            error.UnknownStream => return,
            else => |other| return other,
        };
        break :blk machine.isControlDue();
    };
    if (is_credit_due) stream.wake(io);
}

/// Takes what there is. `credit_for_it`: whether the peer gets its credit at once or is owed it.
fn copy(stream: Stream, guard: *Link.Guarded.Guard, io: Io, into: []u8, credit_for_it: enum { given, owed }) TakeError!Taken {
    aegis.assert.invariant(into.len > 0, "there is room for what is read");
    const machine = try stream.machineFor(guard);
    const said = switch (credit_for_it) {
        .given => machine.read(stream.id, into),
        .owed => machine.takeInto(stream.id, into),
    };
    const taken = said catch |err| switch (err) {
        error.UnknownStream => return error.StreamEnded,
        else => |other| return other,
    };
    guard.value().noteListed(io);
    // A reset that left the stream its beginning holds from where that was read, and no datagram tells the others of it.
    if (taken == .data and (try stream.fateOf(guard)).receiving == .reset) guard.value().hear(io);
    // What came before the connection closed was given first.
    if (taken == .empty and guard.value().ending != null) return error.ConnectionClosed;
    return taken;
}

/// How the stream stands, each way: whether the peer has all of what was finished, whether everything came, and who gave up
/// what, with the peer's code. It waits for nothing, and answers after the connection is over too, as it stood then: of a
/// half that was `ended` nobody knows any more whether the peer has it. Both halves are `none` once the stream was let go,
/// and where it was opened early and the server did not take it.
///
/// To hear when it changes, and not of the bytes that come meanwhile, look and then give `Connection.wait` what was seen:
///
/// ```
/// while (true) {
///     const seen = stream.fate(io); // before the look at what is to be done
///     if (seen.sending == .stopped or seen.receiving == .reset) break; // the peer gave it up
///     if (seen.sending == .none and seen.receiving == .none) break; // it was let go, or never taken: no news comes of it
///     // do what can be done
///     _ = try connection.wait(io, &.{stream.changedSince(seen)}, .none);
/// }
/// ```
pub fn fate(stream: Stream, io: Io) Fate {
    var guard = stream.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return stream.fateOf(&guard) catch |err| switch (err) {
        error.StreamEnded, error.EarlyRejected => .gone,
    };
}

/// What to give `Connection.wait` for news of the stream: it holds once `fate` would say something else than `seen`.
pub fn changedSince(stream: Stream, seen: Fate) Link.Wanted {
    return .{ .changed = .{ .stream = stream.id, .early = stream.early, .since = seen } };
}

fn fateOf(stream: Stream, guard: *Link.Guarded.Guard) (Over || error{EarlyRejected})!Fate {
    const machine = try stream.machineFor(guard);
    return machine.fate(stream.id) catch |err| switch (err) {
        error.UnknownStream => error.StreamEnded,
    };
}

/// Copies all of `bytes` into the stream's buffer, and waits where the peer or the buffer's bound holds it back. It returns
/// before they have gone.
pub fn write(stream: Stream, io: Io, bytes: []const u8) WriteError!void {
    var rest = bytes;
    while (rest.len > 0) rest = rest[try stream.writeSome(io, rest)..];
}

/// Waits until some of `bytes` can go, copies those, and returns how many.
pub fn writeSome(stream: Stream, io: Io, bytes: []const u8) WriteError!usize {
    if (bytes.len == 0) return 0;
    const count = blk: {
        var guard = try stream.link.core.acquire(io);
        defer guard.deinit(io);
        while (true) {
            const machine = try stream.machineFor(&guard);
            const taken = machine.write(stream.id, bytes) catch |err| return stream.explain(&guard, err);
            if (taken > 0) break :blk taken;
            try stream.wait(&guard, io, .{ .writable = stream.id });
        }
    };
    stream.wake(io);
    return count;
}

/// `writeSome` that does not wait: 0 where there is no credit now. That the peer refuses the stream, `Stopped`, is known
/// once its word has come; what was taken before goes nowhere.
pub fn tryWrite(stream: Stream, io: Io, bytes: []const u8) TryWriteError!usize {
    if (bytes.len == 0) return 0;
    return stream.tryWriteParts(io, &.{bytes}, .more);
}

/// `tryWrite` of several parts one after the other, and for `.end` of the stream's end behind them, as `finish` gives it.
/// They go in one packet where they fit: a header, a body's first bytes and the end of a small answer.
///
/// Returns how many bytes of all parts together were taken. The stream is finished only where that is all of them: after
/// fewer the rest is to be written, with its end.
pub fn tryWriteParts(stream: Stream, io: Io, parts: []const []const u8, after: After) TryWriteError!usize {
    const count, const is_blocked = blk: {
        var guard = stream.link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        const machine = try stream.machineFor(&guard);
        const taken = machine.writeParts(stream.id, parts, after) catch |err| return stream.explain(&guard, err);
        // Another task that waits to write is told of the end.
        if (after == .end) {
            guard.value().wakeAll(io, .{ .writable = stream.id });
            guard.value().wakeChanged(io, stream.id);
        }
        // The peer may have to hear that it holds the stream back.
        break :blk .{ taken, machine.isControlDue() };
    };
    if (count > 0 or is_blocked or after == .end) stream.wake(io);
    return count;
}

fn explain(stream: Stream, guard: *Link.Guarded.Guard, err: Machine.WriteError) TryWriteError {
    return switch (err) {
        error.UnknownStream => error.StreamEnded,
        error.StreamEnded => if ((try stream.fateOf(guard)).sending == .stopped) error.Stopped else error.StreamEnded,
        else => |other| other,
    };
}

/// How many bytes `tryWrite` would take now: none where the stream has ended.
pub fn credit(stream: Stream, io: Io) (Closed || Way)!usize {
    var guard = stream.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    const machine = try stream.machineFor(&guard);
    return machine.credit(stream.id) catch |err| switch (err) {
        error.UnknownStream => 0,
        else => |other| other,
    };
}

/// How many bytes written the peer has not acknowledged yet, those that wait here with them: 0 once its transport has all,
/// and where the stream was reset, rejected or let go, or has no direction to send in. After `resetAt` those count that it
/// promised.
///
/// It gets smaller as long as anything of the stream arrives, so it tells a slow network from a peer that is gone. `tryWrite`
/// does not: it takes more only once the peer has read, and said so.
pub fn held(stream: Stream, io: Io) u64 {
    var guard = stream.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    if (stream.isRejected(&guard)) return 0;
    return machineOf(&guard).held(stream.id) catch |err| switch (err) {
        error.UnknownStream, error.WrongDirection => 0,
    };
}

/// Ends the stream after what was written. It returns at once: `delivered` waits until the peer has it.
pub fn finish(stream: Stream, io: Io) (Closed || Way || Ended)!void {
    {
        var guard = stream.link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        const machine = try stream.machineFor(&guard);
        machine.finishStream(stream.id) catch |err| return stream.explainEnd(&guard, err);
        guard.value().wakeAll(io, .{ .writable = stream.id });
        guard.value().wakeChanged(io, stream.id);
    }
    stream.wake(io);
}

/// Gives up sending, and tells the peer with this code. What it does not have yet it may never get. After `resetAt` it takes
/// back what that promised, and the code stays the one that was given first.
pub fn reset(stream: Stream, io: Io, code: u62) (Closed || Way || Ended)!void {
    {
        var guard = stream.link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        const machine = try stream.machineFor(&guard);
        machine.resetStream(stream.id, code) catch |err| return stream.explainEnd(&guard, err);
        guard.value().wakeAll(io, .{ .writable = stream.id });
        guard.value().wakeChanged(io, stream.id);
    }
    stream.wake(io);
}

/// Gives up sending, but for the beginning of the stream: the peer gets that, and reads it before the code. `.written`
/// promises all that was written so far, such as a header that says whose stream it is. It returns at once, and the promise
/// holds after `deinit` too; `held` is 0 once the peer has it.
///
/// Called again it can promise less and never more, and the code stays the one that was given first. `ResetAtUnsupported`
/// where the peer did not say that it takes such a reset, as it does with `StreamLimits.reset_at`: nothing was sent then.
pub fn resetAt(stream: Stream, io: Io, code: u62, reliable: Reliable) ResetAtError!void {
    {
        var guard = stream.link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        const machine = try stream.machineFor(&guard);
        machine.resetStreamAt(stream.id, code, reliable) catch |err| switch (err) {
            error.ResetAtUnsupported, error.SizeNotWritten, error.SizeRaised => |refused| return refused,
            else => |other| return stream.explainEnd(&guard, other),
        };
        guard.value().wakeAll(io, .{ .writable = stream.id });
        guard.value().wakeChanged(io, stream.id);
    }
    stream.wake(io);
}

fn explainEnd(stream: Stream, guard: *Link.Guarded.Guard, err: Machine.FinishError) (Closed || Way || Ended) {
    return switch (err) {
        error.UnknownStream => error.StreamEnded,
        error.StreamEnded => if ((try stream.fateOf(guard)).sending == .stopped) error.Stopped else error.StreamEnded,
        else => |other| other,
    };
}

/// Refuses what the peer still sends, with this code. What came and was not read is gone, and whoever reads is told
/// `StreamEnded`. On a stream that was let go it does nothing.
pub fn stop(stream: Stream, io: Io, code: u62) (Closed || Way)!void {
    {
        var guard = stream.link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        const machine = try stream.machineFor(&guard);
        machine.stopStream(stream.id, code) catch |err| switch (err) {
            error.UnknownStream => return,
            else => |other| return other,
        };
        guard.value().wakeAll(io, .{ .readable = stream.id });
        guard.value().wakeChanged(io, stream.id);
    }
    stream.wake(io);
}

/// Waits until the peer's transport has all of a stream that was finished. `StreamEnded` where it was reset instead. `fate`
/// says how that stands without waiting.
pub fn delivered(stream: Stream, io: Io) (Io.Cancelable || Closed || Way || Ended)!void {
    var guard = try stream.link.core.acquire(io);
    defer guard.deinit(io);
    while (true) {
        const seen = try stream.fateOf(&guard);
        switch (seen.sending) {
            .delivered => return,
            .stopped => return error.Stopped,
            .given_up => return error.StreamEnded,
            .none => return error.WrongDirection,
            .open, .ended => try stream.wait(&guard, io, stream.changedSince(seen)),
        }
    }
}

/// Sets how soon its data goes, beside the other streams and the datagrams. Streams as urgent take turns where they share.
/// On a stream that was let go it does nothing.
pub fn prioritize(stream: Stream, io: Io, urgency: Urgency, shares: bool) (Closed || Way)!void {
    var guard = stream.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    const machine = try stream.machineFor(&guard);
    return machine.prioritize(stream.id, urgency, shares) catch |err| switch (err) {
        error.UnknownStream => {},
        else => |other| other,
    };
}

/// Reads through std's interface. It stays in place while `interface` is used.
pub fn reader(stream: Stream, io: Io, buffer: []u8) Reader {
    return .{ .stream = stream, .io = io, .interface = .{ .vtable = &.{ .stream = Reader.streamInto }, .buffer = buffer, .seek = 0, .end = 0 } };
}

pub const Reader = struct {
    stream: Stream,
    io: Io,
    interface: Io.Reader,
    /// Why the last read failed.
    err: ?ReadError = null,

    fn streamInto(interface: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const r: *Reader = @alignCast(@fieldParentPtr("interface", interface));
        const into = limit.slice(try w.writableSliceGreedy(1));
        if (into.len == 0) return 0;
        const count = r.stream.read(r.io, into) catch |err| {
            r.err = err;
            return error.ReadFailed;
        };
        if (count == 0) return error.EndOfStream;
        w.advance(count);
        return count;
    }
};

/// Writes through std's interface. It stays in place while `interface` is used. Its `flush` hands everything to the
/// connection; `finish` ends the stream.
pub fn writer(stream: Stream, io: Io, buffer: []u8) Writer {
    return .{ .stream = stream, .io = io, .interface = .{ .vtable = &.{ .drain = Writer.drain }, .buffer = buffer } };
}

pub const Writer = struct {
    stream: Stream,
    io: Io,
    interface: Io.Writer,
    /// Why the last write failed.
    err: ?WriteError = null,

    fn drain(interface: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const w: *Writer = @alignCast(@fieldParentPtr("interface", interface));
        try w.write(interface.buffered());
        interface.end = 0;
        var count: usize = 0;
        for (data[0 .. data.len - 1]) |bytes| {
            try w.write(bytes);
            count += bytes.len;
        }
        for (0..splat) |_| {
            try w.write(data[data.len - 1]);
            count += data[data.len - 1].len;
        }
        return count;
    }

    fn write(w: *Writer, bytes: []const u8) error{WriteFailed}!void {
        w.stream.write(w.io, bytes) catch |err| {
            w.err = err;
            return error.WriteFailed;
        };
    }
};
