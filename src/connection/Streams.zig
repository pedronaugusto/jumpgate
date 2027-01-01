//! All streams of a connection: which there are, how many there may be, what the windows allow in both directions, and
//! whose data goes next. Out of memory, a call has changed nothing that matters: a frame of the peer's closes the
//! connection then, a call of the application's can be made again.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const list = @import("list.zig");
const Stream = @import("Stream.zig");
const Builder = @import("Builder.zig");
const Event = @import("Event.zig").Event;
const Sent = @import("Sent.zig");
const Trace = @import("../qlog/Trace.zig");
const sides = @import("../qlog/sides.zig");
const Fault = @import("Fault.zig");
const Urgency = @import("Urgency.zig").Urgency;
const Allocator = std.mem.Allocator;
const Instant = time.Instant;
const Span = time.Span;
const StreamId = wire.StreamId;
const StreamCount = wire.StreamCount;
const Direction = wire.Direction;
const Role = wire.Role;

/// How many streams the peer may have open, and how much memory streams may take.
pub const Limits = struct {
    /// Bidirectional streams the peer may have open at once.
    bidirectional: u32 = 100,
    /// Unidirectional ones.
    unidirectional: u32 = 100,
    /// How many bytes of one stream may wait to be read, at first and once its reader keeps up.
    window: u32 = 256 * 1024,
    max_window: u32 = 8 * 1024 * 1024,
    /// The same for all streams together, and so what bounds a connection's memory. A stream's reaches from the first byte
    /// that was not read to the last that came, and those together never reach further than this window. As the memory
    /// doubles when it grows, it is less than twice that; a stream that was read down to a few bytes has less than four
    /// times what it still reaches over. Besides there are 2 KiB a stream, 64 KiB for all, and 16 bytes for each piece that
    /// waits behind a gap, 1024 of them a stream at most.
    ///
    /// A peer gets there with a few small packets, as each may lie at the far end of a window. Set it low where many clients
    /// come: it grows by itself for whoever sends what is read.
    connection_window: u32 = 1024 * 1024,
    max_connection_window: u32 = 32 * 1024 * 1024,
    /// How many bytes written are kept until they are acknowledged, all streams together. The memory for them is bounded by
    /// this as that for what comes is by `connection_window`.
    send_buffer: u32 = 8 * 1024 * 1024,
    /// Whether the peer may reset a stream and still have its beginning delivered, with RESET_STREAM_AT frames
    /// (draft-ietf-quic-reliable-stream-reset-11). A server that turns this off refuses the early data of clients that
    /// remember it.
    reset_at: bool = false,
};

/// A call names a stream that is not there: it never was, it is over and all was said about it, or it was let go.
const Unknown = error{UnknownStream};
/// The stream does not go that way.
const Way = error{WrongDirection};
pub const OpenError = Allocator.Error || error{
    /// The peer allows no more now. The event `more_streams` says when it does.
    StreamLimitReached,
};
/// The stream was finished or reset.
const Ended = error{StreamEnded};
pub const WriteError = Allocator.Error || Unknown || Way || Ended;
pub const FinishError = Unknown || Way || Ended;
pub const ResetAtError = FinishError || error{
    /// The peer did not say that it takes RESET_STREAM_AT frames. Nothing was sent, and the stream is as it was.
    ResetAtUnsupported,
    /// More is promised than was written.
    SizeNotWritten,
    /// More is promised than by the reset before.
    SizeRaised,
};
/// About a stream that is there, whatever became of it.
pub const AskError = Unknown || Way;
/// `StreamEnded`: this end gave the stream up with `stop`, so nothing of it is read any more.
pub const ReadError = AskError || Ended;

/// What comes on a stream after the bytes that are written.
pub const After = enum {
    /// More, or the end by a call of its own.
    more,
    /// Nothing: they are the last.
    end,
};

/// How much of a stream that is reset is still delivered.
pub const Reliable = union(enum) {
    /// All that was written so far. After a reset that is what the one before promised.
    written,
    /// So many bytes from the stream's first on, no more than were written.
    bytes: u62,
};

/// What there is to read of a stream.
pub const Read = union(enum) {
    /// Bytes, lent until the next call on the connection, whatever it is about.
    data: []const u8,
    /// Nothing now.
    empty,
    /// All was read and no more comes. Said once: the stream may be gone after it.
    end,
    /// The peer gave the stream up, with this code. Said until the event `reset` was heard.
    reset: u62,
};

/// What `read` did.
pub const Copied = union(enum) {
    /// So many bytes were copied.
    data: usize,
    empty,
    /// As in `Read`.
    end,
    reset: u62,
};

/// Streams this end opens.
const Local = struct {
    opened: u64 = 0,
    limit: StreamCount = .literal(0),
    /// Whether one could not be opened, and whether the peer is to be told.
    is_wanting: bool = false,
    is_block_due: bool = false,
    /// Whether the application is to hear that there can be more.
    is_told: bool = true,
};

/// Streams the peer opens.
const Remote = struct {
    opened: u64 = 0,
    /// How many of them the application has heard of.
    announced: u64 = 0,
    over: u64 = 0,
    concurrent: u32,
    limit: u64,
    is_limit_due: bool = false,

    fn init(concurrent: u32) Remote {
        return .{ .concurrent = concurrent, .limit = concurrent };
    }

    /// Lets the peer open as many more as are over, once it has used up half of what it may.
    fn renew(remote: *Remote) void {
        const next = @min(remote.over + remote.concurrent, StreamCount.maximum);
        if (next > remote.limit and remote.limit - remote.opened <= remote.concurrent / 2) remote.is_limit_due = true;
    }
};

/// So much memory the streams of a connection keep in each direction though nothing is in it: they are used over and over by
/// a reader that keeps up, and by a sender whose peer does, with no call to the allocator for each packet.
pub const spare_memory = 64 * 1024;

/// What the peer may send on all streams together.
const Inflow = struct {
    credit: Stream.Credit,
    is_limit_due: bool = false,
    /// The memory the streams have for what comes.
    memory: usize = 0,
};

/// What this end may send on all streams together.
const Outflow = struct {
    limit: u62 = 0,
    /// The bytes written: each has its credit already.
    written: u62 = 0,
    /// Those of them that are kept.
    buffered: u64 = 0,
    /// Those that never went.
    unsent: u64 = 0,
    /// The memory the streams have for them.
    memory: usize = 0,
    blocked_at: ?u62 = null,
    told_blocked: ?u62 = null,
};

const Scheduled = list.List(Stream, "scheduled");
const Controlled = list.List(Stream, "controlled");
const Marked = list.List(Stream, "marked");
const Awaited = list.List(Stream, "awaited");
const Listed = list.List(Stream, "listed");

role: Role,
limits: Limits,
/// Whether they go though the handshake is not done, as early data does.
is_early: bool = false,
by_id: std.AutoHashMapUnmanaged(StreamId, *Stream) = .empty,
/// How many of them go both ways.
two_way: u32 = 0,
/// How many of those the peer refused as early data the application holds still, both ways.
refused_held: u32 = 0,
/// How many streams left the table since it was put in order. Each leaves a mark in std's table that a search goes past.
removed: u32 = 0,
local: std.enums.EnumArray(Direction, Local) = .initFill(.{}),
remote: std.enums.EnumArray(Direction, Remote),
inflow: Inflow,
outflow: Outflow = .{},
/// How far the peer lets a new stream go: one it opened, one this end opened both ways, one this end opened one way.
peer_window_remote: u62 = 0,
peer_window_local: u62 = 0,
peer_window_one_way: u62 = 0,
/// Whether the peer takes RESET_STREAM_AT frames.
peer_takes_reset_at: bool = false,
scheduled: [std.enums.values(Urgency).len]Scheduled = @splat(.{}),
controlled: Controlled = .{},
marked: Marked = .{},
awaited: Awaited = .{},
/// Those `nextReadable` gives, and whether a call of the application's own put one there since `wasListed` was asked.
listed: Listed = .{},
is_newly_listed: bool = false,
/// Streams that were finished, or reset with a part that is delivered, and of which the peer does not have all that was
/// promised.
unfinished: usize = 0,
trace: ?*Trace = null,

const Streams = @This();

pub fn init(role: Role, limits: Limits, now: Instant) Streams {
    return .{
        .role = role,
        .limits = limits,
        .remote = .init(.{ .bidirectional = .init(limits.bidirectional), .unidirectional = .init(limits.unidirectional) }),
        .inflow = .{ .credit = .{ .limit = limits.connection_window, .window = limits.connection_window, .judged_at = now } },
    };
}

pub fn deinit(streams: *Streams, gpa: Allocator) void {
    var all = streams.by_id.valueIterator();
    while (all.next()) |stream| {
        stream.*.deinit(gpa);
        gpa.destroy(stream.*);
    }
    streams.by_id.deinit(gpa);
    streams.* = undefined;
}

/// Writes what the peer may do into this end's parameters.
pub fn describe(streams: *const Streams, parameters: *wire.Parameters) void {
    parameters.initial_max_data = streams.inflow.credit.limit;
    parameters.initial_max_stream_data_bidi_local = streams.limits.window;
    parameters.initial_max_stream_data_bidi_remote = streams.limits.window;
    parameters.initial_max_stream_data_uni = streams.limits.window;
    parameters.initial_max_streams_bidi = .clamp(streams.limits.bidirectional);
    parameters.initial_max_streams_uni = .clamp(streams.limits.unidirectional);
    parameters.reset_stream_at = streams.limits.reset_at;
}

/// Takes what this end may do from the peer's parameters. Its names are the peer's: a stream local to it is remote here. Of
/// streams that are there already each gets what it has more by them (RFC 9000 §7.4.1); less is never given.
pub fn allow(streams: *Streams, parameters: *const wire.Parameters) void {
    streams.peer_window_remote = parameters.initial_max_stream_data_bidi_local;
    streams.peer_window_local = parameters.initial_max_stream_data_bidi_remote;
    streams.peer_window_one_way = parameters.initial_max_stream_data_uni;
    streams.peer_takes_reset_at = parameters.reset_stream_at;
    streams.onMaxData(parameters.initial_max_data);
    var all = streams.by_id.valueIterator();
    while (all.next()) |stream| if (stream.*.sending) |*sending| streams.widen(stream.*, sending, streams.peerWindow(stream.*.id));
    streams.raise(.bidirectional, parameters.initial_max_streams_bidi);
    streams.raise(.unidirectional, parameters.initial_max_streams_uni);
}

/// How far the peer lets a new stream go.
fn peerWindow(streams: *const Streams, id: StreamId) u62 {
    if (id.direction() == .unidirectional) return streams.peer_window_one_way;
    return if (id.initiator() == streams.role) streams.peer_window_local else streams.peer_window_remote;
}

/// Lets go of every stream, as if there had never been one: the peer refused all that was said of them. Whoever waits to open
/// one still does. Of those it held the application knows until it calls `letGoRefused`.
pub fn restart(streams: *Streams, gpa: Allocator, now: Instant) void {
    var fresh: Streams = .init(streams.role, streams.limits, now);
    fresh.trace = streams.trace;
    for (std.enums.values(Direction)) |direction| {
        fresh.local.getPtr(direction).is_wanting = streams.local.getPtrConst(direction).is_wanting;
    }
    var all = streams.by_id.iterator();
    while (all.next()) |entry| {
        if (entry.value_ptr.*.is_held and entry.key_ptr.direction() == .bidirectional) fresh.refused_held += 1;
    }
    streams.deinit(gpa);
    streams.* = fresh;
}

fn create(streams: *Streams, gpa: Allocator, now: Instant, id: StreamId) Allocator.Error!*Stream {
    const is_ours = id.initiator() == streams.role;
    const is_two_way = id.direction() == .bidirectional;
    try streams.by_id.ensureUnusedCapacity(gpa, 1);
    const stream = try gpa.create(Stream);
    stream.* = .{
        .id = id,
        .sending = if (is_two_way or is_ours) .{ .limit = streams.peerWindow(id) } else null,
        .receiving = if (is_two_way or !is_ours) .{ .credit = .{ .limit = streams.limits.window, .window = streams.limits.window, .judged_at = now } } else null,
    };
    stream.is_early = streams.is_early;
    streams.by_id.putAssumeCapacity(id, stream);
    if (is_two_way) streams.two_way += 1;
    if (streams.trace) |trace| sides.opened(trace, stream);
    return stream;
}

/// Lets go of a stream there is nothing left to say about.
fn settle(streams: *Streams, gpa: Allocator, stream: *Stream) void {
    if (streams.trace) |trace| sides.note(trace, stream);
    if (!stream.isDone()) return;
    streams.scheduled[@backingInt(stream.urgency)].remove(stream);
    streams.controlled.remove(stream);
    streams.marked.remove(stream);
    streams.awaited.remove(stream);
    streams.listed.remove(stream);
    if (stream.id.initiator() != streams.role) {
        const remote = streams.remote.getPtr(stream.id.direction());
        remote.over += 1;
        remote.renew();
    }
    _ = streams.by_id.remove(stream.id);
    if (stream.id.direction() == .bidirectional) streams.two_way -= 1;
    streams.removed += 1;
    if (streams.removed > streams.by_id.capacity() / 4) {
        streams.by_id.rehash(std.hash_map.AutoContext(StreamId){});
        streams.removed = 0;
    }
    if (stream.sending) |*sending| streams.outflow.memory -= sending.buffer.memoryLen();
    if (stream.receiving) |*receiving| streams.inflow.memory -= receiving.assembler.memoryLen();
    stream.deinit(gpa);
    gpa.destroy(stream);
}

// The application's side.

/// Opens a stream. The peer hears of it with its first frame.
pub fn open(streams: *Streams, gpa: Allocator, now: Instant, direction: Direction) OpenError!StreamId {
    const local = streams.local.getPtr(direction);
    if (streams.openable(direction) == 0) {
        streams.wantStreams(direction);
        return error.StreamLimitReached;
    }
    const id: StreamId = .init(streams.role, direction, @intCast(local.opened)); // safe: below a limit of 2^60
    _ = try streams.create(gpa, now, id);
    local.opened += 1;
    return id;
}

/// How many more streams the peer allows now.
pub fn openable(streams: *const Streams, direction: Direction) u64 {
    const local = streams.local.getPtrConst(direction);
    return local.limit.raw() -| local.opened;
}

/// Where the peer allows none now it is told that it holds this end back, and the event `more_streams` says when there
/// can be one.
pub fn wantStreams(streams: *Streams, direction: Direction) void {
    if (streams.openable(direction) > 0) return;
    const local = streams.local.getPtr(direction);
    if (!local.is_wanting) local.is_block_due = true;
    local.is_wanting = true;
}

/// `wantStreams` for whoever waits for the end of the handshake. The peer is not at fault, so it is told nothing.
pub fn awaitHandshake(streams: *Streams, direction: Direction) void {
    streams.local.getPtr(direction).is_wanting = true;
}

/// Has those hear who waited for a stream that can be opened now.
pub fn tellOpenable(streams: *Streams) void {
    for (std.enums.values(Direction)) |direction| {
        const local = streams.local.getPtr(direction);
        if (!local.is_wanting or streams.openable(direction) == 0) continue;
        local.is_wanting = false;
        local.is_block_due = false;
        local.is_told = false;
    }
}

/// Whether a stream began before the handshake was done.
pub fn isEarly(streams: *const Streams, id: StreamId) Unknown!bool {
    return (try streams.find(id)).is_early;
}

fn find(streams: *const Streams, id: StreamId) Unknown!*Stream {
    const stream = streams.by_id.get(id) orelse return error.UnknownStream;
    // One that was let go may be here for as long as the peer has not heard its end.
    return if (stream.is_let_go) error.UnknownStream else stream;
}

fn findSending(streams: *const Streams, id: StreamId) (Unknown || Way)!struct { *Stream, *Stream.Sending } {
    const stream = try streams.find(id);
    if (stream.sending) |*sending| return .{ stream, sending };
    return error.WrongDirection;
}

fn findReceiving(streams: *const Streams, id: StreamId) (Unknown || Way)!struct { *Stream, *Stream.Receiving } {
    const stream = try streams.find(id);
    if (stream.receiving) |*receiving| return .{ stream, receiving };
    return error.WrongDirection;
}

fn creditOf(streams: *const Streams, sending: *const Stream.Sending) usize {
    if (sending.fin != null or sending.reset != null) return 0;
    const of_stream = sending.limit -| sending.buffer.end;
    const of_all = streams.outflow.limit -| streams.outflow.written;
    const of_memory = streams.limits.send_buffer -| streams.outflow.buffered;
    return std.math.lossyCast(usize, @min(of_stream, of_all, of_memory));
}

/// How many bytes a write to the stream would take now.
pub fn credit(streams: *const Streams, id: StreamId) (Unknown || Way)!usize {
    _, const sending = try streams.findSending(id);
    return streams.creditOf(sending);
}

/// Whether a write would say anything but that there is no credit: it takes bytes, or the stream has ended.
pub fn isWritable(streams: *const Streams, id: StreamId) AskError!bool {
    _, const sending = try streams.findSending(id);
    return sending.fin != null or sending.reset != null or streams.creditOf(sending) > 0;
}

/// Where a write would take nothing, the event `writable` says when it does, as after one that was cut short.
pub fn wantCredit(streams: *Streams, id: StreamId) AskError!void {
    if (try streams.isWritable(id)) return;
    const stream, const sending = try streams.findSending(id);
    streams.waitForCredit(stream, sending);
}

/// Takes as many of the bytes of `parts`, one part after the other, as there is credit for, and returns how many. Where that
/// is not all, the event `writable` says when more go; where it is all and nothing is to follow, the stream is finished.
pub fn write(streams: *Streams, gpa: Allocator, id: StreamId, parts: []const []const u8, after: After) WriteError!usize {
    const stream, const sending = try streams.findSending(id);
    if (sending.fin != null or sending.reset != null) return error.StreamEnded;
    var whole: usize = 0;
    for (parts) |part| whole +|= part.len;
    const taken = @min(whole, streams.creditOf(sending));
    const before = sending.buffer.memoryLen();
    try sending.buffer.reserve(gpa, taken);
    streams.outflow.memory += sending.buffer.memoryLen() - before;
    var left = taken;
    for (parts) |part| {
        const some = part[0..@min(part.len, left)];
        sending.buffer.append(some);
        left -= some.len;
    }
    streams.outflow.written += @intCast(taken); // safe: within the credit
    streams.outflow.buffered += taken;
    streams.outflow.unsent += taken;
    if (taken < whole) {
        streams.waitForCredit(stream, sending);
    } else if (after == .end) streams.endAfter(stream, sending);
    streams.schedule(stream);
    return taken;
}

fn waitForCredit(streams: *Streams, stream: *Stream, sending: *Stream.Sending) void {
    sending.is_wanting = true;
    // One its own limit holds back hears of that limit, and need not be asked whenever the others get credit.
    if (sending.limit > sending.buffer.end) streams.awaited.append(stream) else streams.awaited.remove(stream);
    if (sending.limit == sending.buffer.end and sending.told_blocked != sending.limit) {
        sending.blocked_at = sending.limit;
        streams.controlled.append(stream);
    }
    const outflow = &streams.outflow;
    if (outflow.limit == outflow.written and outflow.told_blocked != outflow.limit) outflow.blocked_at = outflow.limit;
}

/// Ends the stream after what was written. The event `finished` says when the peer has all of it.
pub fn finish(streams: *Streams, id: StreamId) FinishError!void {
    const stream, const sending = try streams.findSending(id);
    if (sending.fin != null or sending.reset != null) return error.StreamEnded;
    streams.endAfter(stream, sending);
    streams.schedule(stream);
}

fn endAfter(streams: *Streams, stream: *Stream, sending: *Stream.Sending) void {
    sending.fin = .due;
    streams.unfinished += 1;
    sending.is_wanting = false;
    streams.awaited.remove(stream);
}

/// Gives up sending: what has not come does not have to any more. After `finish` it still can, as long as the peer does
/// not have everything. After `resetAt` it takes the promise back, and the code stays the one that was given first.
pub fn reset(streams: *Streams, gpa: Allocator, id: StreamId, code: u62) FinishError!void {
    const stream, const sending = try streams.findSending(id);
    if (sending.isReset() or sending.isDone()) return error.StreamEnded;
    streams.giveUp(gpa, stream, code, 0);
}

/// Gives up sending, but for the beginning of the stream: that is sent until the peer has it, and its reader gets it before
/// the code. Called again it can promise less, never more; the code stays the one that was given first. To promise nothing
/// is what `reset` does.
pub fn resetAt(streams: *Streams, gpa: Allocator, id: StreamId, code: u62, reliable: Reliable) ResetAtError!void {
    const stream, const sending = try streams.findSending(id);
    if (sending.isReset() or sending.isDone()) return error.StreamEnded;
    if (!streams.peer_takes_reset_at) return error.ResetAtUnsupported;
    // After a reset the buffer may end past what was promised: where more was acknowledged.
    const most = if (sending.reset) |before| before.reliable_size else sending.buffer.end;
    const size = switch (reliable) {
        .written => most,
        .bytes => |count| count,
    };
    if (sending.reset != null) {
        if (size > most) return error.SizeRaised;
        if (size == most) return;
    } else if (size > most) return error.SizeNotWritten;
    streams.giveUp(gpa, stream, code, size);
}

/// Resets a stream, or takes back some of what the reset before promised: then the code and the final size stay as they are
/// (draft-ietf-quic-reliable-stream-reset-11 §5.2). The reliable size is no more than was written or promised.
fn giveUp(streams: *Streams, gpa: Allocator, stream: *Stream, code: u62, reliable_size: u62) void {
    const sending = &stream.sending.?;
    const buffer = &sending.buffer;
    const outflow = &streams.outflow;
    if (sending.isUnfinished()) streams.unfinished -= 1;
    if (sending.reset) |*before| {
        before.reliable_size = reliable_size;
        before.delivery = .due;
    } else {
        // All that was written has credit, so the final size is within the peer's limits.
        const size = @max(buffer.sent, reliable_size);
        sending.reset = .{ .code = code, .final_size = size, .reliable_size = reliable_size };
        // What never goes gives its credit back.
        outflow.written -= buffer.end - size;
    }
    // Nothing but the reset and what it promises may be said of it from here on (§3.3).
    sending.blocked_at = null;
    sending.is_wanting = false;
    outflow.unsent -= buffer.unsent();
    outflow.buffered -= buffer.held();
    outflow.memory -= buffer.memoryLen();
    buffer.cut(gpa, reliable_size);
    outflow.unsent += buffer.unsent();
    outflow.buffered += buffer.held();
    outflow.memory += buffer.memoryLen();
    if (sending.isUnfinished()) streams.unfinished += 1;
    if (!sending.isWaiting()) streams.scheduled[@backingInt(stream.urgency)].remove(stream);
    streams.schedule(stream);
    streams.awaited.remove(stream);
    streams.controlled.append(stream);
    streams.wake();
}

/// Asks the peer to stop sending. What came and still comes is thrown away.
pub fn stop(streams: *Streams, gpa: Allocator, id: StreamId, code: u62) (Unknown || Way)!void {
    const stream, const receiving = try streams.findReceiving(id);
    if (receiving.isGivenUp() or receiving.is_end_read) return;
    receiving.stop = .{ .code = code };
    stream.marks.readable = false;
    streams.listed.remove(stream);
    if (receiving.final_size == null) streams.controlled.append(stream);
    streams.throwAway(gpa, receiving);
    streams.releaseAll(receiving);
    streams.settle(gpa, stream);
}

/// Sets how soon the stream goes, and whether it takes turns with others as urgent.
pub fn prioritize(streams: *Streams, id: StreamId, urgency: Urgency, shares: bool) (Unknown || Way)!void {
    const stream, _ = try streams.findSending(id);
    streams.place(stream, urgency, shares);
}

/// Puts a stream in another row of those that wait to send.
fn place(streams: *Streams, stream: *Stream, urgency: Urgency, shares: bool) void {
    streams.scheduled[@backingInt(stream.urgency)].remove(stream);
    stream.urgency = urgency;
    stream.shares = shares;
    streams.schedule(stream);
}

/// What there is of a stream both ways, for whoever knows only its id.
pub const Which = enum {
    /// It is there, and what was asked for it is done.
    there,
    /// Nothing more is sent on it.
    over,
    /// It may be opened, and nobody has: of one of the peer's nothing has come.
    to_come,
    /// Whoever would open it was not allowed so many.
    not_allowed,
};

/// Which it is, let go of or not.
pub fn which(streams: *const Streams, id: StreamId) Which {
    aegis.assert.invariant(id.direction() == .bidirectional, "a stream both ways is named");
    const local = streams.local.getPtrConst(.bidirectional);
    const remote = streams.remote.getPtrConst(.bidirectional);
    const is_ours = id.initiator() == streams.role;
    const limit: u64 = if (is_ours) local.limit.raw() else remote.limit;
    if (id.index() >= limit) return .not_allowed;
    if (id.index() >= if (is_ours) local.opened else remote.opened) return .to_come;
    const stream = streams.by_id.get(id) orelse return .over;
    const sending = if (stream.sending) |*sending| sending else aegis.assert.never("a stream both ways sends");
    // After a reset nothing is left but what it promised.
    const is_over = if (sending.reset != null) sending.buffer.isDelivered() else sending.isDone();
    return if (is_over) .over else .there;
}

/// `prioritize` for a stream both ways of the peer's, let go or not. It says which it is, and does nothing where it is not
/// there.
pub fn prioritizeTheirs(streams: *Streams, id: StreamId, urgency: Urgency, shares: bool) Which {
    aegis.assert.invariant(id.initiator() != streams.role, "a stream of the peer's is named");
    const found = streams.which(id);
    if (found == .there) streams.place(streams.by_id.get(id) orelse aegis.assert.never("it is there"), urgency, shares);
    return found;
}

/// Keeps the stream when all of it is over, for an application that asks about it instead of listening to events. It
/// counts against its limit until `letGo`.
pub fn hold(streams: *Streams, id: StreamId) Unknown!void {
    (try streams.find(id)).is_held = true;
}

/// The application is done with a stream, and hears nothing more of it. What it did not end is given up with this code, both
/// ways; what it finished still goes, and so does what a reset promised.
pub fn letGo(streams: *Streams, gpa: Allocator, id: StreamId, code: u62) Unknown!void {
    const stream = try streams.find(id);
    if (stream.sending) |*sending| {
        if (sending.fin == null and sending.reset == null) streams.giveUp(gpa, stream, code, 0);
    }
    if (stream.receiving != null) streams.stop(gpa, id, code) catch |err| switch (err) {
        error.UnknownStream, error.WrongDirection => aegis.assert.never("the stream was found, and receives"),
    };
    // What was taken to the end and never given back goes back now.
    if (stream.receiving) |*receiving| streams.releaseAll(receiving);
    // It is held until here, so `stop` left it.
    stream.is_held = false;
    stream.is_let_go = true;
    stream.marks = .{};
    streams.listed.remove(stream);
    streams.marked.remove(stream);
    streams.settle(gpa, stream);
}

/// The application is done with a stream both ways that it held when the peer refused it. Its id may be a new one's.
pub fn letGoRefused(streams: *Streams) void {
    aegis.assert.invariant(streams.refused_held > 0, "a refused stream is let go once");
    streams.refused_held -= 1;
}

/// Whether no stream both ways is left, and the application let go of each that was refused.
pub fn isSettled(streams: *const Streams) bool {
    return streams.two_way == 0 and streams.refused_held == 0;
}

/// How a stream stands, each way.
pub const Fate = struct {
    sending: Sending,
    receiving: Receiving,

    pub const Sending = union(enum) {
        /// There is no such half: the stream only goes the other way, or there is nothing of it here any more.
        none,
        /// Data goes, or may.
        open,
        /// It was finished here, and the peer is not known to have everything.
        ended,
        /// The peer has all of a stream that was finished.
        delivered,
        /// The peer did not want it, and gave this code.
        stopped: u62,
        /// It was reset here, so the peer may never have everything. What `resetAt` promised may still be on its way.
        given_up,
    };

    pub const Receiving = union(enum) {
        /// As for `Sending`.
        none,
        /// More comes, or may.
        open,
        /// Everything came, with the end. Until that was read the peer can still give it up, and what was not read is gone
        /// then.
        whole,
        /// The peer gave it up, with this code, and what it still delivers was read.
        reset: u62,
        /// It was stopped here, whatever the peer made of that.
        given_up,
    };

    /// Of a stream there is nothing of here.
    pub const gone: Fate = .{ .sending = .none, .receiving = .none };
};

pub fn fate(streams: *const Streams, id: StreamId) Unknown!Fate {
    const stream = try streams.find(id);
    return .{
        .sending = if (stream.sending) |*sending| fateOfSending(sending) else .none,
        .receiving = if (stream.receiving) |*receiving| fateOfReceiving(receiving) else .none,
    };
}

fn fateOfSending(sending: *const Stream.Sending) Fate.Sending {
    if (sending.stopped) |code| return .{ .stopped = code };
    if (sending.reset != null) return .given_up;
    if (sending.fin == null) return .open;
    return if (sending.isDone()) .delivered else .ended;
}

/// A peer that is asked to stop answers with a reset, which says nothing of its own.
fn fateOfReceiving(receiving: *const Stream.Receiving) Fate.Receiving {
    if (receiving.stop != null) return .given_up;
    if (receiving.reset) |known| return if (receiving.isReset()) .{ .reset = known.code } else .open;
    return if (receiving.isWhole()) .whole else .open;
}

/// How many bytes written the peer has not acknowledged, from the first it lacks: 0 once it has all. After a reset only
/// those count that it promised.
pub fn held(streams: *const Streams, id: StreamId) (Unknown || Way)!u64 {
    _, const sending = try streams.findSending(id);
    return sending.buffer.held();
}

/// Whether a read would say anything but that there is nothing now: data, the end, or that either side gave it up.
pub fn isReadable(streams: *const Streams, id: StreamId) AskError!bool {
    _, const receiving = try streams.findReceiving(id);
    return receiving.isGivenUp() or receiving.isAtEnd() or receiving.assembler.ready() > 0;
}

/// Has `nextReadable` give the stream from here on.
pub fn follow(streams: *Streams, id: StreamId) AskError!void {
    const stream, _ = try streams.findReceiving(id);
    if (stream.notice != .none) return;
    stream.notice = .armed;
    if (try streams.isReadable(id)) streams.relist(stream);
}

/// The next stream with something to read, of those that are followed: each once, and once more when it was read empty and
/// more came, or was reset. Null where there is none.
pub fn nextReadable(streams: *Streams) ?StreamId {
    const stream = streams.listed.pop() orelse return null;
    stream.notice = .given;
    return stream.id;
}

pub fn hasReadable(streams: *const Streams) bool {
    return streams.listed.first != null;
}

/// Whether a call of the application's own, and not the peer, gave `nextReadable` one more since this was asked.
pub fn wasListed(streams: *Streams) bool {
    defer streams.is_newly_listed = false;
    return streams.is_newly_listed;
}

fn relist(streams: *Streams, stream: *Stream) void {
    streams.listed.append(stream);
    streams.is_newly_listed = true;
}

/// Notes that everything that came was read: it is given again when there is more, and at once where that is the end or a
/// reset.
fn noteEmpty(streams: *Streams, stream: *Stream, receiving: *const Stream.Receiving) void {
    streams.listed.remove(stream);
    if (stream.notice == .none) return;
    stream.notice = .armed;
    if (receiving.isReset() or (receiving.isAtEnd() and !receiving.is_end_read)) streams.relist(stream);
}

/// What there is to read next.
pub fn peek(streams: *Streams, gpa: Allocator, id: StreamId) ReadError!Read {
    const stream, const receiving = try streams.findReceiving(id);
    if (receiving.stop != null) return error.StreamEnded;
    if (receiving.isReset()) {
        streams.listed.remove(stream);
        return .{ .reset = receiving.reset.?.code };
    }
    const bytes = receiving.assembler.peek();
    if (bytes.len > 0) return .{ .data = bytes };
    if (!receiving.isAtEnd()) return .empty;
    receiving.is_end_read = true;
    stream.marks.readable = false;
    streams.listed.remove(stream);
    streams.settle(gpa, stream);
    return .end;
}

/// Is done with the first `count` bytes of what `peek` gave. Their credit is given back by `release`.
pub fn take(streams: *Streams, gpa: Allocator, id: StreamId, count: usize) AskError!void {
    const stream, const receiving = try streams.findReceiving(id);
    if (receiving.isGivenUp()) return;
    receiving.assembler.take(gpa, count);
    if (streams.inflow.memory > spare_memory) {
        const before = receiving.assembler.memoryLen();
        receiving.assembler.fit(gpa);
        streams.inflow.memory -= before - receiving.assembler.memoryLen();
    }
    if (receiving.isReset()) streams.reachReset(gpa, stream, receiving);
    if (receiving.assembler.ready() == 0) streams.noteEmpty(stream, receiving);
}

/// Gives credit for `count` bytes that were taken back to the peer.
pub fn release(streams: *Streams, gpa: Allocator, id: StreamId, count: usize) AskError!void {
    const stream, const receiving = try streams.findReceiving(id);
    // Of a stream that was given up everything went back at once.
    if (receiving.isGivenUp()) return;
    const given: u62 = @intCast(count); // safe: no slice has 2^62 bytes
    aegis.assert.invariant(given <= receiving.assembler.read - receiving.credit.released, "credit is given back once for each byte that was taken");
    receiving.credit.released += given;
    streams.releaseInflow(given);
    streams.offerCredit(stream, receiving);
    streams.settle(gpa, stream);
}

/// `takeInto`, and gives the credit of what was copied back.
pub fn read(streams: *Streams, gpa: Allocator, id: StreamId, into: []u8) ReadError!Copied {
    const copied = try streams.takeInto(gpa, id, into);
    if (copied == .data) try streams.release(gpa, id, copied.data);
    return copied;
}

/// Takes what there is, copied to `into`. Returns how many bytes, or how the stream ended. Their credit is given back by
/// `release`.
pub fn takeInto(streams: *Streams, gpa: Allocator, id: StreamId, into: []u8) ReadError!Copied {
    var many: usize = 0;
    while (many < into.len) {
        switch (try streams.peek(gpa, id)) {
            .data => |bytes| {
                const part = @min(bytes.len, into.len - many);
                @memcpy(into[many..][0..part], bytes[0..part]);
                many += part;
                try streams.take(gpa, id, part);
            },
            .empty => return .empty,
            .end => return .end,
            .reset => |code| return .{ .reset = code },
        }
        // The end is said by a call of its own, and so is that there is nothing.
        const receiving = (try streams.findReceiving(id))[1];
        if (receiving.assembler.ready() == 0) break;
    }
    return .{ .data = many };
}

fn releaseInflow(streams: *Streams, count: u62) void {
    const inflow = &streams.inflow;
    inflow.credit.released += count;
    if (inflow.credit.isWorthTelling()) inflow.is_limit_due = true;
}

/// Has the peer told of a stream's new limit, where that is due.
fn offerCredit(streams: *Streams, stream: *Stream, receiving: *Stream.Receiving) void {
    if (!receiving.isLimitDue()) return;
    receiving.is_limit_due = true;
    streams.controlled.append(stream);
}

/// Gives back the memory of a stream nobody reads any more.
fn throwAway(streams: *Streams, gpa: Allocator, receiving: *Stream.Receiving) void {
    streams.inflow.memory -= receiving.assembler.memoryLen();
    receiving.assembler.release(gpa);
}

/// Gives back everything that came of a stream nobody reads any more.
fn releaseAll(streams: *Streams, receiving: *Stream.Receiving) void {
    const left = receiving.credit.came - receiving.credit.released - receiving.dropped;
    receiving.credit.released += left;
    streams.releaseInflow(left);
}

/// Nothing is left to read before the peer's reset: the application hears of that, unless it gave the stream up itself.
fn reachReset(streams: *Streams, gpa: Allocator, stream: *Stream, receiving: *Stream.Receiving) void {
    streams.throwAway(gpa, receiving);
    streams.releaseAll(receiving);
    if (receiving.stop != null) return;
    stream.marks.readable = false;
    streams.tell(stream, .reset);
}

// The peer's side.

/// The stream a frame is about, null where it is over. `half` is the half of this end's the frame concerns.
fn named(streams: *Streams, gpa: Allocator, now: Instant, id: StreamId, half: enum { sending, receiving }) Fault.Error!?*Stream {
    const is_ours = id.initiator() == streams.role;
    if (id.direction() == .unidirectional and is_ours != (half == .sending)) return error.WrongDirection;
    if (is_ours) {
        if (id.index() >= streams.local.get(id.direction()).opened) return error.StreamNotOpened;
        return streams.by_id.get(id);
    }
    const remote = streams.remote.getPtr(id.direction());
    if (id.index() >= remote.limit) return error.StreamLimitExceeded;
    // A stream opens all of its kind below it (§3.2).
    while (remote.opened <= id.index()) {
        _ = try streams.create(gpa, now, .init(streams.role.peer(), id.direction(), @intCast(remote.opened))); // safe: below a limit of 2^60
        remote.opened += 1;
        remote.renew();
    }
    return streams.by_id.get(id);
}

/// Takes a STREAM frame. False where its data has to come again: the stream is in too many pieces.
pub fn onStream(streams: *Streams, gpa: Allocator, now: Instant, frame: *const wire.frame.Stream) Fault.Error!bool {
    const stream = try streams.named(gpa, now, frame.stream, .receiving) orelse return true;
    const receiving = &stream.receiving.?;
    const end = frame.offset + @as(u62, @intCast(frame.data.len)); // safe: `Frames` refuses one that ends past 2^62-1
    const was_ready = receiving.assembler.ready();
    const was_whole = receiving.isWhole();
    try streams.charge(try receiving.extend(end, frame.fin));
    if (receiving.isGivenUp()) {
        streams.releaseAll(receiving);
        streams.settle(gpa, stream);
        return true;
    }
    // What was given back before may be due only now that the peer has less left.
    streams.offerCredit(stream, receiving);
    if (!try streams.keep(gpa, receiving, frame)) return false;
    // The end may come alone, behind bytes nobody has read.
    const is_new = receiving.assembler.ready() > was_ready or receiving.isWhole() != was_whole;
    if (is_new or (receiving.isAtEnd() and !receiving.is_end_read)) {
        streams.tell(stream, .readable);
    }
    return true;
}

/// Puts what came to the rest of its stream, but for what a reset gave up. False where it has to come again.
fn keep(streams: *Streams, gpa: Allocator, part: *Stream.Receiving, frame: *const wire.frame.Stream) Allocator.Error!bool {
    const before = part.assembler.memoryLen();
    // It may have grown though there was no memory for the rest.
    defer streams.inflow.memory += part.assembler.memoryLen() - before;
    const wanted = if (part.reset) |known| known.reliable_size -| frame.offset else std.math.maxInt(u62);
    return part.assembler.insert(gpa, frame.offset, frame.data[0..@min(frame.data.len, wanted)]);
}

fn charge(streams: *Streams, growth: u62) error{WindowExceeded}!void {
    const inflow = &streams.inflow;
    if (growth > inflow.credit.limit - inflow.credit.came) return error.WindowExceeded;
    inflow.credit.came += growth;
    if (inflow.credit.isWorthTelling()) inflow.is_limit_due = true;
}

/// Takes a RESET_STREAM frame. The application hears of it though it has data left to read.
pub fn onReset(streams: *Streams, gpa: Allocator, now: Instant, frame: wire.frame.ResetStream) Fault.Error!void {
    return streams.onResetAt(gpa, now, .{ .stream = frame.stream, .code = frame.code, .final_size = frame.final_size, .reliable_size = 0 });
}

/// Takes a RESET_STREAM_AT frame. The application hears of it once it has read what lies below the reliable size; what came
/// past that is thrown away. Of several the one with the smallest size holds, in whatever order they come
/// (draft-ietf-quic-reliable-stream-reset-11 §5.2).
pub fn onResetAt(streams: *Streams, gpa: Allocator, now: Instant, frame: wire.frame.ResetStreamAt) Fault.Error!void {
    const stream = try streams.named(gpa, now, frame.stream, .receiving) orelse return;
    const receiving = &stream.receiving.?;
    try streams.charge(try receiving.extend(frame.final_size, true));
    if (receiving.reset) |known| {
        // The rule is the draft's: a peer that was not told of it is not held to it.
        if (streams.limits.reset_at and frame.code != known.code) return error.ResetCodeChanged;
        if (frame.reliable_size >= known.reliable_size) return;
    }
    if (receiving.is_end_read or receiving.isReset()) return;
    receiving.reset = .{ .code = frame.code, .reliable_size = frame.reliable_size };
    if (receiving.isGivenUp()) {
        streams.reachReset(gpa, stream, receiving);
        return streams.settle(gpa, stream);
    }
    const before = receiving.assembler.memoryLen();
    receiving.assembler.cut(gpa, frame.reliable_size);
    streams.inflow.memory -= before - receiving.assembler.memoryLen();
    // Nobody will read the rest, so its credit goes back at once.
    const dropped = frame.final_size - frame.reliable_size;
    streams.releaseInflow(dropped - receiving.dropped);
    receiving.dropped = dropped;
}

/// Takes a STOP_SENDING frame: the stream is reset with the code it brings (§3.5). Nobody reads what a reset before promised,
/// so that is given up as well, with the code of that reset.
pub fn onStop(streams: *Streams, gpa: Allocator, now: Instant, frame: wire.frame.StopSending) Fault.Error!void {
    const stream = try streams.named(gpa, now, frame.stream, .sending) orelse return;
    const sending = &stream.sending.?;
    if (sending.stopped != null or sending.isReset() or sending.isDone()) return;
    sending.stopped = frame.code;
    streams.tell(stream, .stopped);
    streams.giveUp(gpa, stream, frame.code, 0);
}

pub fn onMaxStreamData(streams: *Streams, gpa: Allocator, now: Instant, frame: wire.frame.StreamData) Fault.Error!void {
    const stream = try streams.named(gpa, now, frame.stream, .sending) orelse return;
    streams.widen(stream, &stream.sending.?, frame.maximum);
}

/// The peer lets a stream go so far, unless it let it go further before.
fn widen(streams: *Streams, stream: *Stream, sending: *Stream.Sending, maximum: u62) void {
    if (maximum <= sending.limit) return;
    sending.limit = maximum;
    sending.blocked_at = null;
    if (!sending.is_wanting) return;
    streams.awaited.append(stream);
    streams.wakeOne(stream);
}

/// Takes a STREAM_DATA_BLOCKED frame: it asks for nothing, but its stream has to be one the peer sends on.
pub fn onStreamDataBlocked(streams: *Streams, gpa: Allocator, now: Instant, frame: wire.frame.StreamData) Fault.Error!void {
    _ = try streams.named(gpa, now, frame.stream, .receiving);
}

pub fn onMaxData(streams: *Streams, maximum: u62) void {
    if (maximum <= streams.outflow.limit) return;
    streams.outflow.limit = maximum;
    streams.outflow.blocked_at = null;
    streams.wake();
}

/// Takes a limit on how many streams of a kind this end may open.
pub fn raise(streams: *Streams, direction: Direction, maximum: StreamCount) void {
    const local = streams.local.getPtr(direction);
    if (maximum.compare(local.limit) != .gt) return;
    local.limit = maximum;
    local.is_block_due = false;
    if (local.is_wanting) local.is_told = false;
    local.is_wanting = false;
}

/// Tells those that wait for credit that there is some.
fn wake(streams: *Streams) void {
    var next = streams.awaited.first;
    while (next) |stream| {
        next = Awaited.following(stream);
        // None is left for anybody: the others need not be asked.
        if (streams.outflow.limit <= streams.outflow.written or streams.outflow.buffered >= streams.limits.send_buffer) return;
        streams.wakeOne(stream);
    }
}

fn wakeOne(streams: *Streams, stream: *Stream) void {
    const sending = &stream.sending.?;
    if (streams.creditOf(sending) == 0) return;
    sending.is_wanting = false;
    streams.awaited.remove(stream);
    streams.tell(stream, .writable);
}

// Sending.

/// Puts a stream among those with data to send, where it has any. One that shares goes to the end; one that does not
/// goes before those that share, in the order of ids. One that is there keeps its place.
fn schedule(streams: *Streams, stream: *Stream) void {
    const sending = if (stream.sending) |*sending| sending else return;
    if (!sending.isWaiting() or stream.scheduled.is_in) return;
    const row = &streams.scheduled[@backingInt(stream.urgency)];
    if (stream.shares) return row.append(stream);
    var next = row.first;
    while (next) |there| : (next = Scheduled.following(there)) {
        if (there.shares or there.id.int() > stream.id.int()) break;
    }
    row.insertBefore(next, stream);
}

/// Whether a stream of this urgency has data to send.
pub fn isWaiting(streams: *const Streams, urgency: Urgency) bool {
    return streams.scheduled[@backingInt(urgency)].first != null;
}

/// Whether there are frames besides data to send.
pub fn hasControl(streams: *const Streams) bool {
    if (streams.controlled.first != null or streams.inflow.is_limit_due or streams.outflow.blocked_at != null) return true;
    for (std.enums.values(Direction)) |direction| {
        if (streams.remote.getPtrConst(direction).is_limit_due or streams.local.getPtrConst(direction).is_block_due) return true;
    }
    return false;
}

/// Writes data of the stream of this urgency whose turn it is. Returns whether a frame was written.
pub fn writeData(streams: *Streams, gpa: Allocator, builder: *Builder, urgency: Urgency) bool {
    const row = &streams.scheduled[@backingInt(urgency)];
    const stream = row.first orelse return false;
    const sending = &stream.sending.?;
    const frame = sending.next(stream.id, builder.room()) orelse return false;
    const range: Sent.Record.StreamBytes = .{
        .id = stream.id,
        .range = .{ .start = frame.offset, .end = frame.offset + @as(u62, @intCast(frame.data.len)) }, // safe: within the stream
        .fin = frame.fin,
    };
    if (!builder.add(.{ .stream = frame }, .{ .stream = range })) return false;
    if (frame.offset == sending.buffer.sent) streams.outflow.unsent -= frame.data.len;
    sending.buffer.take(gpa, range.range);
    if (frame.fin) sending.fin = .sent;
    if (!sending.isWaiting()) {
        row.remove(stream);
    } else if (stream.shares and row.last != stream) {
        row.remove(stream);
        row.append(stream);
    }
    return true;
}

/// Writes the frames that are due besides data, as many as fit.
pub fn writeControl(streams: *Streams, builder: *Builder, now: Instant, round: Span) void {
    streams.writeLimits(builder, now, round);
    while (streams.controlled.first) |stream| {
        if (!streams.writeControlOf(stream, builder, now, round)) return;
        streams.controlled.remove(stream);
    }
}

fn writeLimits(streams: *Streams, builder: *Builder, now: Instant, round: Span) void {
    const inflow = &streams.inflow;
    if (inflow.is_limit_due) {
        const next = inflow.credit.renewed(streams.limits.max_connection_window, now, round);
        if (!builder.add(.{ .max_data = next.limit }, .max_data)) return;
        inflow.credit = next;
        inflow.is_limit_due = false;
    }
    const outflow = &streams.outflow;
    if (outflow.blocked_at) |at| {
        if (!builder.add(.{ .data_blocked = at }, null)) return;
        outflow.told_blocked = at;
        outflow.blocked_at = null;
    }
    for (std.enums.values(Direction)) |direction| {
        const remote = streams.remote.getPtr(direction);
        if (remote.is_limit_due) {
            const limit = @max(remote.limit, @min(remote.over + remote.concurrent, StreamCount.maximum));
            if (!builder.add(.{ .max_streams = .{ .direction = direction, .maximum = .clamp(limit) } }, .{ .max_streams = direction })) return;
            remote.limit = limit;
            remote.is_limit_due = false;
        }
        const local = streams.local.getPtr(direction);
        if (local.is_block_due) {
            if (!builder.add(.{ .streams_blocked = .{ .direction = direction, .maximum = local.limit } }, null)) return;
            local.is_block_due = false;
        }
    }
}

/// Writes one stream's frames besides data. Returns whether all fit.
fn writeControlOf(streams: *Streams, stream: *Stream, builder: *Builder, now: Instant, round: Span) bool {
    const id = stream.id;
    if (stream.sending) |*sending| {
        if (sending.reset) |*given_up| if (given_up.delivery == .due) {
            if (!addReset(builder, id, given_up)) return false;
            given_up.delivery = .sent;
        };
        if (sending.blocked_at) |at| {
            if (!builder.add(.{ .stream_data_blocked = .{ .stream = id, .maximum = at } }, null)) return false;
            sending.told_blocked = at;
            sending.blocked_at = null;
        }
    }
    const receiving = if (stream.receiving) |*receiving| receiving else return true;
    if (receiving.stop) |*asked| if (asked.delivery == .due and receiving.final_size == null) {
        if (!builder.add(.{ .stop_sending = .{ .stream = id, .code = asked.code } }, .{ .stop_sending = id })) return false;
        asked.delivery = .sent;
    };
    if (receiving.is_limit_due and receiving.final_size == null and !receiving.isGivenUp()) {
        const next = receiving.credit.renewed(streams.limits.max_window, now, round);
        if (!builder.add(.{ .max_stream_data = .{ .stream = id, .maximum = next.limit } }, .{ .max_stream_data = id })) return false;
        receiving.credit = next;
    }
    receiving.is_limit_due = false;
    return true;
}

/// Writes the frame of a reset: a plain one where nothing is promised, which every peer knows.
fn addReset(builder: *Builder, id: StreamId, how: *const Stream.Sending.Reset) bool {
    if (how.reliable_size == 0) {
        return builder.add(.{ .reset_stream = .{ .stream = id, .code = how.code, .final_size = how.final_size } }, .{ .reset_stream = id });
    }
    const frame: wire.frame.ResetStreamAt = .{ .stream = id, .code = how.code, .final_size = how.final_size, .reliable_size = how.reliable_size };
    return builder.add(.{ .reset_stream_at = frame }, .{ .reset_stream_at = .{ .id = id, .reliable_size = how.reliable_size } });
}

// What became of what was sent.

/// The peer has the bytes of a STREAM frame.
pub fn dataAcknowledged(streams: *Streams, gpa: Allocator, bytes: Sent.Record.StreamBytes) Allocator.Error!void {
    const stream = streams.by_id.get(bytes.id) orelse return;
    const sending = &stream.sending.?;
    // An acknowledged packet may repeat what an earlier one brought.
    if (sending.isDone()) return;
    const before = sending.buffer.held();
    try sending.buffer.acknowledge(gpa, bytes.range);
    streams.outflow.buffered -= before - sending.buffer.held();
    if (streams.outflow.memory > spare_memory) {
        const memory = sending.buffer.memoryLen();
        sending.buffer.fit(gpa);
        streams.outflow.memory -= memory - sending.buffer.memoryLen();
    }
    if (bytes.fin) sending.fin = .acknowledged;
    if (sending.isDone()) {
        streams.unfinished -= 1;
        streams.scheduled[@backingInt(stream.urgency)].remove(stream);
        if (sending.reset == null) streams.tell(stream, .finished);
        streams.settle(gpa, stream);
    } else if (sending.isWaiting()) {
        // An ACK the buffer could not keep has data go again.
        streams.schedule(stream);
    } else streams.scheduled[@backingInt(stream.urgency)].remove(stream);
    streams.wake();
}

/// A STREAM frame was lost, or is to be sent once more.
pub fn dataLost(streams: *Streams, gpa: Allocator, bytes: Sent.Record.StreamBytes) Allocator.Error!void {
    const stream = streams.by_id.get(bytes.id) orelse return;
    const sending = &stream.sending.?;
    try sending.buffer.lose(gpa, bytes.range);
    if (bytes.fin and sending.fin == .sent) sending.fin = .due;
    streams.schedule(stream);
}

/// A STREAM frame is late, and may still come. It goes once more as soon as the stream has nothing else to send: then its
/// reader waits for nothing but this. A stream with more to send is held back by the window, and copies would take room in
/// it. Returns whether it goes now.
pub fn dataOverdue(streams: *Streams, gpa: Allocator, bytes: Sent.Record.StreamBytes) Allocator.Error!bool {
    const stream = streams.by_id.get(bytes.id) orelse return true;
    const sending = &stream.sending.?;
    if (sending.buffer.unsent() > 0) {
        // The stream has its turns already, and keeps them for this.
        sending.buffer.postpone(bytes.range);
        return false;
    }
    try streams.dataLost(gpa, bytes);
    return true;
}

/// The peer has the reset with this reliable size, 0 for a plain one. Only the smallest that was sent ends the stream.
pub fn resetAcknowledged(streams: *Streams, gpa: Allocator, id: StreamId, reliable_size: u62) void {
    const stream = streams.by_id.get(id) orelse return;
    const sending = &stream.sending.?;
    const given_up = &sending.reset.?;
    if (given_up.delivery == .acknowledged or given_up.reliable_size != reliable_size) return;
    const was_unfinished = sending.isUnfinished();
    given_up.delivery = .acknowledged;
    if (was_unfinished and !sending.isUnfinished()) streams.unfinished -= 1;
    streams.settle(gpa, stream);
}

/// The reset with this reliable size was lost. One that promised more than holds now is not sent again.
pub fn resetLost(streams: *Streams, id: StreamId, reliable_size: u62) void {
    const stream = streams.by_id.get(id) orelse return;
    const given_up = &stream.sending.?.reset.?;
    if (given_up.delivery == .acknowledged or given_up.reliable_size != reliable_size) return;
    given_up.delivery = .due;
    streams.controlled.append(stream);
}

pub fn stopLost(streams: *Streams, id: StreamId) void {
    const stream = streams.by_id.get(id) orelse return;
    stream.receiving.?.stop.?.delivery = .due;
    streams.controlled.append(stream);
}

pub fn maxStreamDataLost(streams: *Streams, id: StreamId) void {
    const stream = streams.by_id.get(id) orelse return;
    stream.receiving.?.is_limit_due = true;
    streams.controlled.append(stream);
}

pub fn maxDataLost(streams: *Streams) void {
    streams.inflow.is_limit_due = true;
}

pub fn maxStreamsLost(streams: *Streams, direction: Direction) void {
    streams.remote.getPtr(direction).is_limit_due = true;
}

// What the application is to hear.

/// Has `news` of a stream told by `nextEvent`, unless the application is done with the stream.
fn tell(streams: *Streams, stream: *Stream, comptime news: std.meta.FieldEnum(Stream.Marks)) void {
    if (stream.is_let_go) return;
    @field(stream.marks, @tagName(news)) = true;
    streams.marked.append(stream);
    // Of a reset whoever holds unread bytes back is to hear as well.
    if (news == .reset and stream.notice == .given) stream.notice = .armed;
    if ((news == .readable or news == .reset) and stream.notice == .armed) streams.listed.append(stream);
}

/// The next thing to tell of a stream.
pub fn nextEvent(streams: *Streams, gpa: Allocator) ?Event {
    for (std.enums.values(Direction)) |direction| {
        const remote = streams.remote.getPtr(direction);
        if (remote.announced < remote.opened) {
            defer remote.announced += 1;
            return .{ .opened = .init(streams.role.peer(), direction, @intCast(remote.announced)) }; // safe: below a limit of 2^60
        }
        const local = streams.local.getPtr(direction);
        if (!local.is_told) {
            local.is_told = true;
            return .{ .more_streams = direction };
        }
    }
    while (streams.marked.first) |stream| {
        const event = nextMark(stream);
        if (!stream.marks.any()) {
            streams.marked.remove(stream);
            streams.settle(gpa, stream);
        }
        if (event) |told| return told;
    }
    return null;
}

fn nextMark(stream: *Stream) ?Event {
    const marks = &stream.marks;
    if (marks.reset) {
        marks.reset = false;
        return .{ .reset = .{ .stream = stream.id, .code = stream.receiving.?.reset.?.code } };
    }
    if (marks.stopped) {
        marks.stopped = false;
        return .{ .stopped = .{ .stream = stream.id, .code = stream.sending.?.stopped.? } };
    }
    if (marks.readable) {
        marks.readable = false;
        return .{ .readable = stream.id };
    }
    if (marks.writable) {
        marks.writable = false;
        return .{ .writable = stream.id };
    }
    if (marks.finished) {
        marks.finished = false;
        return .{ .finished = stream.id };
    }
    return null;
}
