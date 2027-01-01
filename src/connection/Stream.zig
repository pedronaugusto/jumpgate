//! One stream (RFC 9000 §2 to §4): the half this end sends on and the half it receives on, each where the stream has
//! one. What concerns all streams together is in `Streams`.
const std = @import("std");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const list = @import("list.zig");
const SendBuffer = @import("SendBuffer.zig");
const Assembler = @import("Assembler.zig");
const Urgency = @import("Urgency.zig").Urgency;
const Trace = @import("../qlog/Trace.zig");
const Allocator = std.mem.Allocator;
const Range = @import("Ranges.zig").Range;
const Instant = time.Instant;

/// How far a frame is that the peer has to get.
pub const Delivery = enum { due, sent, acknowledged };

const Stream = @This();
const Link = list.Link(Stream);

id: wire.StreamId,
sending: ?Sending = null,
receiving: ?Receiving = null,
urgency: Urgency = .normal,
/// Whether it takes turns with others as urgent, or goes before them until it has nothing left (RFC 9218 §4.2).
shares: bool = true,
marks: Marks = .{},
/// Whether it began before the handshake was done.
is_early: bool = false,
/// Whether the application asked to keep it until it says so.
is_held: bool = false,
/// Whether the application is done with it: it hears nothing more of it.
is_let_go: bool = false,
/// What `Streams.nextReadable` does with it.
notice: Notice = .none,
/// Its places among those with data to send, with other frames to send, with something to tell, those that wait for what
/// all streams share, the connection's credit or room in the buffer, and those `nextReadable` gives.
scheduled: Link = .{},
controlled: Link = .{},
marked: Link = .{},
awaited: Link = .{},
listed: Link = .{},
/// The sides the connection's trace was told are closed.
told_closed: std.enums.EnumSet(Trace.Side) = .empty,

/// Whether `Streams.nextReadable` gives a stream.
pub const Notice = enum {
    /// The application has not asked for it.
    none,
    /// Once there is something to read.
    armed,
    /// It was given, and has not been read empty since.
    given,
};

/// What the application is to hear of it.
pub const Marks = struct {
    readable: bool = false,
    writable: bool = false,
    reset: bool = false,
    stopped: bool = false,
    finished: bool = false,

    pub fn any(marks: Marks) bool {
        return marks.readable or marks.writable or marks.reset or marks.stopped or marks.finished;
    }
};

pub const Sending = struct {
    buffer: SendBuffer = .{},
    /// How far the peer lets it go.
    limit: u62,
    /// The end, once `finish` was called.
    fin: ?Delivery = null,
    reset: ?Reset = null,
    /// The code the peer asked to stop with.
    stopped: ?u62 = null,
    /// The limit at which the peer is to be told that it holds the stream back, and the last it was told of.
    blocked_at: ?u62 = null,
    told_blocked: ?u62 = null,
    /// Whether a write was cut short, so that the application is to hear when there is credit.
    is_wanting: bool = false,

    /// What lies below `reliable_size` is sent until the peer has it. The buffer ends there.
    pub const Reset = struct { code: u62, final_size: u62, reliable_size: u62, delivery: Delivery = .due };

    /// Whether it was given up, and nothing of it is delivered any more.
    pub fn isReset(sending: *const Sending) bool {
        const reset = sending.reset orelse return false;
        return reset.reliable_size == 0;
    }

    /// Whether the peer has everything there is to say on it.
    pub fn isDone(sending: *const Sending) bool {
        const last = if (sending.reset) |reset| reset.delivery else sending.fin orelse return false;
        return last == .acknowledged and sending.buffer.isDelivered();
    }

    /// Whether its end was named here, by `finish` or by a reset with a reliable size, and the peer does not have all up to
    /// it.
    pub fn isUnfinished(sending: *const Sending) bool {
        const is_promised = if (sending.reset) |reset| reset.reliable_size > 0 else sending.fin != null;
        return is_promised and !sending.isDone();
    }

    /// Whether there is data or an end to send. After a reset that frame names the end.
    pub fn isWaiting(sending: *const Sending) bool {
        return sending.buffer.pending() != null or (sending.reset == null and sending.fin == .due);
    }

    /// The next frame, of at most `room` bytes. Null where there is none or it does not fit.
    pub fn next(sending: *const Sending, id: wire.StreamId, room: usize) ?wire.frame.Stream {
        if (!sending.isWaiting()) return null;
        const end = sending.buffer.end;
        const range = sending.buffer.pending() orelse Range{ .start = end, .end = end };
        const most = wire.frame.Stream.mostData(id, range.start, .rest, room) orelse return null;
        // A frame that fills the packet need not say how long it is.
        const whole = sending.buffer.peek(range, most);
        const extent: wire.frame.Extent = if (whole.len == most) .rest else .counted;
        const data = if (extent == .rest) whole else whole[0..@min(whole.len, wire.frame.Stream.mostData(id, range.start, .counted, room) orelse return null)];
        const is_last = sending.reset == null and sending.fin != null and range.start + data.len == end;
        if (data.len == 0 and !is_last) return null;
        return .{ .stream = id, .offset = range.start, .data = data, .fin = is_last, .extent = extent };
    }
};

pub const Receiving = struct {
    assembler: Assembler = .{},
    credit: Credit,
    final_size: ?u62 = null,
    /// How the peer gave it up, by the frame with the smallest reliable size.
    reset: ?Reset = null,
    /// The bytes at the end, from the reliable size on, whose credit went back with the reset.
    dropped: u62 = 0,
    stop: ?Stop = null,
    is_limit_due: bool = false,
    /// Whether the application has heard of the end.
    is_end_read: bool = false,

    pub const Reset = struct { code: u62, reliable_size: u62 };
    pub const Stop = struct { code: u62, delivery: Delivery = .due };

    /// Whether the peer gave it up and all it still delivers was read, so that the reset is what comes next.
    pub fn isReset(receiving: *const Receiving) bool {
        const reset = receiving.reset orelse return false;
        return receiving.assembler.read >= reset.reliable_size;
    }

    /// Whether nothing more of it is read: the application wants no more, or there is no more.
    pub fn isGivenUp(receiving: *const Receiving) bool {
        return receiving.stop != null or receiving.isReset();
    }

    pub fn isDone(receiving: *const Receiving) bool {
        const size = receiving.final_size orelse return false;
        return receiving.credit.released + receiving.dropped == size and (receiving.is_end_read or receiving.isGivenUp());
    }

    /// Whether all bytes were read and the end is next.
    pub fn isAtEnd(receiving: *const Receiving) bool {
        return receiving.final_size == receiving.assembler.read;
    }

    /// Whether everything came, read or not. What the peer gave up is never whole, however much of it comes.
    pub fn isWhole(receiving: *const Receiving) bool {
        if (receiving.reset != null) return false;
        const size = receiving.final_size orelse return false;
        return receiving.assembler.read + receiving.assembler.ready() == size;
    }

    /// Checks where a frame's data ends against what is known (§4.1, §4.5), and takes note of it. Returns by how much the
    /// stream got longer.
    pub fn extend(receiving: *Receiving, end: u62, is_final: bool) error{ FinalSizeChanged, WindowExceeded }!u62 {
        if (receiving.final_size) |size| {
            if (end > size or (is_final and end != size)) return error.FinalSizeChanged;
        } else if (is_final and end < receiving.credit.came) return error.FinalSizeChanged;
        if (end > receiving.credit.limit) return error.WindowExceeded;
        const growth = end -| receiving.credit.came;
        receiving.credit.came += growth;
        if (is_final) receiving.final_size = end;
        return growth;
    }

    /// Whether the peer should hear of a new limit.
    pub fn isLimitDue(receiving: *const Receiving) bool {
        return receiving.final_size == null and !receiving.isGivenUp() and receiving.credit.isWorthTelling();
    }
};

/// What the peer may send, on one stream or on all together. The limit moves on with what the application gives back.
pub const Credit = struct {
    /// How far the peer was told it may go.
    limit: u62,
    /// How far it may go past what was given back.
    window: u62,
    /// How far it went: for all streams together, by the farthest byte of each.
    came: u62 = 0,
    /// How many bytes the application has given back.
    released: u62 = 0,
    /// When the window was last judged, and how much had been given back then.
    judged_at: Instant,
    judged_from: u62 = 0,

    /// Less than a packet's worth is not told in a frame of its own.
    const least_gain = 1200;

    /// Whether a new limit helps the peer enough to be told: it gives an eighth of the window, or as much as the peer has
    /// left where that is less. So one with a long way ahead of it does not come near its limit though the news takes a round
    /// trip, and one that has nothing left hears of every byte.
    pub fn isWorthTelling(credit: *const Credit) bool {
        const gain = (credit.released +| credit.window) -| credit.limit;
        const left = credit.limit - credit.came;
        if (gain == 0 or gain < @min(left, credit.window / 8)) return false;
        return left == 0 or gain >= @min(least_gain, credit.window / 2);
    }

    /// The credit once a new limit is told. The window is judged each time half of it was given back: it gets twice as
    /// large, up to `most`, where that took less than two round trips.
    pub fn renewed(credit: *const Credit, most: u62, now: Instant, round: time.Span) Credit {
        var next = credit.*;
        const read = credit.released - credit.judged_from;
        if (read > 0 and read >= credit.window / 2) {
            const is_fast = time.between(credit.judged_at, now).compare(round.saturatingMul(2)) == .lt;
            if (is_fast) next.window = @max(credit.window, @min(credit.window *| 2, most));
            next.judged_at = now;
            next.judged_from = credit.released;
        }
        next.limit = @max(credit.limit, credit.released +| next.window);
        return next;
    }
};

pub fn deinit(stream: *Stream, gpa: Allocator) void {
    if (stream.sending) |*sending| sending.buffer.deinit(gpa);
    if (stream.receiving) |*receiving| receiving.assembler.deinit(gpa);
    stream.* = undefined;
}

/// Whether nothing is left to send, to receive or to tell.
pub fn isDone(stream: *const Stream) bool {
    if (stream.marks.any() or stream.is_held) return false;
    if (stream.sending) |*sending| if (!sending.isDone()) return false;
    if (stream.receiving) |*receiving| if (!receiving.isDone()) return false;
    return true;
}
