//! The datagrams of a connection (RFC 9221): those that wait to go, by urgency, each with its time to live; those that
//! came and wait to be read; and what became of those somebody asked about. Every queue has a bound, and what gives way
//! is counted or reported.
const std = @import("std");
const time = @import("time.zig");
const Shelf = @import("Shelf.zig").Shelf;
const Urgency = @import("Urgency.zig").Urgency;
const Allocator = std.mem.Allocator;
const Instant = time.Instant;
const Span = time.Span;

/// How a datagram is to go.
pub const Options = struct {
    /// It is not sent when it has waited for so long. Null: it waits as long as it has to.
    expires: ?Span = null,
    urgency: Urgency = .normal,
    /// One with the same number that has not gone yet goes, and this one takes its place.
    replaces: ?u64 = null,
    /// One report with this number says what became of it, at the connection's end if not before. The number is the caller's;
    /// it need not be used once only.
    report: ?u64 = null,
};

/// What is kept with one that waits: its options, and the moment it is too old at.
const Terms = struct {
    expires: ?Instant,
    urgency: Urgency,
    replaces: ?u64,
    report: ?u64,

    fn init(now: Instant, options: Options) Terms {
        return .{
            .expires = if (options.expires) |span| now.saturatingAdd(span) else null,
            .urgency = options.urgency,
            .replaces = options.replaces,
            .report = options.report,
        };
    }
};

pub const Outcome = enum {
    /// The peer's transport has it. Whether its application read it is another matter.
    received,
    /// It went, and nobody acknowledged it in time, or before the connection ended. It may have come all the same.
    lost,
    /// It never went: it was too old, replaced, or gave way in a full queue.
    dropped,
};

/// What became of a datagram.
pub const Report = struct {
    number: u64,
    outcome: Outcome,
    /// When that was known.
    at: Instant,
    /// When it went. Null where it never did.
    sent: ?Instant,
};

/// A datagram of the peer's.
pub const Received = struct {
    /// Lent until the next datagram is read.
    bytes: []const u8,
    /// When it reached the socket, as the caller said.
    at: Instant,
};

pub const Limits = struct {
    /// How many wait to go.
    outgoing: u16 = 256,
    /// How many wait to be read.
    incoming: u16 = 256,
    /// How many reports are owed or wait to be read.
    reports: u32 = 4096,
};

pub const SendError = Allocator.Error || error{
    /// As many reports are owed or unread as the limit allows. Read them.
    TooManyReports,
};

/// What a packet has besides a datagram at most: its header with an id of 20 bytes, its tag, the frame's type and
/// length.
const packet_cost = 64;
/// Where nothing went for so long, nothing is kept free for datagrams.
const steady: Span = .literal("1s");

const Outgoing = Shelf(Terms);
const Incoming = Shelf(Instant);
const urgencies = std.enums.values(Urgency);

limits: Limits,
outgoing: Outgoing = .{},
rows: [urgencies.len]Outgoing.Row = @splat(.{}),
/// The bytes that wait to go.
waiting_bytes: u64 = 0,
/// How many never went because the queue was full.
crowded_out: u64 = 0,
/// The first moment one of them may be too old. It may have gone since.
expires: ?Instant = null,
incoming: Incoming = .{},
arrived: Incoming.Row = .{},
/// The slot the reader has.
lent: ?u16 = null,
/// How many gave way before they were read.
overflowed: u64 = 0,
reports: std.Deque(Report) = .empty,
/// Reports that are owed: their room is there.
owed: u32 = 0,
/// Whether some came that the application has not heard of.
is_news: bool = false,
/// The bytes that went of late with their packets, less by the time that passed since: about a round trip's worth.
recent: f64 = 0,
recent_at: Instant = .epoch,
/// The largest that went, with its packet.
largest: u64 = 0,

const Datagrams = @This();

pub fn deinit(datagrams: *Datagrams, gpa: Allocator) void {
    datagrams.outgoing.deinit(gpa);
    datagrams.incoming.deinit(gpa);
    datagrams.reports.deinit(gpa);
    datagrams.* = undefined;
}

/// Takes a datagram that is to go. It never waits: it is queued, or it takes the place of another, or it is dropped at
/// once and reported. On an error nothing has changed.
pub fn send(datagrams: *Datagrams, gpa: Allocator, now: Instant, bytes: []const u8, options: Options) SendError!void {
    return datagrams.sendParts(gpa, now, &.{bytes}, options);
}

/// `send` of one whose bytes are those of `parts`, one part after another.
pub fn sendParts(datagrams: *Datagrams, gpa: Allocator, now: Instant, parts: []const []const u8, options: Options) SendError!void {
    if (options.report != null) {
        const many = datagrams.owed + datagrams.reports.len;
        if (many >= datagrams.limits.reports) return error.TooManyReports;
        try datagrams.reports.ensureTotalCapacity(gpa, many + 1);
    }
    const terms: Terms = .init(now, options);
    if (time.isPast(terms.expires, now)) {
        datagrams.owe(options.report);
        return datagrams.tell(options.report, .dropped, now, null);
    }
    if (options.replaces) |number| if (datagrams.findReplaced(number)) |index| return datagrams.replace(gpa, now, index, parts, terms);
    const index = try datagrams.outgoing.put(gpa, datagrams.limits.outgoing, parts, terms) orelse blk: {
        const least = datagrams.leastUrgent();
        if (least == null or @backingInt(least.?) < @backingInt(options.urgency)) {
            // There is no queue, or all that wait are more urgent than this one.
            datagrams.crowded_out += 1;
            datagrams.owe(options.report);
            return datagrams.tell(options.report, .dropped, now, null);
        }
        // The slot's own buffer is made large enough first, so that nothing is dropped for one that cannot be kept.
        const oldest = datagrams.rows[@backingInt(least.?)].first.?;
        try Outgoing.reserve(datagrams.outgoing.at(oldest), gpa, parts);
        datagrams.crowded_out += 1;
        datagrams.drop(now, oldest);
        break :blk (try datagrams.outgoing.put(gpa, datagrams.limits.outgoing, parts, terms)).?;
    };
    datagrams.queue(index);
    datagrams.owe(options.report);
}

fn queue(datagrams: *Datagrams, index: u16) void {
    const slot = datagrams.outgoing.at(index);
    datagrams.outgoing.append(&datagrams.rows[@backingInt(slot.about.urgency)], index);
    datagrams.waiting_bytes += slot.bytes.items.len;
    datagrams.expires = time.earliest(datagrams.expires, slot.about.expires);
}

fn unqueue(datagrams: *Datagrams, index: u16) void {
    const slot = datagrams.outgoing.at(index);
    datagrams.outgoing.remove(&datagrams.rows[@backingInt(slot.about.urgency)], index);
    datagrams.waiting_bytes -= slot.bytes.items.len;
    // Nothing is left to grow old, so nobody is woken for it.
    if (datagrams.leastUrgent() == null) datagrams.expires = null;
}

fn findReplaced(datagrams: *const Datagrams, number: u64) ?u16 {
    for (&datagrams.rows) |*row| {
        var next = row.first;
        while (next) |index| {
            const slot = datagrams.outgoing.at(index);
            if (slot.about.replaces == number) return index;
            next = slot.next;
        }
    }
    return null;
}

/// Puts a datagram in the place of one that has not gone. It keeps that place unless its urgency is another: one that
/// is replaced all the time would else never go.
fn replace(datagrams: *Datagrams, gpa: Allocator, now: Instant, index: u16, parts: []const []const u8, terms: Terms) SendError!void {
    const slot = datagrams.outgoing.at(index);
    const old = slot.about;
    const old_len = slot.bytes.items.len;
    try Outgoing.fill(slot, gpa, parts);
    datagrams.waiting_bytes = datagrams.waiting_bytes - old_len + slot.bytes.items.len;
    datagrams.tell(old.report, .dropped, now, null);
    if (old.urgency == terms.urgency) {
        slot.about = terms;
        datagrams.expires = time.earliest(datagrams.expires, terms.expires);
    } else {
        datagrams.unqueue(index);
        slot.about = terms;
        datagrams.queue(index);
    }
    datagrams.owe(terms.report);
}

fn leastUrgent(datagrams: *const Datagrams) ?Urgency {
    var i = urgencies.len;
    while (i > 0) {
        i -= 1;
        if (datagrams.rows[i].len > 0) return urgencies[i];
    }
    return null;
}

/// Takes one out of its row unsent.
fn drop(datagrams: *Datagrams, now: Instant, index: u16) void {
    const report = datagrams.outgoing.at(index).about.report;
    datagrams.unqueue(index);
    datagrams.outgoing.give(index);
    datagrams.tell(report, .dropped, now, null);
}

/// Drops what is too old to go.
pub fn expire(datagrams: *Datagrams, now: Instant) void {
    if (!time.isPast(datagrams.expires, now)) return;
    datagrams.expires = null;
    for (&datagrams.rows) |*row| {
        var next = row.first;
        while (next) |index| {
            const slot = datagrams.outgoing.at(index);
            next = slot.next;
            if (time.isPast(slot.about.expires, now)) {
                datagrams.drop(now, index);
            } else datagrams.expires = time.earliest(datagrams.expires, slot.about.expires);
        }
    }
}

/// Drops all that waits: the connection is over.
pub fn dropAll(datagrams: *Datagrams, now: Instant) void {
    for (&datagrams.rows) |*row| {
        while (row.first) |index| datagrams.drop(now, index);
    }
}

/// One that waits, with the number to report it by. Lent until it is `sent` or dropped.
pub const Waiting = struct {
    bytes: []const u8,
    report: ?u64,
    /// Private.
    index: u16,
};

/// The datagram of this urgency that goes next.
pub fn first(datagrams: *const Datagrams, urgency: Urgency) ?Waiting {
    return datagrams.waitingAt(datagrams.rows[@backingInt(urgency)].first);
}

/// The one of the same urgency behind it.
pub fn behind(datagrams: *const Datagrams, waiting: *const Waiting) ?Waiting {
    return datagrams.waitingAt(datagrams.outgoing.at(waiting.index).next);
}

fn waitingAt(datagrams: *const Datagrams, index: ?u16) ?Waiting {
    const slot = datagrams.outgoing.at(index orelse return null);
    return .{ .bytes = slot.bytes.items, .report = slot.about.report, .index = index.? };
}

/// The datagram went. `round` is about a round trip.
pub fn sent(datagrams: *Datagrams, now: Instant, waiting: *const Waiting, round: Span) void {
    const index = waiting.index;
    const slot = datagrams.outgoing.at(index);
    const size = slot.bytes.items.len + packet_cost;
    datagrams.largest = if (datagrams.isSteady(now)) @max(datagrams.largest, size) else size;
    datagrams.recent = datagrams.fading(now, round) + @as(f64, @floatFromInt(size));
    datagrams.recent_at = now;
    datagrams.unqueue(index);
    datagrams.outgoing.give(index);
}

/// The datagram cannot go.
pub fn dropWaiting(datagrams: *Datagrams, now: Instant, waiting: *const Waiting) void {
    datagrams.drop(now, waiting.index);
}

fn fading(datagrams: *const Datagrams, now: Instant, round: Span) f64 {
    if (datagrams.recent == 0) return 0;
    const passed = time.between(datagrams.recent_at, now).toSeconds(f64);
    return datagrams.recent * @exp(-passed / time.longer(round, .literal("1ms")).toSeconds(f64));
}

/// Whether datagrams are sent, so that another is likely to come.
fn isSteady(datagrams: *const Datagrams, now: Instant) bool {
    return datagrams.largest > 0 and time.between(datagrams.recent_at, now).compare(steady) == .lt;
}

/// How much of the window others are to leave for datagrams: twice what went in the last round trip, and always one more,
/// however short the round trip is against the time between two. None where datagrams are not sent.
pub fn spare(datagrams: *const Datagrams, now: Instant, round: Span) u64 {
    if (!datagrams.isSteady(now)) return 0;
    return 2 * @as(u64, @intFromFloat(datagrams.fading(now, round))) + datagrams.largest; // safe: a share of bytes that were sent
}

/// The datagram that goes first of all that wait.
pub fn foremost(datagrams: *const Datagrams) ?[]const u8 {
    for (&datagrams.rows) |*row| if (row.first) |index| return datagrams.outgoing.at(index).bytes.items;
    return null;
}

/// Whether anything waits to go.
pub fn isWaiting(datagrams: *const Datagrams) bool {
    return datagrams.waiting_bytes > 0 or datagrams.leastUrgent() != null;
}

/// A report will come: its room is kept.
fn owe(datagrams: *Datagrams, report: ?u64) void {
    if (report != null) datagrams.owed += 1;
}

/// Says what became of a datagram that has a number to report.
pub fn tell(datagrams: *Datagrams, report: ?u64, outcome: Outcome, now: Instant, sent_at: ?Instant) void {
    const number = report orelse return;
    datagrams.owed -= 1;
    datagrams.reports.pushBackAssumeCapacity(.{ .number = number, .outcome = outcome, .at = now, .sent = sent_at });
    datagrams.is_news = true;
}

/// Whether reports came that nobody was told of. Says so once for each batch.
pub fn hasNews(datagrams: *Datagrams) bool {
    defer datagrams.is_news = false;
    return datagrams.is_news;
}

/// Whether a report waits to be read.
pub fn hasReports(datagrams: *const Datagrams) bool {
    return datagrams.reports.len > 0;
}

/// Moves the oldest reports to `into`, as many as there are and fit, and returns how many.
pub fn readReports(datagrams: *Datagrams, into: []Report) usize {
    const many = @min(into.len, datagrams.reports.len);
    for (into[0..many]) |*report| report.* = datagrams.reports.popFront().?;
    return many;
}

/// Takes a datagram that came. Where the queue is full the oldest gives way.
pub fn receive(datagrams: *Datagrams, gpa: Allocator, now: Instant, bytes: []const u8) Allocator.Error!void {
    if (datagrams.limits.incoming == 0) {
        datagrams.overflowed += 1;
        return;
    }
    // The reader has a slot of its own, beside those that wait.
    const most = @as(u32, datagrams.limits.incoming) + 1;
    if (datagrams.arrived.len >= datagrams.limits.incoming) {
        const oldest = datagrams.arrived.first.?;
        datagrams.incoming.remove(&datagrams.arrived, oldest);
        datagrams.incoming.give(oldest);
        datagrams.overflowed += 1;
    }
    const index = try datagrams.incoming.put(gpa, @intCast(@min(most, std.math.maxInt(u16))), &.{bytes}, now) orelse {
        datagrams.overflowed += 1;
        return;
    };
    datagrams.incoming.append(&datagrams.arrived, index);
}

/// The bytes of the datagram `read` gives next, null where none waits.
pub fn nextLen(datagrams: *Datagrams) ?usize {
    const index = datagrams.arrived.first orelse return null;
    return datagrams.incoming.at(index).bytes.items.len;
}

/// The oldest datagram that came, null where none waits. The one read before it is given back.
pub fn read(datagrams: *Datagrams) ?Received {
    if (datagrams.lent) |index| datagrams.incoming.give(index);
    datagrams.lent = null;
    const index = datagrams.arrived.first orelse return null;
    datagrams.incoming.remove(&datagrams.arrived, index);
    datagrams.lent = index;
    const slot = datagrams.incoming.at(index);
    return .{ .bytes = slot.bytes.items, .at = slot.about };
}
