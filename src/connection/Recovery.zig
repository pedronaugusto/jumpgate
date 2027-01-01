//! Loss and congestion (RFC 9002): the numbers of the three spaces, which packets are in flight, which of them are lost,
//! when a probe is due and how much may be sent.
//!
//! What a packet held is the affair of whoever filled it. `acknowledge` and `expire` tell an `owner` by four methods:
//! `onAcknowledged(space, sent_at, record)`, `onLost(space, sent_at, record)`, for what a probe is to carry,
//! `onProbe(space, record)`, and for what is late and not lost yet `onOverdue(space, record)`, which returns whether that
//! goes once more now. They may run out of memory; the connection is over then.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Rtt = @import("Rtt.zig");
const Bbr = @import("Bbr.zig");
const Cubic = @import("Cubic.zig");
const Marks = @import("Marks.zig");
const Missing = @import("Missing.zig");
const PacketSize = @import("PacketSize.zig");
const Pacer = @import("Pacer.zig");
const Sent = @import("Sent.zig");
const Trace = @import("../qlog/Trace.zig");
const Allocator = std.mem.Allocator;
const Instant = time.Instant;
const Span = time.Span;
const SpaceName = wire.packet_number.Space;
const Spaces = std.enums.EnumArray(SpaceName, Space);

pub const Record = Sent.Record;

/// How many probe timeouts without an ACK make the path a new one (§7.6.1).
const persistent_timeouts = 3;
/// A probe's wait doubles so often at most. The idle time ends the connection long before.
const max_backoff = 20;
/// How many packets go for one probe timeout.
const probe_packets = 2;
/// The share a packet's fate has in the loss that is told of.
const loss_weight = 1.0 / 64.0;

/// A packet was acknowledged that never went.
pub const Error = Allocator.Error || error{AcknowledgedUnsent};

/// What of the connection decides about timers.
pub const Situation = struct {
    /// How long the peer may hold an ACK back.
    peer_delay: Span,
    /// Whether the handshake is confirmed.
    is_confirmed: bool,
    /// Whether the peer has proven this end's address to itself: a server need not wonder, a client may have to go on
    /// sending so that the server can (§6.2.2.1).
    is_validated: bool,
    /// Whether nothing can be sent before the peer sends more.
    is_held: bool,
    has_handshake_keys: bool,
    /// Whether this end is a client whose packets still go as early data: they go again with the hello.
    is_early: bool = false,
    /// What streams leave of the window for datagrams.
    spare: u64,
};

/// What decides how much is in flight and how fast it goes.
pub const Controller = enum {
    /// The window grows until packets are lost, or round trips become longer while it doubles (RFC 9438 and RFC 9406).
    cubic,
    /// Both follow from how fast the path delivers and from its shortest round trip (BBRv3, draft-ietf-ccwg-bbr-07). The row
    /// before a slow line stays short, and a few losses by chance cost no speed.
    bbr,
};

/// How many packets with an ACK alone are remembered: a few round trips' worth of small traffic.
const alone_kept = 16;
const Alone = struct { number: u62, at: Instant };

pub const Space = struct {
    sent: Sent = .{},
    next: u62 = 0,
    acknowledged: ?u62 = null,
    /// When the next packet will be lost by its age.
    lost_at: ?Instant = null,
    /// When what the next one held goes once more, before it is lost.
    overdue_at: ?Instant = null,
    /// The packets numbered below it had their look at whether they are overdue: each has one.
    looked_below: u62 = 0,
    /// Whether all that `lost_at` waits for is overdue, so that a probe need not wait for that too.
    is_patient: bool = false,
    /// When the first went of the lost packets since the last that was acknowledged. A row of them may be found lost in
    /// several steps (§7.6.2).
    row: ?Instant = null,
    /// When the last packet went that asks for an ACK, and how many such are in flight.
    eliciting_at: Instant = .epoch,
    eliciting: u32 = 0,
    /// How many packets are to go whatever the window says.
    probes: u8 = 0,
    /// The last packets that held only an ACK, and the place of the next. An ACK of one still measures a round trip.
    alone: [alone_kept]?Alone = @splat(null),
    alone_at: usize = 0,
    /// The number left out last, and the one to leave out next.
    skipped: ?u62 = null,
    skip_at: u62 = std.math.maxInt(u62),
    /// The packets numbered below it were refused unread: no ACK can name one.
    refused_below: u62 = 0,
};

spaces: Spaces = .initFill(.{}),
rtt: Rtt = .{},
/// The window. Where BBR decides about it, this has what it came to.
congestion: Cubic,
control: union(Controller) { cubic, bbr: Bbr } = .cubic,
/// 1-RTT packets called lost that may have come after all, and how long one is waited for on this path.
missing: Missing = .{},
pacer: Pacer = .{},
size: PacketSize = .{},
marks: Marks = .{},
in_flight: u64 = 0,
/// How many probe timeouts passed since the last ACK.
backoff: u6 = 0,
/// From when a probe is counted where nothing is in flight.
since: Instant,
/// Bytes that may go past the window. It falls at once when a loss is found, and what is in flight only as ACKs come:
/// one packet may go at once, and from there on a share of what arrives (§7.3.2, and RFC 6937's proportional rate).
/// Without it nothing would go for a third of a round trip.
relief: u64 = 0,
/// Whether that share is given: a loss was found, and more is in flight than the window has room for.
is_easing: bool = false,
/// How far apart the numbers left out are, at most.
stride: u32 = 32,
/// The share of packets lost, of late.
loss: f64 = 0,
/// Whether packets go another way than the one all this is known of, to an address that is not proven. What came from there
/// bounds what goes, not the window, and those packets take no room in it and measure nothing.
is_aside: bool = false,
trace: ?*Trace = null,

const Recovery = @This();

/// `random` says which number is left out first.
pub fn init(now: Instant, random: std.Random) Recovery {
    var recovery: Recovery = .{ .congestion = .init(PacketSize.least), .since = now };
    recovery.spaces.getPtr(.application).skip_at = 1 + random.uintLessThan(u32, recovery.stride);
    return recovery;
}

/// The window is `controller`'s from here on. Nothing went yet.
pub fn choose(recovery: *Recovery, now: Instant, controller: Controller) void {
    recovery.control = switch (controller) {
        .cubic => .cubic,
        .bbr => .{ .bbr = .init(now, recovery.congestion.packet, null) },
    };
    recovery.follow();
}

/// Takes over what BBR came to.
fn follow(recovery: *Recovery) void {
    switch (recovery.control) {
        .cubic => {},
        .bbr => |*bbr| {
            recovery.congestion.window = bbr.window;
            recovery.congestion.recovery = if (bbr.is_recovering) bbr.recovery else null;
        },
    }
}

pub fn deinit(recovery: *Recovery, gpa: Allocator) void {
    for (&recovery.spaces.values) |*space| space.sent.deinit(gpa);
    recovery.missing.deinit(gpa);
    recovery.* = undefined;
}

/// The bytes of a full packet, on the way packets go now.
pub fn packetSize(recovery: *const Recovery) u16 {
    return if (recovery.is_aside) PacketSize.least else recovery.size.proven;
}

/// The size of a packet that is to show whether the path carries it. Null where none is to go now. A path that does not
/// answer at all is asked nothing more.
pub fn sizeToTry(recovery: *const Recovery, now: Instant) ?u16 {
    return if (recovery.is_aside or recovery.backoff > 0) null else recovery.size.wanted(now);
}

/// Whether the next packet is to go with an ECN mark. One that goes for a probe timeout has none, or a path that drops what
/// is marked would never answer.
pub fn wantsMark(recovery: *Recovery, now: Instant, name: SpaceName) bool {
    return !recovery.is_aside and !recovery.isProbing(name) and recovery.marks.wants(now);
}

/// The number of the next packet, null where there are no more.
pub fn number(recovery: *const Recovery, name: SpaceName) ?wire.PacketNumber {
    const next = recovery.spaces.getPtrConst(name).next;
    return if (next == std.math.maxInt(u62)) null else .fromInt(next);
}

/// The largest number of the space the peer has acknowledged.
pub fn largestAcknowledged(recovery: *const Recovery, name: SpaceName) ?wire.PacketNumber {
    return .fromInt(recovery.spaces.getPtrConst(name).acknowledged orelse return null);
}

/// Makes room to take note of one packet, before it is built.
pub fn reserve(recovery: *Recovery, gpa: Allocator, name: SpaceName) Allocator.Error!void {
    const packets = &recovery.spaces.getPtr(name).sent;
    try packets.reserve(gpa);
    if (recovery.control == .bbr) try packets.reserveSnapshot(gpa);
}

/// What there is to know of a packet that leaves.
pub const Departure = struct {
    size: u32,
    /// Whether it asks for an ACK.
    eliciting: bool,
    /// Whether it counts against the window.
    in_flight: bool,
    /// Whether it goes to another address than the others: its ACK measures nothing.
    is_elsewhere: bool = false,
    is_marked: bool = false,
    records: []const Record,
};

/// A packet with the space's next number leaves.
pub fn sent(recovery: *Recovery, now: Instant, name: SpaceName, departure: Departure, random: std.Random) void {
    const space = recovery.spaces.getPtr(name);
    const used = space.next;
    space.next = used + 1;
    if (space.next == space.skip_at) {
        space.skipped = space.next;
        space.next += 1;
        space.skip_at = space.next + 1 + random.uintLessThan(u32, recovery.stride);
        recovery.stride = @min(recovery.stride * 2, 1 << 16);
    }
    if (departure.is_elsewhere) return;
    const size = if (recovery.is_aside) 0 else departure.size;
    if (!departure.in_flight) {
        if (recovery.is_aside) return;
        space.alone[space.alone_at] = .{ .number = used, .at = now };
        space.alone_at = (space.alone_at + 1) % alone_kept;
        return;
    }
    const is_beyond = size > recovery.size.proven;
    space.sent.add(.{
        .number = used,
        .at = now,
        .size = size,
        .eliciting = departure.eliciting,
        .is_beyond = is_beyond,
        .is_marked = departure.is_marked,
    }, departure.records);
    switch (recovery.control) {
        .cubic => {},
        .bbr => |*bbr| {
            space.sent.keep(if (recovery.is_aside) .none else bbr.sent(now, size, recovery.in_flight, random));
            recovery.follow();
        },
    }
    if (departure.is_marked) recovery.marks.sent(now, recovery.rtt.probeTimeout());
    if (!recovery.is_aside) {
        recovery.in_flight += size;
        recovery.pacer.spend(now, size, recovery.pace());
        recovery.relief -|= size;
    }
    if (!departure.eliciting) return;
    space.probes -|= 1;
    space.eliciting += 1;
    space.eliciting_at = now;
    recovery.since = now;
}

/// Takes an ACK frame. `held` is how long the peer says it held it back, cut to what it may.
///
/// It costs a search for each range of the frame, and a look at each packet it is the first to name. One that was settled
/// before costs nothing, however many frames name it: a peer may send as many as it likes.
pub fn acknowledge(recovery: *Recovery, gpa: Allocator, now: Instant, name: SpaceName, frame: *const wire.ack.Ack, held: Span, situation: Situation, owner: anytype) Error!void {
    const space = recovery.spaces.getPtr(name);
    try checkSent(space, frame);
    var marked: u32 = if (name == .application) recovery.takeBack(now, frame) else recovery.takeBackOfHandshake(now, name, frame);
    const largest = frame.largest.int();
    const before = space.acknowledged;
    const is_further = if (before) |reached| largest > reached else true;
    space.acknowledged = @max(space.acknowledged orelse 0, largest);
    const is_full = recovery.isFull(situation.spare);
    var newest: ?Sent.Packet = null;
    var is_eliciting = false;
    var ranges = frame.ranges();
    while (ranges.next()) |range| {
        var packets = space.sent.walk(space.sent.find(range.smallest.int()));
        while (packets.next()) |packet| {
            if (packet.number > range.largest.int()) break;
            if (before) |reached| if (name == .application and packet.number < reached and !packet.isElsewhere()) {
                recovery.missing.cameLate(now, packet.number, packet.at, reached, &recovery.rtt);
            };
            recovery.land(space, packet, .acknowledged);
            if (!packet.isElsewhere()) {
                switch (recovery.control) {
                    .cubic => {
                        recovery.congestion.acknowledged(now, packet.at, packet.size, recovery.rtt.smoothed, is_full);
                        recovery.ease(packet.size);
                    },
                    .bbr => |*bbr| bbr.acknowledged(now, packet, space.sent.snapshotAt(packets.place - 1)),
                }
                if (recovery.size.acknowledged(now, packet.number, packet.size)) recovery.resize();
                if (packet.is_marked) {
                    marked += 1;
                    recovery.marks.arrived(packet.number);
                }
            }
            is_eliciting = is_eliciting or packet.eliciting;
            if (newest == null or packet.number > newest.?.number) newest = packet.*;
            for (0..packet.record_count) |i| try owner.onAcknowledged(name, packet.at, space.sent.record(packet, @intCast(i))); // safe: below a u32
        }
    }
    // Marks go in 1-RTT packets alone.
    const is_congested = name == .application and is_further and recovery.marks.heard(now, frame.ecn, marked);
    const last = newest orelse return;
    // The largest may have held an ACK alone, which is in nobody's flight (§5.1).
    const sent_at = if (last.number != largest) takeAlone(space, largest) else if (last.isElsewhere()) null else last.at;
    var trip: ?Span = null;
    if (is_eliciting) if (sent_at) |from| {
        const measured = time.between(from, now);
        recovery.rtt.sample(now, measured, held);
        if (recovery.control == .cubic) recovery.congestion.sample(largest, space.next, measured);
        trip = measured;
    };
    if (is_congested and !last.isElsewhere()) {
        switch (recovery.control) {
            .cubic => _ = recovery.cut(now, last.at),
            .bbr => |*bbr| bbr.marked(now, last.at, space.sent.snapshotAt(space.sent.find(last.number))),
        }
        recovery.missing.keepCut();
    }
    if (situation.is_validated) recovery.backoff = 0;
    recovery.since = now;
    try recovery.findLost(gpa, now, name, situation, owner);
    switch (recovery.control) {
        .cubic => {},
        .bbr => |*bbr| {
            bbr.update(.{ .now = now, .in_flight = recovery.in_flight, .trip = trip, .is_full = is_full });
            return recovery.follow();
        },
    }
    // The window has as much room by itself.
    if (recovery.congestion.window -| recovery.in_flight >= recovery.relief) {
        recovery.relief = 0;
        recovery.is_easing = false;
    }
}

/// Takes note of the packets called lost that an ACK names after all, each once. Returns how many of them went with an ECN
/// mark.
fn takeBack(recovery: *Recovery, now: Instant, frame: *const wire.ack.Ack) u32 {
    const missing = &recovery.missing;
    missing.expire(now, &recovery.rtt);
    const space = recovery.spaces.getPtr(.application);
    const reached = space.acknowledged orelse return 0;
    if (missing.packets.len == 0) return 0;
    var marked: u32 = 0;
    var ranges = frame.ranges();
    while (ranges.next()) |range| {
        const index = missing.find(range.smallest.int());
        while (index < missing.packets.len and missing.packets.at(index).number <= range.largest.int()) {
            const packet = missing.takeOut(now, index, reached, &recovery.rtt);
            recovery.takeIn(now, packet.size);
            // The path was not dead.
            space.row = null;
            if (packet.is_telling) recovery.loss = @max(0, recovery.loss - loss_weight);
            if (recovery.size.acknowledged(now, packet.number, packet.size)) recovery.resize();
            if (packet.is_marked) {
                recovery.marks.returned(packet.number);
                marked += 1;
            }
        }
    }
    recovery.restore();
    return marked;
}

/// `takeBack` for a space of the handshake, whose packets have no marks and are of the size every path carries.
fn takeBackOfHandshake(recovery: *Recovery, now: Instant, name: SpaceName, frame: *const wire.ack.Ack) u32 {
    const missing = &recovery.missing;
    const space = recovery.spaces.getPtr(name);
    const reached = space.acknowledged orelse return 0;
    for (missing.of_handshake.items()) |*lost| {
        const packet = &lost.packet;
        if (lost.space != name or packet.is_back or !isNamed(frame, packet.number)) continue;
        missing.takeBack(now, packet, reached, &recovery.rtt);
        recovery.takeIn(now, packet.size);
        space.row = null;
        if (packet.is_telling) recovery.loss = @max(0, recovery.loss - loss_weight);
    }
    recovery.restore();
    return 0;
}

/// Bytes called lost were delivered after all.
fn takeIn(recovery: *Recovery, now: Instant, bytes: u64) void {
    switch (recovery.control) {
        .cubic => {},
        .bbr => |*bbr| bbr.returned(now, bytes),
    }
}

/// The window gets back what the last loss took, where that was none. Of a loss of the handshake's that nobody can judge any
/// more BBR takes nothing back: a few packets end no Startup.
fn restore(recovery: *Recovery) void {
    const missing = &recovery.missing;
    switch (recovery.control) {
        .cubic => missing.restore(&recovery.congestion),
        .bbr => |*bbr| {
            if (missing.open > 0 or missing.before == null) return;
            if (!missing.is_unsure) bbr.takeBack();
            missing.keepCut();
            recovery.follow();
        },
    }
}

fn isNamed(frame: *const wire.ack.Ack, wanted: u62) bool {
    var ranges = frame.ranges();
    while (ranges.next()) |range| {
        if (wanted >= range.smallest.int() and wanted <= range.largest.int()) return true;
    }
    return false;
}

/// Packets are as large as the path is known to carry from here on.
fn resize(recovery: *Recovery) void {
    recovery.congestion.resize(recovery.size.proven);
    recovery.missing.resize(recovery.size.proven);
    switch (recovery.control) {
        .cubic => {},
        .bbr => |*bbr| {
            bbr.resize(recovery.size.proven);
            recovery.follow();
        },
    }
}

/// A row on the way is full: a packet that went `at` was lost, or came with a mark that says so. Returns whether that is
/// news.
fn cut(recovery: *Recovery, now: Instant, at: Instant) bool {
    if (!recovery.congestion.lost(now, at)) return false;
    recovery.relief = recovery.congestion.packet;
    recovery.is_easing = true;
    return true;
}

/// When the packet `number` went, if it held an ACK alone and was not acknowledged before.
fn takeAlone(space: *Space, wanted: u62) ?Instant {
    for (&space.alone) |*kept| {
        const alone = kept.* orelse continue;
        if (alone.number != wanted) continue;
        kept.* = null;
        return alone.at;
    }
    return null;
}

/// Bytes arrived while more is in flight than the window allows: a share of them may be sent anew.
fn ease(recovery: *Recovery, bytes: u32) void {
    if (!recovery.is_easing or recovery.in_flight <= recovery.congestion.window) return;
    recovery.relief += @intFromFloat(Cubic.beta * @as(f64, @floatFromInt(bytes))); // safe: less than `bytes`
}

/// Whether the window is what holds the sender back (§7.8). While it doubles, half of it in flight is enough to say so.
/// What streams leave to datagrams counts as used.
fn isFull(recovery: *const Recovery, spare: u64) bool {
    const window = recovery.congestion.window;
    // BBR asks whether there was no room for one more.
    if (recovery.control == .bbr) return recovery.in_flight + spare + recovery.congestion.packet > window;
    if (recovery.congestion.isInSlowStart()) return recovery.in_flight + spare > window / 2;
    return recovery.in_flight + spare + 3 * recovery.congestion.packet >= window;
}

fn checkSent(space: *const Space, frame: *const wire.ack.Ack) error{AcknowledgedUnsent}!void {
    if (frame.largest.int() >= space.next) return error.AcknowledgedUnsent;
    var ranges = frame.ranges();
    while (ranges.next()) |range| {
        if (range.smallest.int() < space.refused_below) return error.AcknowledgedUnsent;
        const skipped = space.skipped orelse continue;
        if (range.largest.int() < skipped) continue;
        if (range.smallest.int() <= skipped) return error.AcknowledgedUnsent;
    }
}

/// A packet is in flight no more.
fn land(recovery: *Recovery, space: *Space, packet: *Sent.Packet, fate: Sent.Fate) void {
    packet.fate = fate;
    recovery.in_flight -= packet.size;
    if (packet.eliciting) space.eliciting -= 1;
    if (packet.is_beyond) return;
    const is_lost: f64 = if (fate == .lost) 1 else 0;
    recovery.loss += (is_lost - recovery.loss) * loss_weight;
}

/// What `findLost` found: when the newest of them went, and the number of the first. Those that say nothing of how full
/// the path is are not among them.
const Losses = struct {
    newest: ?Instant = null,
    first: ?u62 = null,
    /// Whether BBR's recovery begins with one.
    is_news: bool = false,
    /// Whether packets are smaller from here on, and whether the path was dead.
    has_fallen: bool = false,
    is_persistent: bool = false,
};

/// Finds what is lost by its number or its age (§6.1), and answers it. What is late and may still come has its content go
/// once more.
///
/// It looks at those that are lost now and at one more: packets went in the order of their numbers, so where one is not lost
/// yet none behind it is.
fn findLost(recovery: *Recovery, gpa: Allocator, now: Instant, name: SpaceName, situation: Situation, owner: anytype) Allocator.Error!void {
    const space = recovery.spaces.getPtr(name);
    space.lost_at = null;
    space.overdue_at = null;
    space.is_patient = false;
    const largest = space.acknowledged orelse return;
    const is_application = name == .application;
    const apart = if (is_application) recovery.missing.need.apart else Missing.packet_threshold;
    const delay = if (is_application) recovery.missing.delay(&recovery.rtt) else recovery.rtt.lossDelay();
    const lasting = recovery.rtt.probeTimeout().saturatingAdd(situation.peer_delay).saturatingMul(persistent_timeouts);
    var losses: Losses = .{};
    var place: usize = 0;
    while (true) {
        const index = space.sent.flying(place);
        // Those stepped over were acknowledged, as one that was lost had none flying before it.
        if (index > place and space.sent.at(place).number <= largest) space.row = null;
        if (index == space.sent.count()) break;
        const packet = space.sent.at(index);
        if (packet.number > largest) break;
        const old_at = packet.at.saturatingAdd(delay);
        if (largest - packet.number < apart and !time.isDue(old_at, now)) {
            space.lost_at = old_at;
            break;
        }
        if (recovery.trace) |trace| trace.lost(name, packet.number, packet.is_beyond, if (largest - packet.number >= apart) .reordering_threshold else .time_threshold);
        try recovery.lose(gpa, now, name, packet, lasting, &losses, owner);
        place = index + 1;
    }
    if (space.lost_at != null) try recovery.findOverdue(now, name, largest, delay, owner);
    space.sent.settle();
    if (losses.newest) |at| {
        const before = recovery.congestion;
        const is_news = if (recovery.control == .cubic) recovery.cut(now, at) else losses.is_news;
        if (is_news) recovery.missing.begin(&before, name, losses.first orelse aegis.assert.never("the newest is one of them"));
    }
    if (losses.has_fallen) recovery.resize();
    if (losses.is_persistent) {
        recovery.missing.keepCut();
        switch (recovery.control) {
            .cubic => recovery.congestion.collapse(),
            .bbr => |*bbr| bbr.collapse(now),
        }
        recovery.rtt.forgetLeast();
        space.row = null;
        // The path is new: nothing is known of what it takes.
        recovery.is_easing = false;
    }
    recovery.follow();
}

/// A packet is lost. `lasting` is how long a row of them lasts on a dead path.
fn lose(recovery: *Recovery, gpa: Allocator, now: Instant, name: SpaceName, packet: *Sent.Packet, lasting: Span, losses: *Losses, owner: anytype) Allocator.Error!void {
    const space = recovery.spaces.getPtr(name);
    recovery.land(space, packet, .lost);
    if (!packet.isElsewhere() and recovery.size.lost(now, packet.number, packet.size, packet.is_beyond, space.next)) losses.has_fallen = true;
    if (packet.is_marked and !packet.isElsewhere()) recovery.marks.lost(now, packet.number, packet.size, space.next);
    // One that went another way says nothing of this one, and one that may have been too large nothing of how full it is.
    // What they held goes again.
    const is_telling = !packet.isElsewhere() and !packet.is_beyond;
    if (is_telling) {
        losses.newest = packet.at;
        switch (recovery.control) {
            .cubic => {},
            .bbr => |*bbr| if (bbr.lose(now, packet, space.sent.snapshotAt(space.sent.find(packet.number)))) {
                losses.is_news = true;
            },
        }
    }
    if (!packet.isElsewhere()) {
        losses.first = losses.first orelse packet.number;
        const missed: Missing.Packet = .{
            .number = packet.number,
            .at = packet.at,
            .size = packet.size,
            .is_marked = packet.is_marked,
            .is_telling = is_telling,
        };
        if (name == .application) try recovery.missing.add(gpa, missed) else recovery.missing.addOfHandshake(name, missed);
    }
    if (is_telling and packet.eliciting and recovery.isMeasuredBy(packet.at)) {
        const from = space.row orelse packet.at;
        space.row = from;
        if (time.between(from, packet.at).compare(lasting) == .gt) losses.is_persistent = true;
    }
    for (0..packet.record_count) |i| try owner.onLost(name, packet.at, space.sent.record(packet, @intCast(i))); // safe: below a u32
}

/// Where the path needs longer than a probe timeout, has what packets held go once more that have waited for one and are
/// not lost: those up to `largest`, with `delay` as the time after which one is.
///
/// It looks at those that are overdue since the last time, and at one more. Each has one look.
fn findOverdue(recovery: *Recovery, now: Instant, name: SpaceName, largest: u62, delay: Span, owner: anytype) Allocator.Error!void {
    const after = Missing.overdueAfter(&recovery.rtt);
    if (after.compare(delay) != .lt) return;
    const space = recovery.spaces.getPtr(name);
    var packets = space.sent.walk(space.sent.find(space.looked_below));
    while (packets.next()) |packet| {
        if (packet.number > largest) break;
        if (packet.eliciting) {
            const overdue_at = packet.at.saturatingAdd(after);
            if (!time.isDue(overdue_at, now)) {
                space.overdue_at = overdue_at;
                break;
            }
            try repeat(space, name, packet, owner);
        }
        space.looked_below = packet.number + 1;
    }
    space.is_patient = space.overdue_at == null;
}

/// Has what a packet held go once more, as the window allows. The packet stays in flight: it is neither lost, nor a sign that
/// the path is full or dead. Where some of it waits for something else to go first, a probe may still have it go.
fn repeat(space: *const Space, name: SpaceName, packet: *Sent.Packet, owner: anytype) Allocator.Error!void {
    var goes = true;
    for (0..packet.record_count) |i| {
        if (!try owner.onOverdue(name, space.sent.record(packet, @intCast(i)))) goes = false; // safe: below a u32
    }
    packet.is_overdue = goes;
}

/// Whether a round trip had been measured when a packet was sent `at`: only then is its loss a sign of a dead path.
fn isMeasuredBy(recovery: *const Recovery, at: Instant) bool {
    return time.isDue(recovery.rtt.since orelse return false, at);
}

const Timer = struct { at: Instant, space: SpaceName, kind: enum { loss, probe } };

/// No probe goes while a packet waits to be lost by its age (§6.2.1): that comes sooner, by the RFC's rule. Where it does
/// not, as this path needs longer, a probe need only wait until all such packets are overdue.
fn timer(recovery: *const Recovery, situation: Situation) ?Timer {
    var first: ?Timer = null;
    var may_probe = true;
    for (std.enums.values(SpaceName)) |name| {
        const space = recovery.spaces.getPtrConst(name);
        const at = time.earliest(space.lost_at, space.overdue_at) orelse continue;
        may_probe = may_probe and space.is_patient;
        if (first == null or at.compare(first.?.at) == .lt) first = .{ .at = at, .space = name, .kind = .loss };
    }
    if (!may_probe or situation.is_held) return first;
    const next = recovery.probeTimer(situation) orelse return first;
    const loss = first orelse return next;
    return if (next.at.compare(loss.at) == .lt) next else loss;
}

/// When a probe goes and in which space (appendix A.8).
fn probeTimer(recovery: *const Recovery, situation: Situation) ?Timer {
    const doubled = @as(i64, 1) << recovery.backoff;
    const wait = recovery.rtt.probeTimeout().saturatingMul(doubled);
    var first: ?Timer = null;
    for (std.enums.values(SpaceName)) |name| {
        const space = recovery.spaces.getPtrConst(name);
        if (space.eliciting == 0) continue;
        // 1-RTT packets are probed only once the peer is sure to have the keys.
        if (name == .application and !situation.is_confirmed) continue;
        const delay = if (name == .application) situation.peer_delay.saturatingMul(doubled) else time.zero;
        const at = space.eliciting_at.saturatingAdd(wait).saturatingAdd(delay);
        if (first == null or at.compare(first.?.at) == .lt) first = .{ .at = at, .space = name, .kind = .probe };
    }
    if (first != null or situation.is_validated) return first;
    // A client goes on until the server can send to it.
    const name: SpaceName = if (situation.has_handshake_keys) .handshake else .initial;
    return .{ .at = recovery.since.saturatingAdd(wait), .space = name, .kind = .probe };
}

/// When `expire` has something to do.
pub fn deadline(recovery: *const Recovery, situation: Situation) ?Instant {
    return (recovery.timer(situation) orelse return null).at;
}

/// Finds what is lost by now, or has probes sent.
pub fn expire(recovery: *Recovery, gpa: Allocator, now: Instant, situation: Situation, owner: anytype) Allocator.Error!void {
    const due = recovery.timer(situation) orelse return;
    if (!time.isDue(due.at, now)) return;
    switch (due.kind) {
        .loss => try recovery.findLost(gpa, now, due.space, situation, owner),
        .probe => {
            recovery.backoff = @min(recovery.backoff + 1, max_backoff);
            recovery.since = now;
            recovery.spaces.getPtr(due.space).probes = probe_packets;
            for (std.enums.values(SpaceName)) |name| {
                const space = recovery.spaces.getPtr(name);
                if (space.eliciting == 0 or (name == .application and due.space != name and !situation.is_early)) continue;
                space.probes = probe_packets;
                try recovery.probe(name, owner);
            }
        },
    }
}

/// Has the oldest packets' contents sent once more, though nobody knows yet that they are lost. Those of overdue ones went
/// already. It looks at what is in flight, up to the second that has not, once in a probe timeout.
fn probe(recovery: *Recovery, name: SpaceName, owner: anytype) Allocator.Error!void {
    const space = recovery.spaces.getPtr(name);
    var left: u32 = probe_packets;
    var packets = space.sent.walk(0);
    while (packets.next()) |packet| {
        if (!packet.eliciting or packet.is_overdue) continue;
        for (0..packet.record_count) |i| try owner.onProbe(name, space.sent.record(packet, @intCast(i))); // safe: below a u32
        left -= 1;
        if (left == 0) return;
    }
}

/// Whether a space has a packet to send that the window does not hold.
pub fn isProbing(recovery: *const Recovery, name: SpaceName) bool {
    return recovery.spaces.getPtrConst(name).probes > 0;
}

/// A space's keys are gone, and all that was in flight in it with them (§6.4). It looks at that once.
pub fn discard(recovery: *Recovery, gpa: Allocator, now: Instant, name: SpaceName) void {
    const space = recovery.spaces.getPtr(name);
    var packets = space.sent.walk(0);
    while (packets.next()) |packet| recovery.in_flight -= packet.size;
    space.sent.deinit(gpa);
    if (name != .application) {
        recovery.missing.close(name);
        recovery.restore();
    }
    const next = space.next;
    const acknowledged = space.acknowledged;
    space.* = .{ .next = next, .acknowledged = acknowledged };
    recovery.backoff = 0;
    recovery.since = now;
}

/// The server refused early data (§6.4): what went of it is in flight no more, and says nothing of the path. The numbers go
/// on.
pub fn withdraw(recovery: *Recovery, gpa: Allocator, now: Instant) void {
    const space = recovery.spaces.getPtr(.application);
    // Nothing went since the last time, if anything ever did.
    if (space.refused_below == space.next) return;
    const skipped = space.skipped;
    const skip_at = space.skip_at;
    recovery.discard(gpa, now, .application);
    space.skipped = skipped;
    space.skip_at = skip_at;
    space.refused_below = space.next;
}

/// What early packets held goes again: the server asked for a token before it read any (RFC 9000 §17.2.3). It may still have
/// some of them. It looks at what is in flight, once for a connection.
pub fn resend(recovery: *Recovery, gpa: Allocator, now: Instant, owner: anytype) Allocator.Error!void {
    const space = recovery.spaces.getPtr(.application);
    var packets = space.sent.walk(0);
    while (packets.next()) |packet| {
        for (0..packet.record_count) |i| try owner.onLost(.application, packet.at, space.sent.record(packet, @intCast(i))); // safe: below a u32
    }
    const refused_below = space.refused_below;
    recovery.withdraw(gpa, now);
    space.refused_below = refused_below;
}

/// The packets go to an address that is not proven, by a way nothing is known of. `comeBack` or `reroute` ends it.
pub fn goAside(recovery: *Recovery, now: Instant) void {
    if (recovery.is_aside) return;
    recovery.is_aside = true;
    recovery.backoff = 0;
    recovery.since = now;
}

/// The packets go again where they went: what was known holds, and what is in flight there still is.
pub fn comeBack(recovery: *Recovery) void {
    recovery.is_aside = false;
}

/// The peer is proven to be somewhere else: what is known of the way begins anew (§9.4 of RFC 9000). Packets in flight are
/// still acknowledged or lost, but take no room on the new one and say nothing of it. `trip` is how long the answer to a
/// challenge took there, and `has_marks` whether packets may go there with ECN marks.
pub fn reroute(recovery: *Recovery, now: Instant, trip: ?Span, has_marks: bool) void {
    recovery.is_aside = false;
    recovery.rtt = .guess(trip);
    recovery.congestion = .init(PacketSize.least);
    switch (recovery.control) {
        .cubic => {},
        .bbr => |*bbr| bbr.* = .init(now, PacketSize.least, trip),
    }
    recovery.missing.restart();
    recovery.size.restart(recovery.spaces.getPtrConst(.application).next);
    recovery.marks.phase = if (has_marks) .testing else .off;
    recovery.marks.restart();
    recovery.pacer = .{};
    recovery.in_flight = 0;
    recovery.relief = 0;
    recovery.is_easing = false;
    recovery.backoff = 0;
    recovery.since = now;
    recovery.follow();
    for (&recovery.spaces.values) |*space| {
        // What is in flight, once for each way the peer is proven at.
        var packets = space.sent.walk(0);
        while (packets.next()) |packet| packet.size = 0;
        space.alone = @splat(null);
        space.row = null;
    }
}

/// Nothing waits to be sent: what the next ACKs measure is how fast the program is, where the window had room for more.
pub fn limit(recovery: *Recovery) void {
    switch (recovery.control) {
        .cubic => {},
        .bbr => |*bbr| if (!recovery.is_aside and recovery.in_flight < bbr.window) bbr.limit(recovery.in_flight),
    }
}

/// How fast packets go: with CUBIC a little more than a window for each round trip, and twice that while the window doubles.
pub fn pace(recovery: *const Recovery) Pacer.Pace {
    switch (recovery.control) {
        .cubic => {},
        // A float holds each rate below 2^53 to the byte.
        .bbr => |*bbr| return .{ .rate = @floatFromInt(bbr.pace), .packet = bbr.packet, .quantum = bbr.quantum },
    }
    const gain: f64 = if (recovery.congestion.isInSlowStart()) 2 else 1.25;
    return .{ .rate = gain * recovery.rate(), .packet = recovery.congestion.packet };
}

/// Bytes a second: a window for each round trip, and with BBR what the path was found to deliver.
pub fn rate(recovery: *const Recovery) f64 {
    return switch (recovery.control) {
        .cubic => time.rate(@floatFromInt(recovery.congestion.window), recovery.rtt.smoothed),
        .bbr => |*bbr| @floatFromInt(bbr.rate()),
    };
}

/// Why a packet has to wait.
pub const Permit = enum { granted, window, pacer };

/// The bytes the window has room for.
fn free(recovery: *const Recovery) u64 {
    return @max(recovery.congestion.window -| recovery.in_flight, recovery.relief);
}

/// The bytes that need not wait for the pacer.
fn unpaced(recovery: *const Recovery) u64 {
    return switch (recovery.control) {
        .cubic => 0,
        .bbr => |*bbr| bbr.unpaced(recovery.in_flight),
    };
}

/// How many bytes may go now.
pub fn allowance(recovery: *const Recovery, now: Instant) u64 {
    if (recovery.is_aside) return std.math.maxInt(u64);
    return @min(recovery.free(), @max(recovery.pacer.holds(now, recovery.pace()), recovery.unpaced()));
}

/// Whether `size` bytes may go now and leave `spare` bytes for others.
pub fn permit(recovery: *const Recovery, now: Instant, size: u64, spare: u64) Permit {
    if (recovery.is_aside) return .granted;
    if (size + spare > recovery.free()) return .window;
    if (size + spare <= recovery.unpaced()) return .granted;
    return if (recovery.pacer.has(now, size + spare, recovery.pace())) .granted else .pacer;
}

/// When the pacer lets `size` bytes go.
pub fn pacedAt(recovery: *const Recovery, now: Instant, size: u64, spare: u64) Instant {
    if (size + spare <= recovery.unpaced()) return now;
    return recovery.pacer.readyAt(now, size + spare, recovery.pace());
}
