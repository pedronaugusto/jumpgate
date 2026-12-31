//! The packets called lost whose ACK may still come: a network that lets datagrams overtake each other makes late ones look
//! lost. Where one was acknowledged after all, a packet is waited for longer on this path, and where all of a loss were, the
//! window gets back what that took (RFC 9002 §6.1, RFC 9438 §4.9.2).
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Cubic = @import("Cubic.zig");
const Rtt = @import("Rtt.zig");
const Allocator = std.mem.Allocator;
const Instant = time.Instant;
const Span = time.Span;
const SpaceName = wire.packet_number.Space;

/// How many numbers later a packet has to be acknowledged for one before it to be lost, to begin with (§6.1.1).
pub const packet_threshold = 3;
/// How many numbers later one is never waited for any more, whatever the path was found to need: this bounds how many packets
/// a space keeps behind one that is waited for. They are 10 MB of full packets, which no network turns around.
pub const most_apart = 8192;
/// How many packets are remembered. Past that the oldest counts as lost indeed.
pub const most = 512;
/// How many of the handshake's are. A flight of it is ten packets at most.
const most_of_handshake = 16;
/// How many probe timeouts after it went a packet's ACK is still waited for. Past that it is lost, whatever the path needs.
const kept_timeouts = 3;
/// After so many losses how long a packet is waited for is judged anew, by the packets that came late since: as often as
/// RFC 8985 (§6.2) goes back to where it began. How long that is costs nothing but where something is lost, so it is counted
/// in losses and not in time.
const judged_after = 16;

/// How late a packet may be acknowledged that is not lost.
pub const Need = struct {
    /// How many numbers later one has to be acknowledged for it to be lost.
    apart: u62 = packet_threshold,
    /// How much longer than a round trip it may take.
    stretch: Span = time.zero,

    fn raise(need: *Need, other: *const Need) void {
        need.apart = @max(need.apart, other.apart);
        need.stretch = time.longer(need.stretch, other.stretch);
    }
};

/// Private: one of them. `cut` is the loss it belongs to, and `is_telling` whether it says anything of how full the path
/// is: one that was larger than the path was known to carry does not.
pub const Packet = struct {
    number: u62,
    at: Instant,
    size: u32,
    cut: u32 = 0,
    is_marked: bool,
    is_telling: bool,
    is_back: bool = false,
};

/// One of the Initial or the Handshake space, whose numbers are its own.
const OfHandshake = struct { space: SpaceName, packet: Packet };

/// Those of 1-RTT packets by number, as they are found in that order.
packets: std.Deque(Packet) = .empty,
of_handshake: aegis.bounded.Array(OfHandshake, most_of_handshake) = .init,
/// What packets are given on this path now, what those needed that came late since that was judged last, and how many losses
/// there were since.
need: Need = .{},
recent: Need = .{},
losses: u8 = 0,
/// The last loss, what the window was before it, and how many of its packets are not back. Null where it was a loss indeed.
cut: u32 = 0,
before: ?Cubic = null,
open: u32 = 0,
/// Whether that was one of the handshake's, and whether some of its packets will never be heard of: the keys for their ACKs
/// are gone.
is_of_handshake: bool = false,
is_unsure: bool = false,
/// How many packets came back.
returned: u64 = 0,

const Missing = @This();

pub fn deinit(missing: *Missing, gpa: Allocator) void {
    missing.packets.deinit(gpa);
    missing.* = undefined;
}

/// The path is another one: nothing is known of it.
pub fn restart(missing: *Missing) void {
    const returned = missing.returned;
    var packets = missing.packets;
    packets.len = 0;
    missing.* = .{ .packets = packets, .returned = returned };
}

/// A packet is called lost. It belongs to the last loss unless `begin` says otherwise.
pub fn add(missing: *Missing, gpa: Allocator, packet: Packet) Allocator.Error!void {
    if (missing.packets.len == most) missing.drop();
    try missing.packets.ensureUnusedCapacity(gpa, 1);
    var added = packet;
    added.cut = missing.cut;
    missing.packets.pushBackAssumeCapacity(added);
    if (packet.is_telling) missing.open += 1;
}

/// `add` for one of the handshake's.
pub fn addOfHandshake(missing: *Missing, space: SpaceName, packet: Packet) void {
    const kept = &missing.of_handshake;
    if (kept.isFull()) {
        const oldest = kept.remove(0) catch aegis.assert.never("the table is full");
        if (missing.isOpen(&oldest.packet)) missing.keepCut();
    }
    var added = packet;
    added.cut = missing.cut;
    kept.append(.{ .space = space, .packet = added }) catch aegis.assert.never("one place is free");
    if (packet.is_telling) missing.open += 1;
}

/// Whether a packet is one of those that `open` counts.
fn isOpen(missing: *const Missing, packet: *const Packet) bool {
    return packet.is_telling and !packet.is_back and packet.cut == missing.cut;
}

/// The packets of `space` from number `first` on took a part of the window, which was `before`.
pub fn begin(missing: *Missing, before: *const Cubic, space: SpaceName, first: u62) void {
    var kept = before.*;
    // The last is not decided yet, and now nobody will ask any more.
    if (missing.before) |*earlier| if (missing.is_of_handshake) kept.growAs(earlier);
    missing.cut +%= 1;
    missing.before = kept;
    missing.open = 0;
    missing.is_of_handshake = space != .application;
    missing.is_unsure = false;
    missing.losses += 1;
    if (missing.losses == judged_after) {
        missing.need = missing.recent;
        missing.recent = .{};
        missing.losses = 0;
    }
    if (space != .application) {
        for (missing.of_handshake.items()) |*lost| {
            if (lost.space != space or lost.packet.number < first or lost.packet.is_back) continue;
            lost.packet.cut = missing.cut;
            if (lost.packet.is_telling) missing.open += 1;
        }
        return;
    }
    for (missing.find(first)..missing.packets.len) |index| {
        const packet = missing.packets.atPtr(index);
        packet.cut = missing.cut;
        if (packet.is_telling) missing.open += 1;
    }
    // The first of them had no room any more.
    if (missing.packets.frontPtr()) |packet| if (packet.number > first) missing.keepCut();
}

/// The window stays as the last loss left it: a router said that its row is long, or the path was dead.
pub fn keepCut(missing: *Missing) void {
    missing.before = null;
}

/// Packets are of another size from here on.
pub fn resize(missing: *Missing, packet: u64) void {
    if (missing.before) |*before| before.resize(packet);
}

/// Forgets those that are too old to come back.
pub fn expire(missing: *Missing, now: Instant, rtt: *const Rtt) void {
    const keep = longestKept(rtt);
    while (missing.packets.frontPtr()) |packet| {
        if (time.between(packet.at, now).compare(keep) != .gt) return;
        missing.drop();
    }
}

fn drop(missing: *Missing) void {
    const packet = missing.packets.popFront() orelse return;
    if (missing.isOpen(&packet)) missing.keepCut();
}

/// The place of the first numbered `number` or above.
pub fn find(missing: *const Missing, number: u62) usize {
    var low: usize = 0;
    var high = missing.packets.len;
    while (low < high) {
        const middle = low + (high - low) / 2;
        if (missing.packets.atPtr(middle).number < number) low = middle + 1 else high = middle;
    }
    return low;
}

fn longestKept(rtt: *const Rtt) Span {
    return rtt.probeTimeout().saturatingMul(kept_timeouts);
}

/// How long after it went a packet is lost where a later one was acknowledged: as long as this path was found to need, and
/// three probe timeouts at most, as one that takes longer is not heard of any more.
///
/// One probe timeout is no bound. The round trip is measured by the newest packet of an ACK alone (RFC 9002 §5.1), and where
/// packets overtake each other the newest that is there is one that was fast. So the smoothed round trip and four times its
/// variation are those of the fast ones, and shorter than what late ones take: they would be called lost for ever.
pub fn delay(missing: *const Missing, rtt: *const Rtt) Span {
    const found = rtt.longest().saturatingAdd(missing.need.stretch);
    return time.longer(rtt.lossDelay(), time.shorter(found, longestKept(rtt)));
}

/// How long after it went what a packet held goes once more, though it is not called lost: when a probe would go. Where
/// `delay` is no longer than that, the loss comes first.
pub fn overdueAfter(rtt: *const Rtt) Span {
    return time.longer(rtt.lossDelay(), rtt.probeTimeout());
}

/// The packet `number`, which went `at`, is acknowledged only now, when the number `reached` had been before. From here on
/// one is waited for as long as this one took, whether it was called lost or not.
pub fn cameLate(missing: *Missing, now: Instant, number: u62, at: Instant, reached: u62, rtt: *const Rtt) void {
    const needed: Need = .{
        .apart = @min((reached -| number) + 1, most_apart),
        .stretch = time.between(at, now).saturatingSub(rtt.longest()),
    };
    missing.need.raise(&needed);
    missing.recent.raise(&needed);
}

/// The packet at the place `index` was acknowledged after all, when the number `reached` had been before. It is forgotten, so
/// no ACK that names it again finds it. Half of the others move at most.
pub fn takeOut(missing: *Missing, now: Instant, index: usize, reached: u62, rtt: *const Rtt) Packet {
    const packets = &missing.packets;
    missing.takeBack(now, packets.atPtr(index), reached, rtt);
    const packet = packets.at(index);
    if (index < packets.len / 2) {
        var place = index;
        while (place > 0) : (place -= 1) packets.atPtr(place).* = packets.at(place - 1);
        _ = packets.popFront();
    } else {
        for (index + 1..packets.len) |place| packets.atPtr(place - 1).* = packets.at(place);
        _ = packets.popBack();
    }
    return packet;
}

/// A packet was acknowledged after all, when the number `reached` had been before.
pub fn takeBack(missing: *Missing, now: Instant, packet: *Packet, reached: u62, rtt: *const Rtt) void {
    packet.is_back = true;
    missing.returned += 1;
    missing.cameLate(now, packet.number, packet.at, reached, rtt);
    if (packet.is_telling and packet.cut == missing.cut) missing.open -= 1;
}

/// A space of the handshake is over, and with its keys every ACK that was still to come. The packets of it that are open
/// stay so for good.
pub fn close(missing: *Missing, space: SpaceName) void {
    var index = missing.of_handshake.len();
    while (index > 0) {
        index -= 1;
        const lost = missing.of_handshake.constItems()[index];
        if (lost.space != space) continue;
        _ = missing.of_handshake.remove(index) catch aegis.assert.never("the place is in the table");
        if (!missing.isOpen(&lost.packet)) continue;
        missing.open -= 1;
        missing.is_unsure = true;
    }
}

/// Gives the window back what the last loss took, where all its packets came after all. Where nobody can say that of some,
/// it stays as small as the loss made it, but grows as it did before: a packet of the handshake that was lost, or was only
/// late, says nothing of how much the path carries. TCP does the same after a lost SYN (RFC 5681 §3.1).
pub fn restore(missing: *Missing, congestion: *Cubic) void {
    if (missing.open > 0) return;
    const before = missing.before orelse return;
    missing.before = null;
    if (missing.is_unsure) return congestion.growAs(&before);
    // It may have grown past that by itself.
    if (congestion.window < before.window) congestion.* = before;
}
