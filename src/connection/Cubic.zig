//! The congestion window by CUBIC (RFC 9438), started by slow start with HyStart++. It is told of acknowledged and
//! lost bytes and says how many may be in flight. The curve is reckoned in seconds and packets, as the RFC writes it,
//! the window kept in bytes.
const std = @import("std");
const time = @import("time.zig");
const HyStart = @import("HyStart.zig");
const Instant = time.Instant;
const Span = time.Span;

/// What is left of the window when packets were lost.
pub const beta = 0.7;
/// How steep the curve is, in packets a second cubed.
const steepness = 0.4;
/// How fast a sender by NewReno would have to grow to have as much on average with `beta` (§4.3).
const reno_growth = 3.0 * (1.0 - beta) / (1.0 + beta);

/// Bytes of a full packet.
packet: u64,
/// How many bytes may be in flight.
window: u64,
/// What rounding the window to a byte left out, in packets. An ACK may be worth less than half a byte, and a large
/// window would stand still short of the curve without it.
rest: f64 = 0,
/// Below it the window doubles each round trip. Null before anything was lost.
threshold: ?u64 = null,
/// Packets sent up to here belong to the loss that was answered last.
recovery: ?Instant = null,
/// Whether nothing sent after that loss has arrived yet (RFC 9002 §7.3.2).
is_recovering: bool = false,
hystart: HyStart = .{},
curve: Curve = .{},

const Cubic = @This();

/// The curve since the last loss.
const Curve = struct {
    /// When the window began to follow it. Null: with the next ACK.
    since: ?Instant = null,
    /// When the sender began to use less than the window: that time does not count.
    paused: ?Instant = null,
    /// The window it makes for, in packets. Null: the one it begins with.
    top: ?f64 = null,
    /// The seconds to get there.
    reach: f64 = 0,
    /// The window before the last loss, in packets.
    before: f64 = 0,
    /// The window NewReno would have, in packets.
    reno: f64 = 0,

    fn begin(curve: *Curve, now: Instant, window: f64) void {
        const top = @max(curve.top orelse window, window);
        curve.since = now;
        curve.paused = null;
        curve.top = top;
        curve.reach = std.math.cbrt((top - window) / steepness);
        curve.reno = window;
    }

    fn at(curve: *const Curve, seconds: f64) f64 {
        const past = seconds - curve.reach;
        return steepness * past * past * past + (curve.top orelse curve.reno);
    }
};

/// The window a connection starts with, ten packets (RFC 9002 §7.2).
pub fn init(packet: u64) Cubic {
    return .{ .packet = packet, .window = @min(10 * packet, @max(14720, 2 * packet)) };
}

/// The least the window falls to.
fn least(cubic: *const Cubic) u64 {
    return 2 * cubic.packet;
}

/// Whether the window doubles each round trip.
pub fn isInSlowStart(cubic: *const Cubic) bool {
    return cubic.window < (cubic.threshold orelse return true);
}

/// Whether a packet was sent before the last loss was answered, so that its own says nothing new.
pub fn isInRecovery(cubic: *const Cubic, sent: Instant) bool {
    return time.isDue(sent, cubic.recovery orelse return false);
}

/// A round trip was measured by an ACK of `largest`. `next` is the number to be sent next.
pub fn sample(cubic: *Cubic, largest: u62, next: u62, measured: Span) void {
    if (cubic.threshold != null) return; // only the first slow start (RFC 9406 §4.3)
    if (cubic.hystart.sample(largest, next, measured)) cubic.threshold = cubic.window;
}

/// `bytes` sent at `sent` are acknowledged. `is_full` says whether the window was what held the sender back.
pub fn acknowledged(cubic: *Cubic, now: Instant, sent: Instant, bytes: u64, smoothed: Span, is_full: bool) void {
    if (cubic.isInRecovery(sent)) return;
    cubic.is_recovering = false;
    if (!is_full) {
        if (cubic.curve.paused == null) cubic.curve.paused = now;
        return;
    }
    if (cubic.isInSlowStart()) {
        const share: u64 = if (cubic.hystart.phase == .conservative) HyStart.conservative_divisor else 1;
        cubic.window += bytes / share;
        return;
    }
    cubic.avoid(now, bytes, smoothed);
}

/// Congestion avoidance (RFC 9438 §4.2 to §4.5).
fn avoid(cubic: *Cubic, now: Instant, bytes: u64, smoothed: Span) void {
    const curve = &cubic.curve;
    const window = cubic.inPackets(cubic.window) + cubic.rest;
    if (curve.since == null) curve.begin(now, window);
    if (curve.paused) |from| {
        curve.since = curve.since.?.saturatingAdd(time.between(from, now));
        curve.paused = null;
    }
    const elapsed = time.between(curve.since.?, now).toSeconds(f64);
    const acked = cubic.inPackets(bytes);
    const growth: f64 = if (curve.reno >= curve.before) 1 else reno_growth;
    curve.reno += growth * acked / window;
    const grown = if (curve.at(elapsed) < curve.reno)
        @max(window, curve.reno)
    else blk: {
        const target = std.math.clamp(curve.at(elapsed + smoothed.toSeconds(f64)), window, 1.5 * window);
        break :blk window + (target - window) / window * acked;
    };
    cubic.window = @max(cubic.window, cubic.inBytes(grown));
    cubic.rest = grown - cubic.inPackets(cubic.window);
}

/// Packets were lost, the newest of them sent at `sent`. The window falls once for all that were in flight. Returns
/// whether it did.
pub fn lost(cubic: *Cubic, now: Instant, sent: Instant) bool {
    if (cubic.isInRecovery(sent)) return false;
    cubic.recovery = now;
    cubic.is_recovering = true;
    const window = cubic.inPackets(cubic.window);
    // A window that did not get back to the top it had leaves room for somebody else (§4.7).
    const top = if (window < (cubic.curve.top orelse 0)) window * (1.0 + beta) / 2.0 else window;
    cubic.curve = .{ .top = top, .before = window };
    const kept = @max(cubic.inBytes(window * beta), cubic.least());
    cubic.threshold = kept;
    cubic.window = kept;
    cubic.rest = 0;
    return true;
}

/// Leaves the window as it is, and has it grow as it did `before` the last loss: doubling, where it doubled.
pub fn growAs(cubic: *Cubic, before: *const Cubic) void {
    cubic.threshold = before.threshold;
    cubic.hystart = before.hystart;
    cubic.curve = before.curve;
}

/// Nothing came through for so long that the path has to be learned anew (RFC 9002 §7.6, RFC 9438 §4.8).
pub fn collapse(cubic: *Cubic) void {
    const before = cubic.curve.before;
    cubic.window = cubic.least();
    cubic.rest = 0;
    cubic.recovery = null;
    cubic.is_recovering = false;
    cubic.curve = .{ .before = before };
}

/// Packets are of another size from here on. The window stays as it is, in bytes, but for the first one, which is reckoned
/// anew (RFC 9002 §7.2), and the curve goes on from it to the same top.
pub fn resize(cubic: *Cubic, packet: u64) void {
    if (packet == cubic.packet) return;
    const is_first = cubic.threshold == null and cubic.window == init(cubic.packet).window;
    const share = @as(f64, @floatFromInt(cubic.packet)) / @as(f64, @floatFromInt(packet));
    cubic.packet = packet;
    cubic.window = if (is_first) init(packet).window else @max(cubic.window, cubic.least());
    cubic.rest = 0;
    const top: ?f64 = if (cubic.curve.top) |packets| packets * share else null;
    const before = cubic.curve.before * share;
    cubic.curve = .{ .top = top, .before = before };
}

fn inPackets(cubic: *const Cubic, bytes: u64) f64 {
    return @as(f64, @floatFromInt(bytes)) / @as(f64, @floatFromInt(cubic.packet));
}

fn inBytes(cubic: *const Cubic, packets: f64) u64 {
    const bytes = packets * @as(f64, @floatFromInt(cubic.packet));
    return @intFromFloat(@round(@min(bytes, 1 << 62))); // safe: the window is positive and cut to 2^62
}
