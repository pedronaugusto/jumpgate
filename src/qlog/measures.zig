//! What a trace says of a connection's recovery. Only here is it known where `Recovery` keeps its numbers.
const Bbr = @import("../connection/Bbr.zig");
const Rtt = @import("../connection/Rtt.zig");
const Cubic = @import("../connection/Cubic.zig");
const Missing = @import("../connection/Missing.zig");
const Recovery = @import("../connection/Recovery.zig");
const Trace = @import("Trace.zig");
const Milliseconds = @import("text.zig").Milliseconds;

/// The most `pacing_rate` says, far more than any path has.
const most_bits: f64 = 1e15;

const Reading = struct { measures: Trace.Measures, congestion: []const u8 };

/// The numbers as they stand, and the name of the congestion controller's state.
fn read(recovery: *const Recovery) Reading {
    const congestion = &recovery.congestion;
    const rtt = &recovery.rtt;
    const is_measured = rtt.since != null;
    return .{
        .measures = .{
            .min_rtt = if (is_measured) .of(rtt.least.raw()) else null,
            .smoothed_rtt = .of(rtt.smoothed.raw()),
            .latest_rtt = if (is_measured) .of(rtt.latest.raw()) else null,
            .rtt_variance = .of(rtt.variation.raw()),
            .pto_count = recovery.backoff,
            .congestion_window = congestion.window,
            .bytes_in_flight = recovery.in_flight,
            .ssthresh = congestion.threshold,
            .pacing_rate = @intFromFloat(@min(8 * recovery.pace().rate, most_bits)), // safe: between 0 and `most_bits`
        },
        .congestion = switch (recovery.control) {
            // Recovery lasts until something sent after the loss arrives.
            .cubic => if (recovery.is_easing) "recovery" else if (congestion.isInSlowStart()) "slow_start" else "congestion_avoidance",
            .bbr => |*bbr| nameOf(bbr.state),
        },
    };
}

/// What draft-ietf-ccwg-bbr-07 calls a state of BBR's (§5.3).
fn nameOf(state: Bbr.State) []const u8 {
    return switch (state) {
        .startup => "startup",
        .drain => "drain",
        .down => "probe_bw_down",
        .cruise => "probe_bw_cruise",
        .refill => "probe_bw_refill",
        .up => "probe_bw_up",
        .probe_trip => "probe_rtt",
    };
}

/// Tells what changed since the last time.
pub fn note(trace: *Trace, recovery: *const Recovery) void {
    const reading = read(recovery);
    trace.measured(&reading.measures);
    trace.congestionIs(reading.congestion);
}

/// Tells what a connection's recovery is set to, and how it begins.
pub fn begin(trace: *Trace, recovery: *const Recovery) void {
    const packet = recovery.congestion.packet;
    trace.recoverySet(&.{
        .reordering_threshold = Missing.packet_threshold,
        // A round trip and an eighth of one (RFC 9002 §6.1.2).
        .time_threshold = 1.125,
        .timer_granularity = 1,
        .initial_rtt = Milliseconds.of(Rtt.initial.raw()),
        .max_datagram_size = recovery.packetSize(),
        .initial_congestion_window = recovery.congestion.window,
        .minimum_congestion_window = packet * @as(u64, switch (recovery.control) {
            .cubic => 2,
            .bbr => Bbr.least_packets,
        }),
        .loss_reduction_factor = switch (recovery.control) {
            .cubic => Cubic.beta,
            .bbr => @as(f32, Bbr.beta_percent) / 100,
        },
        .persistent_congestion_threshold = 3,
        .congestion_controller = @tagName(recovery.control),
    });
    note(trace, recovery);
}
