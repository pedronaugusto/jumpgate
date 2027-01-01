//! The congestion window and the pace by BBR, version 3 (draft-ietf-ccwg-bbr-07). It measures how fast the path delivers and
//! how long its shortest round trip is, and keeps in flight what the two make: a full line and next to no row before it. The
//! section numbers here are the draft's.
//!
//! What the draft says of TCP means this for QUIC. A packet has a number of its own each time it goes, so an ACK is never
//! in doubt and no sample is left out for that. Sizes are those of QUIC packets, without the headers of UDP and IP. Loss
//! recovery begins with a loss and ends with the ACK of a packet that went after it was found (RFC 9002 §7.3.2). There is no
//! retransmission timeout that takes the window; persistent congestion does (RFC 9002 §7.6).
//!
//! All is reckoned in whole numbers: volumes in bytes and rates in bytes a second, both of 64 bits, and a product of a rate
//! and a time in 128. 100 Gbit/s for ten seconds are 125 * 10^9 bytes.
const std = @import("std");
const time = @import("time.zig");
const Sent = @import("Sent.zig");
const Instant = time.Instant;
const Span = time.Span;

/// No bound: of a volume or a rate.
pub const infinite = std.math.maxInt(u64);

/// The share lost of what was in flight that says a path is overfull, in percent (LossThresh, §2.7).
const loss_percent = 2;
/// How many losses in a round trip end Startup, where they are more than that share too (StartupFullLossCnt).
const startup_losses = 6;
/// What is left of a bound when packets were lost, in percent (Beta).
pub const beta_percent = 70;
/// What is left free for others of the volume the path is known to take, in percent (Headroom).
const headroom_percent = 15;
/// How much slower than the path packets go, in percent, so that no row grows (PacingMarginPercent).
const margin_percent = 1;
/// The packets that may always be in flight (MinPipeCwnd).
pub const least_packets = 4;
/// How long the least round trip is believed (MinRTTFilterLen), and how long it is measured anew (ProbeRTTDuration).
const trip_kept: Span = .literal("10s");
const trip_probe: Span = .literal("200ms");
/// How many round trips without growth say that the path is full, and what growth is, in percent.
const plateau_rounds = 3;
const growth_percent = 125;
/// The round trip the first pace is reckoned with before one was measured.
const nominal_trip: Span = .literal("1ms");
/// The round trips the largest lump of ACKs is remembered for (ExtraAckedFilterLen).
const extra_rounds = 10;
/// A probe for more bandwidth comes after so many round trips at the latest: a window of NewReno's has grown as much then.
const most_probe_rounds = 63;
/// The time until one, to which up to a second is added by chance.
const probe_wait_least: Span = .literal("2s");
/// The most bytes of a send quantum, and the time's worth it is otherwise.
const most_quantum = 64 * 1024;
const quantum_time: Span = .literal("1ms");

/// The nanoseconds of a second.
const second = 1_000_000_000;
/// The nanoseconds of a tick of `Sent.Snapshot`: a u32 of them is four and a half minutes.
const tick = 64;

pub const State = enum {
    /// The rate nearly triples each round trip until the path delivers no more.
    startup,
    /// The row that made is emptied.
    drain,
    /// The four phases in which a connection spends its life (ProbeBW): less than the path takes, as much as it takes, a round
    /// trip that fills it, and more than it took.
    down,
    cruise,
    refill,
    up,
    /// Little is in flight, so that the shortest round trip shows itself (ProbeRTT).
    probe_trip,

    /// What the bandwidth is taken times for the pace, in percent (§5.6.1).
    fn paceGain(state: State) u64 {
        return switch (state) {
            .startup => 277,
            .drain => 50,
            .down => 90,
            .cruise, .refill, .probe_trip => 100,
            .up => 125,
        };
    }

    /// What the bandwidth times the round trip is taken times for the window, in percent.
    fn windowGain(state: State) u64 {
        return switch (state) {
            .startup, .drain, .down, .cruise, .refill => 200,
            .up => 225,
            .probe_trip => 50,
        };
    }

    /// Whether it is one of ProbeBW's.
    fn isSteady(state: State) bool {
        return switch (state) {
            .down, .cruise, .refill, .up => true,
            .startup, .drain, .probe_trip => false,
        };
    }

    /// Whether it sends more on purpose, so that a loss then does not lower the bounds of the short term.
    fn isProbing(state: State) bool {
        return switch (state) {
            .startup, .refill, .up => true,
            .drain, .down, .cruise, .probe_trip => false,
        };
    }
};

/// What the packets say that one ACK names: of the newest of them what was known as it went.
const Heard = struct {
    has_data: bool = false,
    number: u62 = 0,
    acknowledged: u64 = 0,
    delivered_before: u64 = 0,
    lost_before: u64 = 0,
    in_flight: u64 = 0,
    is_limited: bool = false,
    /// How long it took to send what was delivered, and to hear of it.
    sending: Span = time.zero,
    hearing: Span = time.zero,
    /// Whether one of them went after the last loss was found.
    ends_recovery: bool = false,
};

/// The draft's rate sample, of one ACK (RS).
const Sample = struct {
    /// Bytes a second. 0: none.
    rate: u64,
    /// What was delivered since the packet went, and by this ACK alone.
    delivered: u64,
    acknowledged: u64,
    delivered_before: u64,
    /// What was lost since.
    lost: u64,
    /// What was in flight with the packet.
    in_flight: u64,
    is_limited: bool,
};

/// What a loss may have been wrong to change (§5.5.11).
const Undo = struct {
    /// The state it ended.
    state: ?State = null,
    short_rate: u64 = infinite,
    short_volume: u64 = infinite,
    long_volume: u64 = infinite,
};

/// What an ACK is taken with.
pub const Turn = struct {
    now: Instant,
    /// What is in flight after it, without what was lost.
    in_flight: u64,
    /// The round trip it measured.
    trip: ?Span = null,
    /// Whether one more packet would have been more than the window, just before it.
    is_full: bool = false,
};

/// Bytes of a full packet, how many may be in flight, and how many go in a second.
packet: u64,
window: u64,
pace: u64,
/// How many may go at once (§5.6.3).
quantum: u64,
state: State = .startup,

/// What was acknowledged and lost in all, when the last ACK came, and when the packet went that the next sample is reckoned
/// from (§4.1.2).
delivered: u64 = 0,
lost: u64 = 0,
delivered_at: Instant,
first_at: Instant,
/// Until so much is delivered, samples say how fast the program is and not the path. Null: the path is what limits.
limited_until: ?u64 = null,
heard: Heard = .{},

/// A round trip ends with the ACK of a packet that went when so much had been delivered (§5.5.1).
round_end: u64 = 0,
rounds: u64 = 0,
is_round_start: bool = false,
/// Whether the window was full in the last round trip, and in this one.
was_window_full: bool = false,
is_window_full: bool = false,

/// The highest rates of the last cycle and this one, and what is believed of them now.
peaks: [2]u64 = @splat(0),
bandwidth: u64 = 0,
/// The highest rate and volume of the last round trip, which has an end of its own.
latest_rate: u64 = 0,
latest_volume: u64 = 0,
loss_round_end: u64 = 0,
is_loss_round_start: bool = false,
has_loss: bool = false,
loss_events: u32 = 0,
/// Whether a router marked a packet in it.
is_marked: bool = false,

/// The bounds since the last probe, and the volume the path was found to take.
short_rate: u64 = infinite,
short_volume: u64 = infinite,
long_volume: u64 = infinite,

/// The rate that growth is measured by, for how many round trips there was none, whether that is enough, and whether it
/// ever was (§5.3.1.2).
full_rate: u64 = 0,
full_rounds: u8 = 0,
is_full_now: bool = false,
is_full_reached: bool = false,
drain_round: u64 = 0,

/// The least round trip, when it was measured, and whether that is too long ago (§5.3.4.3). Null: none was measured.
trip: ?Span,
trip_at: Instant,
is_trip_old: bool = false,
/// Whether the pace was reckoned with a round trip that was measured.
is_pace_measured: bool,
/// When the probe of the round trip may end: null before little enough is in flight.
probe_until: ?Instant = null,
is_probe_round_done: bool = false,
probe_volume: u64 = infinite,

/// When this cycle of ProbeBW began, how long it waits for its probe, and how many round trips are counted for it.
cycle_at: Instant,
probe_wait: Span = time.zero,
probe_rounds: u64 = 0,
/// Whether ACKs still come of what the probe sent.
is_probe_ending: bool = false,
/// Whether a loss is one of a probe's.
judges_loss: bool = false,
/// How the last probe ended: with too much in flight, or before it came to that.
was_too_high: bool = false,
was_careful: bool = false,
/// How the bound of the long term grows: round trips, bytes acknowledged, and how many of them it takes for a packet.
up_rounds: u6 = 0,
up_acknowledged: u64 = 0,
up_step: u64 = infinite,

/// Since when ACKs are weighed against the bandwidth, what they named, and how much more than that it was at most in each of
/// the last round trips (§5.5.9).
extra_since: Instant,
extra_delivered: u64 = 0,
extras: [extra_rounds]u64 = @splat(0),

/// When the last loss was found, and whether what was sent since is still to be heard of.
recovery: ?Instant = null,
is_recovering: bool = false,
/// The window before a loss or a probe of the round trip.
kept_window: u64 = 0,
undo: Undo = .{},
/// Whether the program began to send again, with nothing in flight.
is_idle_start: bool = false,

/// What chance says for the next wait, and whether that was used. It is drawn as a packet goes.
draw: u32 = 0,
is_draw_used: bool = true,

const Bbr = @This();

/// `trip` is what is known of the path's round trip.
pub fn init(now: Instant, packet: u64, trip: ?Span) Bbr {
    const window = firstWindow(packet);
    return .{
        .packet = packet,
        .window = window,
        .pace = firstPace(window, trip orelse nominal_trip),
        .quantum = 2 * packet,
        .delivered_at = now,
        .first_at = now,
        .trip = trip,
        .trip_at = now,
        .is_pace_measured = trip != null,
        .cycle_at = now,
        .extra_since = now,
    };
}

/// The window a connection starts with, ten packets (RFC 9002 §7.2).
fn firstWindow(packet: u64) u64 {
    return @min(10 * packet, @max(14720, 2 * packet));
}

fn firstPace(window: u64, trip: Span) u64 {
    return @max(1, percentOf(rateOf(window, trip), State.startup.paceGain()));
}

// What it is told.

/// A packet of `size` bytes leaves now, with `in_flight` bytes before it. Returns what is known now, for when its fate is.
/// `random` is for the time of the next probe, so that several connections do not probe at once.
pub fn sent(bbr: *Bbr, now: Instant, size: u32, in_flight: u64, random: std.Random) Sent.Snapshot {
    if (bbr.is_draw_used) {
        bbr.draw = random.int(u32);
        bbr.is_draw_used = false;
    }
    if (in_flight == 0) {
        if (bbr.isLimited()) bbr.startFromIdle(now);
        bbr.first_at = now;
        bbr.delivered_at = now;
    }
    return .{
        .delivered = bbr.delivered,
        .lost = bbr.lost,
        .in_flight = in_flight + size,
        .since_delivered = inTicks(time.between(bbr.delivered_at, now)),
        .since_first = inTicks(time.between(bbr.first_at, now)),
        .is_limited = bbr.isLimited(),
    };
}

/// Nothing waits to be sent though the window has room, with `in_flight` bytes on their way.
pub fn limit(bbr: *Bbr, in_flight: u64) void {
    bbr.limited_until = @max(bbr.delivered + in_flight, 1);
}

/// Whether the program is what limits how fast packets go, or was as the newest of those went that are in flight.
pub fn isLimited(bbr: *const Bbr) bool {
    return bbr.limited_until != null;
}

/// A packet was acknowledged (§4.1.2.3). `update` follows once all are named that one ACK does.
pub fn acknowledged(bbr: *Bbr, now: Instant, packet: *const Sent.Packet, snapshot: *const Sent.Snapshot) void {
    const heard = &bbr.heard;
    bbr.delivered += packet.size;
    bbr.delivered_at = now;
    heard.acknowledged += packet.size;
    if (bbr.isNews(packet.at)) heard.ends_recovery = true;
    const is_newer = switch (packet.at.compare(bbr.first_at)) {
        .gt => true,
        .eq => packet.number > heard.number,
        .lt => false,
    };
    if (heard.has_data and !is_newer) return;
    heard.has_data = true;
    heard.number = packet.number;
    heard.delivered_before = snapshot.delivered;
    heard.lost_before = snapshot.lost;
    heard.in_flight = snapshot.in_flight;
    heard.is_limited = snapshot.is_limited;
    heard.sending = ofTicks(snapshot.since_first);
    heard.hearing = time.between(packet.at, now).saturatingAdd(ofTicks(snapshot.since_delivered));
    bbr.first_at = packet.at;
}

/// A packet that was called lost came after all. What it held was delivered, and nothing is measured by it.
pub fn returned(bbr: *Bbr, now: Instant, size: u64) void {
    bbr.delivered += size;
    bbr.delivered_at = now;
}

/// A packet was lost (§5.5.10.2). Returns whether it went after the last loss was found, so that a recovery begins.
pub fn lose(bbr: *Bbr, now: Instant, packet: *const Sent.Packet, snapshot: *const Sent.Snapshot) bool {
    bbr.lost += packet.size;
    const is_news = bbr.noteLoss(now, packet.at);
    if (!bbr.judges_loss) return is_news;
    const since = bbr.lost - snapshot.lost;
    if (!isTooMuch(since, snapshot.in_flight)) return is_news;
    bbr.holdBack(now, flightAtLoss(packet.size, snapshot.in_flight, since), snapshot.is_limited);
    return is_news;
}

/// A router marked packets, the newest of them one that went `at`. The draft leaves open what follows, but for that a mark is
/// a sign of congestion (§3.7). Here it is as much as losses over the threshold are.
pub fn marked(bbr: *Bbr, now: Instant, at: Instant, snapshot: *const Sent.Snapshot) void {
    _ = bbr.noteLoss(now, at);
    bbr.is_marked = true;
    if (bbr.judges_loss) bbr.holdBack(now, snapshot.in_flight, snapshot.is_limited);
}

/// All the packets of the last loss came after all (§5.5.11.2).
pub fn takeBack(bbr: *Bbr) void {
    bbr.leaveRecovery();
    bbr.has_loss = false;
    bbr.loss_events = 0;
    bbr.resetPlateau(0);
    bbr.short_rate = @max(bbr.short_rate, bbr.undo.short_rate);
    bbr.short_volume = @max(bbr.short_volume, bbr.undo.short_volume);
    bbr.long_volume = @max(bbr.long_volume, bbr.undo.long_volume);
    const ended = bbr.undo.state orelse return;
    bbr.undo.state = null;
    if (ended == bbr.state) return;
    if (ended == .startup) bbr.is_full_reached = false;
    if (bbr.state == .probe_trip) return;
    if (ended == .startup) bbr.state = .startup else bbr.startRefill();
}

/// Nothing came through for so long that the path counts as new (RFC 9002 §7.6): the window falls to the least, and the
/// next round trip is the least one. As after the draft's retransmission timeout (§5.6.4.4), the window is what it was once a
/// packet is acknowledged that goes from here on.
pub fn collapse(bbr: *Bbr, now: Instant) void {
    bbr.keepWindow();
    bbr.is_recovering = true;
    bbr.recovery = now;
    bbr.window = bbr.least();
    bbr.trip = null;
    // The ACK by which it was found neither ends that nor raises the window.
    bbr.heard.ends_recovery = false;
    bbr.heard.acknowledged = 0;
}

/// Packets are of another size from here on. A first window nothing changed yet is reckoned anew.
pub fn resize(bbr: *Bbr, packet: u64) void {
    if (packet == bbr.packet) return;
    const is_first = bbr.window == firstWindow(bbr.packet) and !bbr.is_full_reached;
    bbr.packet = packet;
    bbr.window = if (is_first) firstWindow(packet) else @max(bbr.window, bbr.least());
    bbr.quantum = bbr.quantumNow();
}

/// The bytes that go without waiting for the pace, with so many in flight. The program of a limited sender sends less than the
/// path takes, and its few packets make no row: up to those that may always be in flight, they wait for nothing.
pub fn unpaced(bbr: *const Bbr, in_flight: u64) u64 {
    return if (bbr.isLimited()) bbr.least() -| in_flight else 0;
}

/// Bytes a second the path was found to take, or the pace before anything was found.
pub fn rate(bbr: *const Bbr) u64 {
    return if (bbr.bandwidth > 0) bbr.bandwidth else bbr.pace;
}

/// An ACK is read whole, and what was lost by it is told (§5.2.3).
pub fn update(bbr: *Bbr, turn: Turn) void {
    if (!bbr.heard.has_data) return;
    const sample = bbr.conclude(turn.trip);
    const is_recovery_over = bbr.heard.ends_recovery;
    bbr.heard = .{};
    bbr.is_window_full = bbr.is_window_full or turn.is_full;
    bbr.noteLatest(&sample);
    bbr.noteRound(&sample);
    bbr.notePeak(&sample);
    if (bbr.is_loss_round_start) bbr.lowerBounds();
    bbr.noteExtra(turn.now, sample.acknowledged);
    bbr.checkPlateau(&sample);
    bbr.checkStartup(&sample);
    bbr.checkDrain(&turn);
    bbr.turnCycle(&turn, &sample);
    bbr.noteTrip(&turn);
    bbr.checkTripProbe(&turn);
    if (bbr.is_loss_round_start) bbr.restartLatest(&sample);
    bbr.bandwidth = @min(bbr.peak(), bbr.short_rate);
    if (is_recovery_over) bbr.leaveRecovery();
    bbr.setPace(bbr.state.paceGain());
    bbr.quantum = bbr.quantumNow();
    bbr.setWindow(sample.acknowledged);
}

/// Makes the rate sample of what an ACK named (GenerateRateSample).
fn conclude(bbr: *Bbr, trip: ?Span) Sample {
    const heard = &bbr.heard;
    if (bbr.limited_until) |until| if (bbr.delivered > until) {
        bbr.limited_until = null;
    };
    const interval = time.longer(heard.sending, heard.hearing);
    const volume = bbr.delivered - heard.delivered_before;
    // A time below the least round trip makes the rate too high. The one this very ACK measured may be the least.
    const least_trip = time.shorter(bbr.trip orelse trip orelse time.zero, trip orelse bbr.trip orelse time.zero);
    const is_reliable = interval.compare(time.zero) == .gt and interval.compare(least_trip) != .lt;
    return .{
        .rate = if (is_reliable) rateOf(volume, interval) else 0,
        .delivered = volume,
        .acknowledged = heard.acknowledged,
        .delivered_before = heard.delivered_before,
        .lost = bbr.lost - heard.lost_before,
        .in_flight = heard.in_flight,
        .is_limited = heard.is_limited,
    };
}

// The path's round trips, rate and volume.

/// UpdateRound (§5.5.1).
fn noteRound(bbr: *Bbr, sample: *const Sample) void {
    bbr.is_round_start = sample.delivered_before >= bbr.round_end;
    if (!bbr.is_round_start) return;
    bbr.startRound();
    bbr.rounds += 1;
    bbr.probe_rounds += 1;
    bbr.extras[bbr.extraPlace()] = 0;
    bbr.was_window_full = bbr.is_window_full;
    bbr.is_window_full = false;
}

fn startRound(bbr: *Bbr) void {
    bbr.round_end = bbr.delivered;
}

/// Whether the window was full at any time in the last round trip (C.is_cwnd_limited).
fn isWindowLimited(bbr: *const Bbr) bool {
    return bbr.was_window_full or bbr.is_window_full;
}

/// The highest rate of this cycle and the last (BBR.max_bw).
pub fn peak(bbr: *const Bbr) u64 {
    return @max(bbr.peaks[0], bbr.peaks[1]);
}

/// UpdateMaxBw (§5.5.5). How slow a program is says nothing of the path, and how fast it is does.
fn notePeak(bbr: *Bbr, sample: *const Sample) void {
    if (sample.is_limited and sample.rate < bbr.peak()) return;
    bbr.peaks[1] = @max(bbr.peaks[1], sample.rate);
}

/// A cycle is over: the rates of the one before it are forgotten (§5.5.6). One in which nothing was measured does not count.
fn turnPeaks(bbr: *Bbr) void {
    if (bbr.peaks[1] == 0) return;
    bbr.peaks = .{ bbr.peaks[1], 0 };
}

/// UpdateLatestDeliverySignals (§5.5.10.3).
fn noteLatest(bbr: *Bbr, sample: *const Sample) void {
    bbr.latest_rate = @max(bbr.latest_rate, sample.rate);
    bbr.latest_volume = @max(bbr.latest_volume, sample.delivered);
    bbr.is_loss_round_start = sample.delivered_before >= bbr.loss_round_end;
    if (bbr.is_loss_round_start) bbr.loss_round_end = bbr.delivered;
}

/// AdvanceLatestDeliverySignals.
fn restartLatest(bbr: *Bbr, sample: *const Sample) void {
    bbr.latest_rate = sample.rate;
    bbr.latest_volume = sample.delivered;
    bbr.loss_events = 0;
    bbr.is_marked = false;
}

fn resetSignals(bbr: *Bbr) void {
    bbr.has_loss = false;
    bbr.loss_events = 0;
    bbr.is_marked = false;
    bbr.latest_rate = 0;
    bbr.latest_volume = 0;
}

/// Once a round trip with a loss, the bounds of the short term go down to what was delivered (AdaptLowerBoundsFromCongestion).
fn lowerBounds(bbr: *Bbr) void {
    defer bbr.has_loss = false;
    if (bbr.state.isProbing() or !bbr.has_loss) return;
    if (bbr.short_rate == infinite) bbr.short_rate = bbr.peak();
    if (bbr.short_volume == infinite) bbr.short_volume = bbr.window;
    bbr.short_rate = @max(bbr.latest_rate, percentOf(bbr.short_rate, beta_percent));
    bbr.short_volume = @max(bbr.latest_volume, percentOf(bbr.short_volume, beta_percent));
}

fn resetBounds(bbr: *Bbr) void {
    bbr.short_rate = infinite;
    bbr.short_volume = infinite;
}

/// UpdateACKAggregation (§5.5.9).
fn noteExtra(bbr: *Bbr, now: Instant, bytes: u64) void {
    var expected = volumeOf(bbr.bandwidth, time.between(bbr.extra_since, now));
    if (bbr.extra_delivered <= expected) {
        bbr.extra_delivered = 0;
        bbr.extra_since = now;
        expected = 0;
    }
    bbr.extra_delivered += bytes;
    const more = @min(bbr.extra_delivered - expected, bbr.window);
    const place = bbr.extraPlace();
    bbr.extras[place] = @max(bbr.extras[place], more);
}

/// What ACKs named at most beyond what the bandwidth makes: in this round trip while Startup lasts, and in the last ten after.
fn extra(bbr: *const Bbr) u64 {
    return if (bbr.is_full_reached) std.mem.max(u64, &bbr.extras) else bbr.extras[bbr.extraPlace()];
}

fn extraPlace(bbr: *const Bbr) usize {
    return @intCast(bbr.rounds % extra_rounds); // safe: below ten
}

// Startup and Drain.

/// CheckFullBWReached (§5.3.1.2).
fn checkPlateau(bbr: *Bbr, sample: *const Sample) void {
    if (bbr.is_full_now or !bbr.is_round_start or sample.is_limited) return;
    if (sample.rate >= percentOf(bbr.full_rate, growth_percent)) return bbr.resetPlateau(sample.rate);
    bbr.full_rounds += 1;
    bbr.is_full_now = bbr.full_rounds >= plateau_rounds;
    if (bbr.is_full_now) bbr.is_full_reached = true;
}

/// Growth is measured anew, by `from`.
fn resetPlateau(bbr: *Bbr, from: u64) void {
    bbr.full_rate = from;
    bbr.full_rounds = 0;
    bbr.is_full_now = false;
}

/// CheckStartupDone and CheckStartupHighLoss (§5.3.1.3).
fn checkStartup(bbr: *Bbr, sample: *const Sample) void {
    if (!bbr.is_full_reached and bbr.is_loss_round_start and bbr.is_recovering) {
        const is_heavy = bbr.loss_events >= startup_losses and isTooMuch(sample.lost, sample.in_flight);
        if (is_heavy or bbr.is_marked) {
            bbr.undo.state = .startup;
            bbr.is_full_reached = true;
            bbr.long_volume = @max(bbr.multiple(bbr.bandwidth, 100), bbr.latest_volume);
        }
    }
    if (bbr.state != .startup or !bbr.is_full_reached) return;
    bbr.state = .drain;
    bbr.drain_round = bbr.rounds;
}

/// CheckDrainDone (§5.3.2).
fn checkDrain(bbr: *Bbr, turn: *const Turn) void {
    if (bbr.state != .drain) return;
    const is_drained = turn.in_flight <= bbr.budget(bbr.multiple(bbr.bandwidth, 100));
    if (is_drained or bbr.rounds > bbr.drain_round + 3) bbr.startDown(turn.now);
}

// The cycle of ProbeBW (§5.3.3.9).

fn startDown(bbr: *Bbr, now: Instant) void {
    bbr.resetSignals();
    bbr.up_step = infinite;
    bbr.pickWait();
    bbr.cycle_at = now;
    bbr.is_probe_ending = true;
    bbr.startRound();
    bbr.state = .down;
}

fn startRefill(bbr: *Bbr) void {
    bbr.resetBounds();
    bbr.up_rounds = 0;
    bbr.up_acknowledged = 0;
    bbr.was_careful = false;
    bbr.is_probe_ending = false;
    bbr.startRound();
    bbr.state = .refill;
}

fn startUp(bbr: *Bbr, from: u64) void {
    bbr.startRound();
    bbr.resetPlateau(from);
    bbr.state = .up;
    bbr.steepen();
}

/// UpdateProbeBWCyclePhase.
fn turnCycle(bbr: *Bbr, turn: *const Turn, sample: *const Sample) void {
    if (!bbr.is_full_reached or bbr.adaptVolume(sample)) return;
    switch (bbr.state) {
        .startup, .drain, .probe_trip => {},
        .down => if (bbr.isProbeDue(turn.now)) bbr.startRefill() else if (bbr.hasHeadroom(turn.in_flight)) {
            bbr.state = .cruise;
        },
        .cruise => if (bbr.isProbeDue(turn.now)) bbr.startRefill(),
        .refill => if (bbr.is_round_start) {
            bbr.judges_loss = true;
            bbr.startUp(sample.rate);
        },
        .up => if (bbr.isProbeOver(turn.in_flight, sample.rate)) {
            bbr.was_too_high = false;
            bbr.startDown(turn.now);
        },
    }
}

/// Raises the volume the path is known to take, and ends the last probe once it was heard of (AdaptLongTermModel). Returns
/// whether that began the next.
fn adaptVolume(bbr: *Bbr, sample: *const Sample) bool {
    if (bbr.is_probe_ending and bbr.is_round_start) {
        bbr.judges_loss = false;
        bbr.is_probe_ending = false;
        if (bbr.state.isSteady()) {
            if (!sample.is_limited) bbr.turnPeaks();
            if (bbr.was_careful and !bbr.was_too_high) {
                bbr.startRefill();
                return true;
            }
        }
    }
    if (bbr.long_volume == infinite or isTooMuch(sample.lost, sample.in_flight)) return false;
    bbr.long_volume = @max(bbr.long_volume, sample.in_flight);
    if (bbr.state == .up) bbr.raiseVolume(sample.acknowledged);
    return false;
}

/// ProbeInflightLongtermUpward: slowly at first, and twice as fast each round trip.
fn raiseVolume(bbr: *Bbr, bytes: u64) void {
    if (!bbr.isWindowLimited() or bbr.window < bbr.long_volume) return;
    bbr.up_acknowledged += bytes;
    const steps = bbr.up_acknowledged / bbr.up_step;
    bbr.up_acknowledged -= steps * bbr.up_step;
    bbr.long_volume +|= steps * bbr.packet;
    if (bbr.is_round_start) bbr.steepen();
}

/// RaiseInflightLongtermSlope.
fn steepen(bbr: *Bbr) void {
    const growth = @as(u64, 1) << bbr.up_rounds;
    bbr.up_rounds = @min(bbr.up_rounds + 1, 30);
    bbr.up_step = @max(bbr.window / growth, bbr.packet);
}

/// Decides by chance how long until the next probe (PickProbeWait).
fn pickWait(bbr: *Bbr) void {
    bbr.probe_rounds = bbr.draw & 1;
    const share: i64 = bbr.draw >> 1;
    bbr.probe_wait = probe_wait_least.saturatingAdd(.fromRaw((share * second) >> 31)); // safe: below 2^31 * 10^9
    bbr.is_draw_used = true;
}

/// IsTimeToProbeBW: after the wait, or sooner where a window of NewReno's would have grown back by then.
fn isProbeDue(bbr: *const Bbr, now: Instant) bool {
    if (isAfter(now, bbr.cycle_at.saturatingAdd(bbr.probe_wait))) return true;
    const aim = @min(bbr.multiple(bbr.bandwidth, 100), bbr.window);
    return bbr.probe_rounds >= @min((aim +| (bbr.packet - 1)) / bbr.packet, most_probe_rounds);
}

/// IsTimeToCruise: no row is left, and others find room.
fn hasHeadroom(bbr: *const Bbr, in_flight: u64) bool {
    return in_flight <= bbr.withHeadroom() and in_flight <= bbr.budget(bbr.multiple(bbr.peak(), 100));
}

/// IsTimeToGoDown.
fn isProbeOver(bbr: *Bbr, in_flight: u64, measured: u64) bool {
    // The last one went too high here.
    if (bbr.was_too_high and in_flight >= bbr.long_volume) {
        bbr.was_careful = true;
        return true;
    }
    // The bound is what holds the rate down, and it is being raised.
    if (bbr.isWindowLimited() and bbr.window >= bbr.long_volume) {
        bbr.resetPlateau(measured);
        return false;
    }
    return bbr.is_full_now;
}

// Loss.

/// Whether a packet went after the last loss was found.
fn isNews(bbr: *const Bbr, at: Instant) bool {
    return !time.isDue(at, bbr.recovery orelse return true);
}

/// A packet that went `at` was lost or marked. Returns whether that begins a recovery. What the draft saves at the first loss
/// of a round trip is saved here at the beginning of a recovery alone: a probe that ends with a loss begins a round trip of its
/// own, and the next packet lost with the first would forget what there is to take back.
fn noteLoss(bbr: *Bbr, now: Instant, at: Instant) bool {
    const is_news = bbr.isNews(at);
    if (is_news) bbr.enterRecovery(now);
    if (!bbr.has_loss) bbr.loss_round_end = bbr.delivered;
    bbr.has_loss = true;
    bbr.loss_events +|= 1;
    return is_news;
}

fn enterRecovery(bbr: *Bbr, now: Instant) void {
    bbr.leaveRecovery();
    bbr.heard.ends_recovery = false;
    bbr.keepWindow();
    bbr.undo = .{ .short_rate = bbr.short_rate, .short_volume = bbr.short_volume, .long_volume = bbr.long_volume };
    bbr.is_recovering = true;
    bbr.recovery = now;
}

/// What was lost is repaired, or was not lost: the window is what it was.
fn leaveRecovery(bbr: *Bbr) void {
    if (!bbr.is_recovering) return;
    bbr.is_recovering = false;
    bbr.restoreWindow();
}

/// SaveCwnd (§5.6.4.4).
fn keepWindow(bbr: *Bbr) void {
    const is_known = !bbr.is_recovering and bbr.state != .probe_trip;
    bbr.kept_window = if (is_known) bbr.window else @max(bbr.kept_window, bbr.window);
}

fn restoreWindow(bbr: *Bbr) void {
    bbr.window = @max(bbr.window, bbr.kept_window);
}

/// More was in flight than the path takes (HandleInflightTooHigh). `in_flight` is what it did take, unless the program was what
/// limited it.
fn holdBack(bbr: *Bbr, now: Instant, in_flight: u64, is_limited: bool) void {
    bbr.was_too_high = true;
    bbr.judges_loss = false;
    if (!is_limited) {
        const aim = @min(bbr.multiple(bbr.bandwidth, 100), bbr.window);
        bbr.long_volume = @max(in_flight, percentOf(aim, beta_percent));
    }
    if (bbr.state != .up) return;
    bbr.undo.state = .up;
    bbr.startDown(now);
}

/// IsInflightTooHigh.
fn isTooMuch(bytes: u64, in_flight: u64) bool {
    return bytes > percentOf(in_flight, loss_percent);
}

/// What was in flight as the losses came to the threshold, somewhere in the last packet lost (InflightAtLoss). `in_flight` and
/// `all_lost` are with it.
fn flightAtLoss(size: u64, in_flight: u64, all_lost: u64) u64 {
    const flight_before = in_flight - size;
    const lost_before = all_lost - size;
    const prefix = (loss_percent *| flight_before -| 100 *| lost_before) / (100 - loss_percent);
    return flight_before + @min(prefix, size);
}

// The probe of the round trip (§5.3.4.3).

/// UpdateMinRTT.
fn noteTrip(bbr: *Bbr, turn: *const Turn) void {
    bbr.is_trip_old = isAfter(turn.now, bbr.trip_at.saturatingAdd(trip_kept));
    if (bbr.is_trip_old) bbr.probe_volume = bbr.multiple(bbr.bandwidth, State.probe_trip.windowGain());
    const measured = turn.trip orelse return;
    if (!bbr.is_pace_measured) {
        bbr.is_pace_measured = true;
        bbr.pace = firstPace(firstWindow(bbr.packet), measured);
    }
    if (bbr.trip) |known| if (measured.compare(known) != .lt and !bbr.is_trip_old) return;
    bbr.trip = measured;
    bbr.trip_at = turn.now;
}

/// CheckProbeRTT. Who sent nothing for a while has emptied the row by that, and is not held up by a probe.
fn checkTripProbe(bbr: *Bbr, turn: *const Turn) void {
    if (bbr.state != .probe_trip and bbr.is_trip_old and !bbr.is_idle_start) {
        bbr.keepWindow();
        bbr.state = .probe_trip;
        bbr.probe_until = null;
        bbr.is_probe_ending = true;
        bbr.startRound();
    }
    if (bbr.state == .probe_trip) bbr.probeTrip(turn);
    bbr.is_idle_start = false;
}

/// HandleProbeRTT.
fn probeTrip(bbr: *Bbr, turn: *const Turn) void {
    // What is measured with so little in flight says nothing of the bandwidth.
    bbr.limit(turn.in_flight);
    if (bbr.probe_until == null) {
        if (turn.in_flight > bbr.probeWindow()) return;
        bbr.probe_until = turn.now.saturatingAdd(trip_probe);
        bbr.is_probe_round_done = false;
        bbr.startRound();
        return;
    }
    if (bbr.is_round_start) bbr.is_probe_round_done = true;
    if (bbr.is_probe_round_done) bbr.endTripProbe(turn.now);
}

/// CheckProbeRTTDone and ExitProbeRTT.
fn endTripProbe(bbr: *Bbr, now: Instant) void {
    if (!isAfter(now, bbr.probe_until orelse return)) return;
    bbr.trip_at = now;
    bbr.restoreWindow();
    bbr.resetBounds();
    if (!bbr.is_full_reached) {
        bbr.state = .startup;
        return;
    }
    bbr.startDown(now);
    bbr.state = .cruise;
}

/// HandleRestartFromIdle (§5.4.1).
fn startFromIdle(bbr: *Bbr, now: Instant) void {
    bbr.is_idle_start = true;
    bbr.extra_since = now;
    switch (bbr.state) {
        .down, .cruise, .refill, .up => bbr.setPace(100),
        .probe_trip => bbr.endTripProbe(now),
        .startup, .drain => {},
    }
}

// The pace and the window (§5.6).

/// The pace is the bandwidth times `gain`, in percent, less the margin. Until the path was full once it only rises.
fn setPace(bbr: *Bbr, gain: u64) void {
    if (bbr.bandwidth == 0) return;
    const wanted = percentOf(percentOf(bbr.bandwidth, gain), 100 - margin_percent);
    if (bbr.is_full_reached or wanted > bbr.pace) bbr.pace = @max(1, wanted);
}

fn quantumNow(bbr: *const Bbr) u64 {
    return @max(@min(volumeOf(bbr.pace, quantum_time), most_quantum), 2 * bbr.packet);
}

/// The window never falls below it (§5.6.4.3).
fn least(bbr: *const Bbr) u64 {
    return least_packets * bbr.packet;
}

/// What `bandwidth` has in flight in the least round trip, times `gain` in percent (BDPMultiple).
fn multiple(bbr: *const Bbr, bandwidth: u64, gain: u64) u64 {
    return percentOf(volumeOf(bandwidth, bbr.trip orelse return firstWindow(bbr.packet)), gain);
}

/// A volume with what it takes to send in lumps (QuantizationBudget).
fn budget(bbr: *const Bbr, volume: u64) u64 {
    const enough = @max(volume, bbr.quantum, bbr.least());
    return if (bbr.state == .up) enough +| 2 * bbr.packet else enough;
}

/// The volume the path is known to take, less some for others (InflightWithHeadroom).
fn withHeadroom(bbr: *const Bbr) u64 {
    if (bbr.long_volume == infinite) return infinite;
    const free = @max(bbr.packet, percentOf(bbr.long_volume, headroom_percent));
    return @max(bbr.long_volume -| free, bbr.least());
}

fn probeWindow(bbr: *const Bbr) u64 {
    const half = bbr.multiple(bbr.bandwidth, State.probe_trip.windowGain());
    return @max(@min(half, bbr.probe_volume), bbr.least());
}

/// SetCwnd (§5.6.4.6), and the bounds of the model (§5.6.4.7). The window grows by no more than was acknowledged.
fn setWindow(bbr: *Bbr, bytes: u64) void {
    const most = bbr.budget(bbr.multiple(bbr.bandwidth, bbr.state.windowGain()) +| bbr.extra());
    const grown = bbr.window +| bytes;
    if (bbr.is_full_reached) {
        bbr.window = @min(grown, most);
    } else if (bbr.window < most or bbr.delivered < firstWindow(bbr.packet)) {
        bbr.window = grown;
    }
    bbr.window = @max(bbr.window, bbr.least());
    if (bbr.state == .probe_trip) bbr.window = @min(bbr.window, bbr.probeWindow());
    // The draft's table bounds Drain by the long term too, its pseudocode does not. It is bounded here.
    const long = switch (bbr.state) {
        .startup => infinite,
        .drain, .down, .refill, .up => bbr.long_volume,
        .cruise, .probe_trip => bbr.withHeadroom(),
    };
    bbr.window = @min(bbr.window, @max(@min(long, bbr.short_volume), bbr.least()));
}

// Reckoning. What does not fit is cut to the largest number: no bound is lost by that, and no path reaches it.

/// Whether `now` is later than `at`.
fn isAfter(now: Instant, at: Instant) bool {
    return at.compare(now) == .lt;
}

fn inNanoseconds(span: Span) u64 {
    return @intCast(@max(span.raw(), 0)); // safe: not negative
}

/// The bytes a rate makes in `span`.
fn volumeOf(bytes_a_second: u64, span: Span) u64 {
    return std.math.lossyCast(u64, @as(u128, bytes_a_second) * inNanoseconds(span) / second);
}

/// The bytes a second that `bytes` in `span` are.
fn rateOf(bytes: u64, span: Span) u64 {
    return std.math.lossyCast(u64, @as(u128, bytes) * second / @max(inNanoseconds(span), 1));
}

fn percentOf(amount: u64, percent: u64) u64 {
    return std.math.lossyCast(u64, @as(u128, amount) * percent / 100);
}

fn inTicks(span: Span) u32 {
    return std.math.lossyCast(u32, inNanoseconds(span) / tick);
}

fn ofTicks(ticks: u32) Span {
    return .fromRaw(@as(i64, ticks) * tick);
}
