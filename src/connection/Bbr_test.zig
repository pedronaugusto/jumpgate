//! BBR (draft-ietf-ccwg-bbr-07) on a simulated line that repeats exactly, alone and between two whole connections. The
//! cases the draft lists in its appendix A are named where a test is one of them.
const std = @import("std");
const expect = @import("shakedown").expect;
const time = @import("time.zig");
const Bbr = @import("Bbr.zig");
const Recovery = @import("Recovery.zig");
const Sent = @import("Sent.zig");
const Pair = @import("../testing/Pair.zig");
const Instant = time.Instant;
const Span = time.Span;

const gpa = std.testing.allocator;
/// The bytes of a full packet.
const full = 1200;
const start: Instant = Instant.epoch.saturatingAdd(.literal("1h"));

fn after(milliseconds: i64) Instant {
    return start.saturatingAdd(Span.literal("1ms").saturatingMul(milliseconds));
}

fn later(a: Instant, b: Instant) Instant {
    return if (a.compare(b) == .lt) b else a;
}

/// How long so many bytes take.
fn spanOf(bytes: u64, rate: u64) Span {
    return .fromRaw(@intCast(bytes * 1_000_000_000 / rate)); // safe: a few packets, in nanoseconds
}

/// A packet on the line. `back`: when its ACK comes. Null: it was dropped, which is `known` by then at the latest, as a probe
/// would tell it.
const Flight = struct { packet: Sent.Packet, snapshot: Sent.Snapshot, back: ?Instant, known: Instant };

/// One sender.
const Flow = struct {
    bbr: Bbr = .init(start, full, null),
    flights: std.Deque(Flight) = .empty,
    next: u62 = 0,
    size: u32 = full,
    in_flight: u64 = 0,
    /// When its program has the next packet, null for never, and how long after that the one after it. Null: it has all.
    wants: ?Instant = start,
    every: ?Span = null,
    /// When the pace allows the next packet.
    ready: Instant = start,
    /// The longest time one of the program's packets waited.
    late: Span = time.zero,

    fn deinit(flow: *Flow) void {
        flow.flights.deinit(gpa);
    }

    /// The place of the first packet whose ACK comes. The line keeps their order.
    fn nextBack(flow: *const Flow) ?usize {
        for (0..flow.flights.len) |index| {
            const flight = flow.flights.atPtr(index);
            if (flight.packet.fate == .flying and flight.back != null) return index;
        }
        return null;
    }

    fn lose(flow: *Flow, now: Instant, flight: *Flight) void {
        flight.packet.fate = .lost;
        flow.in_flight -= flight.packet.size;
        _ = flow.bbr.lose(now, &flight.packet, &flight.snapshot);
    }

    fn settle(flow: *Flow) void {
        while (flow.flights.len > 0 and flow.flights.atPtr(0).packet.fate != .flying) _ = flow.flights.popFront();
    }

    /// Says so where the window has room and the program nothing to send.
    fn limit(flow: *Flow, now: Instant) void {
        if (!time.isPast(flow.wants, now) and flow.in_flight < flow.bbr.window) flow.bbr.limit(flow.in_flight);
    }
};

/// A line of one rate for all flows, with a row before it that holds so long a time's worth.
const Line = struct {
    flows: []Flow,
    /// Bytes a second.
    rate: u64 = 1_250_000,
    trip: Span = .literal("40ms"),
    row: Span = .literal("160ms"),
    now: Instant = start,
    free_at: Instant = start,
    generator: std.Random.DefaultPrng = .init(1),

    const Event = enum { ack, loss, departure };

    fn momentOf(line: *const Line, flow: *const Flow, event: Event) ?Instant {
        switch (event) {
            .ack => return flow.flights.atPtr(flow.nextBack() orelse return null).back,
            .loss => {
                if (flow.flights.len == 0) return null;
                const oldest = flow.flights.atPtr(0);
                return if (oldest.back == null) oldest.known else null;
            },
            .departure => {
                const wanted = flow.wants orelse return null;
                if (flow.in_flight + flow.size > flow.bbr.window) return null;
                const is_free = flow.size <= flow.bbr.unpaced(flow.in_flight);
                return later(line.now, if (is_free) wanted else later(wanted, flow.ready));
            },
        }
    }

    /// Goes on to the next thing that happens.
    fn step(line: *Line) !void {
        var first: ?Instant = null;
        var chosen: struct { usize, Event } = .{ 0, .ack };
        for (line.flows, 0..) |*flow, index| for (std.enums.values(Event)) |event| {
            const moment = line.momentOf(flow, event) orelse continue;
            if (first) |before| if (moment.compare(before) != .lt) continue;
            first = moment;
            chosen = .{ index, event };
        };
        line.now = later(line.now, first orelse return error.NothingHappens);
        const flow = &line.flows[chosen[0]];
        switch (chosen[1]) {
            .ack => line.acknowledge(flow),
            .loss => {
                flow.lose(line.now, flow.flights.atPtr(0));
                flow.settle();
            },
            .departure => try line.depart(flow),
        }
        flow.limit(line.now);
    }

    fn depart(line: *Line, flow: *Flow) !void {
        const now = line.now;
        try flow.flights.ensureUnusedCapacity(gpa, 1);
        const snapshot = flow.bbr.sent(now, flow.size, flow.in_flight, line.generator.random());
        const begins = later(line.free_at, now);
        const is_dropped = time.between(now, begins).compare(line.row) == .gt;
        if (!is_dropped) line.free_at = begins.saturatingAdd(spanOf(flow.size, line.rate));
        flow.flights.pushBackAssumeCapacity(.{
            .packet = .{ .number = flow.next, .at = now, .size = flow.size, .eliciting = true },
            .snapshot = snapshot,
            .back = if (is_dropped) null else line.free_at.saturatingAdd(line.trip),
            .known = begins.saturatingAdd(line.trip.saturatingMul(3)),
        });
        flow.next += 1;
        flow.in_flight += flow.size;
        flow.ready = later(flow.ready, now).saturatingAdd(spanOf(flow.size, flow.bbr.pace));
        const every = flow.every orelse return;
        const wanted = flow.wants orelse return;
        flow.late = time.longer(flow.late, time.between(wanted, now));
        flow.wants = wanted.saturatingAdd(every);
    }

    fn acknowledge(line: *Line, flow: *Flow) void {
        const place = flow.nextBack() orelse return;
        const flight = flow.flights.atPtr(place);
        const is_full = flow.in_flight + flow.size > flow.bbr.window;
        flight.packet.fate = .acknowledged;
        flow.in_flight -= flight.packet.size;
        flow.bbr.acknowledged(line.now, &flight.packet, &flight.snapshot);
        for (0..place) |index| {
            const earlier = flow.flights.atPtr(index);
            if (earlier.packet.fate == .flying and earlier.packet.number + 3 <= flight.packet.number) flow.lose(line.now, earlier);
        }
        flow.bbr.update(.{
            .now = line.now,
            .in_flight = flow.in_flight,
            .trip = time.between(flight.packet.at, line.now),
            .is_full = is_full,
        });
        flow.settle();
    }

    fn run(line: *Line, span: Span) !void {
        const until = line.now.saturatingAdd(span);
        while (line.now.compare(until) == .lt) try line.step();
    }

    /// Runs until the first flow is in `state`, or is no more.
    fn runWhile(line: *Line, state: Bbr.State, is_in: bool, most: Span) !void {
        const until = line.now.saturatingAdd(most);
        while ((line.flows[0].bbr.state == state) == is_in) {
            if (line.now.compare(until) != .lt) return error.NeverCame;
            try line.step();
        }
    }
};

test "Startup ends within three round trips without growth, and the bandwidth and the round trip are found (A.1)" {
    var flows = [_]Flow{.{}};
    defer flows[0].deinit();
    var line: Line = .{ .flows = &flows };
    const bbr = &flows[0].bbr;
    try line.runWhile(.startup, true, .literal("1s"));
    // Ten packets double to the line's 42 in three round trips, one later the samples show it, and three are without growth.
    try std.testing.expect(bbr.rounds <= 12);
    try expect.equal(@as(u8, 3), bbr.full_rounds);
    try line.run(.literal("4s"));
    // The draft's own margin is two of a hundred.
    try std.testing.expect(bbr.peak() >= 1_225_000 and bbr.peak() <= 1_275_000);
    // The line's 40 ms and the packet itself.
    const trip = bbr.trip.?;
    try std.testing.expect(trip.compare(.literal("40ms")) == .gt and trip.compare(.literal("42ms")) == .lt);
    try expect.equal(@as(u64, 0), bbr.lost);
}

/// What may follow a state, where nothing is lost. One ACK may end Drain and find the row empty.
fn mayFollow(before: Bbr.State, state: Bbr.State) bool {
    if (state == .probe_trip) return true;
    return switch (before) {
        .startup => state == .drain,
        .drain => state == .down or state == .cruise,
        .down => state == .cruise or state == .refill,
        .cruise => state == .refill,
        .refill => state == .up,
        .up => state == .down,
        .probe_trip => state == .cruise,
    };
}

test "the states follow each other as the draft draws them, each with its pace, and a probe comes after two to three seconds" {
    var flows = [_]Flow{.{}};
    defer flows[0].deinit();
    var line: Line = .{ .flows = &flows };
    const bbr = &flows[0].bbr;
    var seen: std.EnumSet(Bbr.State) = .initOne(.startup);
    while (line.now.compare(after(20_000)) == .lt) {
        const before = bbr.state;
        try line.step();
        const gain: u64 = switch (bbr.state) {
            .startup => continue,
            .drain => 50,
            .down => 90,
            .cruise, .refill, .probe_trip => 100,
            .up => 125,
        };
        // One of a hundred slower than that, so that no row grows.
        try expect.equal(bbr.bandwidth * gain / 100 * 99 / 100, bbr.pace);
        if (bbr.state == before) continue;
        try std.testing.expect(mayFollow(before, bbr.state));
        seen.insert(bbr.state);
        if (bbr.state != .refill) continue;
        // The wait is two to three seconds, or as many round trips as packets fill the path: here 43 of 41 ms.
        const waited = time.between(bbr.cycle_at, line.now);
        try std.testing.expect(waited.compare(.literal("1500ms")) == .gt and waited.compare(.literal("3100ms")) == .lt);
    }
    try expect.equal(std.enums.values(Bbr.State).len, seen.count());
}

test "the round trip is measured anew after ten seconds, in a little over 200 ms with half of what the path holds (A.10)" {
    var flows = [_]Flow{.{}};
    defer flows[0].deinit();
    var line: Line = .{ .flows = &flows };
    const bbr = &flows[0].bbr;
    try line.runWhile(.probe_trip, false, .literal("11s"));
    const began = line.now;
    try std.testing.expect(time.between(start, began).compare(.literal("10s")) == .gt);
    while (bbr.state == .probe_trip) {
        if (time.between(began, line.now).compare(.literal("1s")) == .gt) return error.NeverEnded;
        // The path holds 51,200 bytes.
        if (bbr.probe_until != null) try std.testing.expect(flows[0].in_flight <= 26_000);
        try line.step();
    }
    // Two round trips' worth is brought down to a half, and a round trip may be under way as the 200 ms end.
    const lasted = time.between(began, line.now);
    try std.testing.expect(lasted.compare(.literal("200ms")) == .gt and lasted.compare(.literal("400ms")) == .lt);
    try expect.equal(.cruise, bbr.state);
    // The window is what it was.
    try std.testing.expect(bbr.window > 51_200);
}

test "ten times the bandwidth is found in two cycles, and the loss of it too (A.15, A.16)" {
    var flows = [_]Flow{.{}};
    defer flows[0].deinit();
    var line: Line = .{ .flows = &flows };
    const bbr = &flows[0].bbr;
    try line.run(.literal("3s"));
    line.rate = 12_500_000;
    // A wait of three seconds at most, and a round trip or two for each quarter more.
    try line.run(.literal("6s"));
    try std.testing.expect(bbr.peak() >= 11_250_000 and bbr.peak() <= 12_750_000);
    line.rate = 1_250_000;
    // The highest rate is that of the last two cycles. Each has three seconds and its probe, and one of the round trip may come
    // between.
    try line.run(.literal("15s"));
    try std.testing.expect(bbr.peak() >= 1_125_000 and bbr.peak() <= 1_375_000);
}

test "on a line with a short row next to nothing is lost, and the line stays busy (A.2, A.21)" {
    var flows = [_]Flow{.{}};
    defer flows[0].deinit();
    var line: Line = .{ .flows = &flows, .row = .literal("10ms") };
    const bbr = &flows[0].bbr;
    try line.runWhile(.startup, true, .literal("1s"));
    try line.run(.literal("20s"));
    try std.testing.expect(bbr.long_volume != Bbr.infinite);
    // Two of a hundred lost end a probe, and between probes nothing is.
    try std.testing.expect(bbr.lost > 0 and bbr.lost * 50 <= bbr.delivered);
    // Of the 25 million bytes the line carries: 85 of a hundred is what is left with the headroom.
    try std.testing.expect(bbr.delivered >= 20_000_000);
}

test "a path that holds less than a packet is given four, and is busy (A.14)" {
    var flows = [_]Flow{.{}};
    defer flows[0].deinit();
    var line: Line = .{ .flows = &flows, .rate = 100_000, .trip = .literal("1ms"), .row = .literal("1s") };
    const bbr = &flows[0].bbr;
    while (line.now.compare(after(12_000)) == .lt) {
        try line.step();
        try std.testing.expect(bbr.window >= 4 * full);
    }
    try std.testing.expect(bbr.delivered >= 1_080_000);
}

test "two flows share a line, though one came three seconds later" {
    var flows = [_]Flow{ .{}, .{ .wants = after(3000) } };
    defer for (&flows) |*flow| flow.deinit();
    var line: Line = .{ .flows = &flows };
    try line.run(.literal("30s"));
    const before = [_]u64{ flows[0].bbr.delivered, flows[1].bbr.delivered };
    try line.run(.literal("30s"));
    const first = flows[0].bbr.delivered - before[0];
    const second = flows[1].bbr.delivered - before[1];
    errdefer std.debug.print("{d} and {d} bytes\n", .{ first, second });
    // Of 37.5 million bytes. A probe sends a quarter more, so the smaller share grows by up to that each cycle. The draft
    // names no margin for it: what is asked is two fifths of a fair share.
    try std.testing.expect(@min(first, second) >= 7_500_000);
    try std.testing.expect(first + second >= 33_750_000);
}

test "after a pause packets go at the pace the path was found to take, and no probe of the round trip holds them up (A.11)" {
    var flows = [_]Flow{.{}};
    defer flows[0].deinit();
    var line: Line = .{ .flows = &flows };
    const flow = &flows[0];
    const bbr = &flow.bbr;
    try line.run(.literal("3s"));
    flow.wants = null;
    while (flow.in_flight > 0) try line.step();
    line.now = line.now.saturatingAdd(.literal("11s"));
    const bandwidth = bbr.bandwidth;
    try std.testing.expect(bandwidth >= 1_125_000);
    flow.wants = line.now;
    try line.step();
    try expect.equal(@as(u64, full), flow.in_flight);
    try expect.equal(bandwidth * 99 / 100, bbr.pace);
    // The row was empty for as long, so that the round trip measured now is a new one's least.
    const until = line.now.saturatingAdd(.literal("9s"));
    while (line.now.compare(until) == .lt) {
        try line.step();
        try std.testing.expect(bbr.state != .probe_trip);
    }
    try std.testing.expect(bbr.peak() >= 1_225_000);
}

test "a game's small packets wait for nothing, not while the round trip is probed either, and end no Startup (A.7, A.20)" {
    var flows = [_]Flow{.{ .size = 200, .every = .literal("16ms") }};
    defer flows[0].deinit();
    var line: Line = .{ .flows = &flows };
    const bbr = &flows[0].bbr;
    var probes: usize = 0;
    while (line.now.compare(after(25_000)) == .lt) {
        const before = bbr.state;
        try line.step();
        if (bbr.state == .probe_trip and before != .probe_trip) probes += 1;
    }
    try expect.equal(@as(usize, 2), probes);
    try expect.equal(time.zero, flows[0].late);
    try expect.equal(.startup, bbr.state);
    try std.testing.expect(!bbr.is_full_reached);
}

test "a steady sender with more in flight than four packets waits while the round trip is probed, and no longer" {
    // Half the line's rate, and twenty packets in flight.
    var flows = [_]Flow{.{ .every = .literal("2ms") }};
    defer flows[0].deinit();
    var line: Line = .{ .flows = &flows };
    try line.run(.literal("9500ms"));
    flows[0].late = time.zero;
    try line.run(.literal("2s"));
    // The 200 ms, the round trip under way then, and the time until few enough are in flight.
    const late = flows[0].late;
    try std.testing.expect(late.compare(time.zero) == .gt and late.compare(.literal("300ms")) == .lt);
}

// One rule at a time.

/// What goes `at`, as a packet of its number.
fn packetOf(number: u62, at: Instant) Sent.Packet {
    return .{ .number = number, .at = at, .size = full, .eliciting = true };
}

/// A snapshot with so many bytes in flight.
fn withFlight(bytes: u64) Sent.Snapshot {
    var snapshot: Sent.Snapshot = .none;
    snapshot.in_flight = bytes;
    return snapshot;
}

/// One that found its path to take 1,000,000 bytes a second in 40 ms, and has a window of 100,000.
fn knowing(state: Bbr.State) Bbr {
    var bbr: Bbr = .init(start, full, .literal("40ms"));
    bbr.state = state;
    bbr.window = 100_000;
    bbr.peaks = .{ 1_000_000, 0 };
    bbr.bandwidth = 1_000_000;
    bbr.is_full_reached = true;
    bbr.probe_wait = .literal("10s");
    bbr.judges_loss = state == .up;
    return bbr;
}

test "a probe goes on with two of a hundred lost, and ends with more, by what was in flight then (A.21)" {
    for ([_]bool{ false, true }) |is_limited| {
        var bbr = knowing(.up);
        var snapshot = withFlight(100 * full);
        snapshot.is_limited = is_limited;
        try std.testing.expect(bbr.lose(after(100), &packetOf(0, after(50)), &snapshot));
        try std.testing.expect(!bbr.lose(after(100), &packetOf(1, after(51)), &snapshot));
        try expect.equal(.up, bbr.state);
        try std.testing.expect(!bbr.lose(after(100), &packetOf(2, after(52)), &snapshot));
        try expect.equal(.down, bbr.state);
        // The two before were the whole two of a hundred: the last packet is what was too much. Where the program was the limit,
        // that says nothing of the path (A.6).
        try expect.equal(if (is_limited) Bbr.infinite else @as(u64, 99 * full), bbr.long_volume);
        // All of them came after all (A.18).
        bbr.takeBack();
        try expect.equal(.refill, bbr.state);
        try expect.equal(Bbr.infinite, bbr.long_volume);
        try expect.equal(@as(u64, 100_000), bbr.window);
    }
}

test "a loss while the path is used as it is lowers the bounds of the short term to 70 of a hundred, and a probe none" {
    for ([_]Bbr.State{ .cruise, .refill }, [_]bool{ true, false }) |state, is_lowered| {
        var bbr = knowing(state);
        _ = bbr.lose(after(130), &packetOf(0, after(50)), &.none);
        bbr.acknowledged(after(140), &packetOf(1, after(100)), &.none);
        bbr.update(.{ .now = after(140), .in_flight = 50_000 });
        try expect.equal(if (is_lowered) @as(u64, 700_000) else Bbr.infinite, bbr.short_rate);
        try expect.equal(if (is_lowered) @as(u64, 70_000) else Bbr.infinite, bbr.short_volume);
        try expect.equal(@as(u64, if (is_lowered) 700_000 else 1_000_000), bbr.bandwidth);
        bbr.takeBack();
        try expect.equal(Bbr.infinite, bbr.short_rate);
        try expect.equal(Bbr.infinite, bbr.short_volume);
    }
}

test "six losses in a round trip that are more than two of a hundred end Startup, and fewer or a smaller share do not" {
    const Case = struct { many: usize, in_flight: u64, is_over: bool };
    for ([_]Case{
        .{ .many = 6, .in_flight = 120_000, .is_over = true },
        .{ .many = 5, .in_flight = 120_000, .is_over = false },
        .{ .many = 6, .in_flight = 400_000, .is_over = false },
    }) |case| {
        var bbr: Bbr = .init(start, full, null);
        const snapshot = withFlight(case.in_flight);
        for (0..case.many) |number| _ = bbr.lose(after(130), &packetOf(@intCast(number), after(50)), &snapshot); // safe: below 6
        bbr.acknowledged(after(140), &packetOf(10, after(100)), &snapshot);
        bbr.update(.{ .now = after(140), .in_flight = 50_000, .trip = .literal("40ms") });
        try expect.equal(case.is_over, bbr.is_full_reached);
        try expect.equal(case.is_over, bbr.state != .startup);
        // They came after all: it goes on (A.18).
        bbr.takeBack();
        try expect.equal(.startup, bbr.state);
        try std.testing.expect(!bbr.is_full_reached);
    }
}

test "a mark ends a probe and Startup, and lowers the bounds of the short term" {
    const snapshot = withFlight(90_000);
    var probing = knowing(.up);
    probing.marked(after(100), after(50), &snapshot);
    try expect.equal(.down, probing.state);
    try expect.equal(@as(u64, 90_000), probing.long_volume);

    for ([_]Bbr.State{ .startup, .cruise }) |state| {
        var bbr = knowing(state);
        bbr.is_full_reached = state != .startup;
        bbr.marked(after(130), after(50), &snapshot);
        bbr.acknowledged(after(140), &packetOf(1, after(100)), &snapshot);
        bbr.update(.{ .now = after(140), .in_flight = 50_000 });
        try std.testing.expect(bbr.is_full_reached and bbr.state != .startup);
        if (state == .cruise) try expect.equal(@as(u64, 700_000), bbr.bandwidth);
    }
}

test "persistent congestion leaves four packets until one is acknowledged that went after it (A.19)" {
    var bbr: Bbr = .init(start, full, .literal("40ms"));
    bbr.window = 100_000;
    bbr.collapse(after(1000));
    try expect.equal(@as(u64, 4 * full), bbr.window);
    try std.testing.expect(bbr.trip == null);
    // One from before says that the path lives, and no more.
    bbr.acknowledged(after(1040), &packetOf(0, after(900)), &.none);
    bbr.update(.{ .now = after(1040), .in_flight = 0, .trip = .literal("140ms") });
    try expect.equal(@as(u64, 5 * full), bbr.window);
    try expect.equal(@as(Span, .literal("140ms")), bbr.trip.?);
    bbr.acknowledged(after(1190), &packetOf(1, after(1050)), &.none);
    bbr.update(.{ .now = after(1190), .in_flight = 0, .trip = .literal("140ms") });
    try std.testing.expect(bbr.window >= 100_000);
}

test "how slow a program is says nothing of the path, and how fast it is does" {
    const Case = struct { is_limited: bool, delivered: u64, peak: u64 };
    for ([_]Case{
        // 1,200 bytes in 40 ms, and 80,000.
        .{ .is_limited = true, .delivered = 0, .peak = 0 },
        .{ .is_limited = false, .delivered = 0, .peak = 30_000 },
        .{ .is_limited = true, .delivered = 78_800, .peak = 2_000_000 },
    }) |case| {
        var bbr = knowing(.cruise);
        bbr.delivered = case.delivered;
        var snapshot: Sent.Snapshot = .none;
        snapshot.is_limited = case.is_limited;
        bbr.acknowledged(after(140), &packetOf(0, after(100)), &snapshot);
        bbr.update(.{ .now = after(140), .in_flight = 50_000 });
        try expect.equal(case.peak, bbr.peaks[1]);
    }
}

test "a rate over less than the least round trip is none" {
    var bbr = knowing(.cruise);
    bbr.acknowledged(after(130), &packetOf(0, after(100)), &.none);
    bbr.update(.{ .now = after(130), .in_flight = 50_000 });
    try expect.equal(@as(u64, 0), bbr.peaks[1]);
}

test "100 Gbit/s over ten seconds are reckoned to the byte, and the largest numbers end in no overflow" {
    const volume: u64 = 125_000_000_000;
    for ([_]u64{ 12_500_000_000, std.math.maxInt(u64) }) |rate| {
        var bbr = knowing(.cruise);
        bbr.trip = .literal("10s");
        bbr.peaks = .{ rate, 0 };
        bbr.bandwidth = rate;
        bbr.window = 4 * volume;
        bbr.delivered = volume - full;
        bbr.acknowledged(after(10_000), &packetOf(0, start), &.none);
        bbr.update(.{ .now = after(10_000), .in_flight = volume });
        try expect.equal(@as(u64, 12_500_000_000), bbr.peaks[1]);
        // Twice what the path holds, and what the ACK named beyond it. The window grows by no more than the ACK named.
        const is_known = rate < std.math.maxInt(u64);
        try expect.equal(if (is_known) 2 * volume + full else 4 * volume + full, bbr.window);
        if (is_known) try expect.equal(@as(u64, 12_375_000_000), bbr.pace);
        try expect.equal(@as(u64, 64 * 1024), bbr.quantum);
    }
}

test "the next probe waits two to three seconds, as chance says" {
    for ([_]u32{ 0, std.math.maxInt(u32) }, [_]Span{ .literal("2s"), .literal("2999ms") }) |draw, least| {
        var bbr = knowing(.up);
        bbr.draw = draw;
        bbr.is_draw_used = false;
        bbr.marked(after(100), after(50), &withFlight(90_000));
        try std.testing.expect(bbr.probe_wait.compare(least) != .lt);
        try std.testing.expect(bbr.probe_wait.compare(.literal("3s")) == .lt);
        try std.testing.expect(bbr.is_draw_used);
    }
}

test "larger packets make a first window larger, and no window falls below four of them" {
    var bbr: Bbr = .init(start, full, null);
    try expect.equal(@as(u64, 12_000), bbr.window);
    bbr.resize(1452);
    try expect.equal(@as(u64, 14_520), bbr.window);
    var small = knowing(.cruise);
    small.window = 4 * full;
    small.resize(1452);
    try expect.equal(@as(u64, 4 * 1452), small.window);
}

test "on a new path everything begins anew, with the round trip its challenge took" {
    var generator: std.Random.DefaultPrng = .init(1);
    var recovery: Recovery = .init(start, generator.random());
    defer recovery.deinit(gpa);
    recovery.choose(start, .bbr);
    recovery.control.bbr = knowing(.cruise);
    recovery.reroute(after(100), .literal("30ms"), false);
    const bbr = &recovery.control.bbr;
    try expect.equal(.startup, bbr.state);
    try expect.equal(@as(u64, 0), bbr.peak());
    try expect.equal(@as(Span, .literal("30ms")), bbr.trip.?);
    try expect.equal(@as(u64, 12_000), recovery.congestion.window);
}

// Two whole connections.

fn setupOf(weather: Pair.Weather, controller: Recovery.Controller) Pair.Setup {
    var setup: Pair.Setup = .{ .weather = weather };
    setup.client.controller = controller;
    setup.server.controller = controller;
    return setup;
}

/// What came of a flow, and how long its packets waited before the line in the later half of it, on average and in seconds.
const Tally = struct { came: u64 = 0, waited: f64 = 0, dropped: u64 = 0 };

/// Has the server send as fast as it goes for so long, `Pair.most_held` ahead of the client.
fn flowOf(setup: Pair.Setup, span: Span) !Tally {
    var pair: Pair = undefined;
    try pair.init(setup);
    defer pair.deinit();
    try pair.handshake();
    const recovery = &pair.server.state.recovery;
    try expect.equal(setup.server.controller, std.meta.activeTag(recovery.control));
    const id = try pair.server.open(.unidirectional);
    const until = pair.now.saturatingAdd(span);
    const half = pair.now.saturatingAdd(time.scaled(span, 1, 2));
    const bytes: [16 * 1024]u8 = @splat(7);
    var chunk: [16 * 1024]u8 = undefined;
    var tally: Tally = .{};
    while (pair.now.compare(until) == .lt) {
        while (try pair.server.held(id) < Pair.most_held and try pair.server.write(id, &bytes) > 0) {}
        const before = pair.now;
        const row = time.between(before, pair.free_at.get(.client)).toSeconds(f64);
        try pair.step();
        if (before.compare(half) != .lt) tally.waited += row * time.between(before, pair.now).toSeconds(f64);
        // A packet has a snapshot where BBR asks for it, and costs CUBIC nothing.
        const packets = &recovery.spaces.getPtr(.application).sent;
        try expect.equal(if (setup.server.controller == .bbr) packets.count() else 0, packets.snapshots.len);
        while (true) switch (pair.client.read(id, &chunk) catch |err| switch (err) {
            // Its first frame has not come.
            error.UnknownStream => break,
            else => |other| return other,
        }) {
            .data => |many| tally.came += many,
            else => break,
        };
    }
    tally.waited /= time.between(half, until).toSeconds(f64);
    tally.dropped = pair.dropped.get(.server);
    return tally;
}

test "a connection's window is CUBIC's unless its settings say otherwise" {
    try expect.equal(.cubic, Pair.settings(1).controller);
}

test "on a slow line BBR leaves a row a third of CUBIC's at most, drops nothing, and keeps the line busy" {
    const weather: Pair.Weather = .{ .rate = 1_000_000 };
    const cubic = try flowOf(setupOf(weather, .cubic), .literal("20s"));
    const bbr = try flowOf(setupOf(weather, .bbr), .literal("20s"));
    errdefer std.debug.print("{any} and {any}\n", .{ cubic, bbr });
    // CUBIC fills the 100 ms the row holds and falls to 70 of a hundred of that and the 40 ms of the path: 58 ms are left.
    // A probe of BBR's makes a round trip's worth at most, 40 ms, and lasts a few round trips of some thirty.
    try std.testing.expect(3 * bbr.waited <= cubic.waited);
    // In flight are twice what the path holds at most, and a row of more than twice that is there.
    try expect.equal(@as(u64, 0), bbr.dropped);
    // Of the twenty million bytes the line carries, heads and ACKs among them.
    try std.testing.expect(bbr.came > 17_000_000);
}

test "one packet of a hundred lost by chance takes most of CUBIC's speed, and less than two thirds of BBR's" {
    const weather: Pair.Weather = .{ .rate = 2_000_000, .delay = .literal("50ms"), .lost = 1 };
    const cubic = try flowOf(setupOf(weather, .cubic), .literal("10s"));
    const bbr = try flowOf(setupOf(weather, .bbr), .literal("10s"));
    errdefer std.debug.print("{any} and {any}\n", .{ cubic, bbr });
    // One of a hundred is under the draft's two. The path holds 160 packets, and a window that falls with each loss has twelve.
    try std.testing.expect(bbr.came >= 2 * cubic.came);
    try std.testing.expect(bbr.came >= 20_000_000 / 3);
}

test "packets that overtake each other cost BBR less than half of a line" {
    const tally = try flowOf(setupOf(.{ .rate = 1_000_000, .jitter = .literal("15ms") }, .bbr), .literal("10s"));
    errdefer std.debug.print("{any}\n", .{tally});
    try std.testing.expect(tally.came > 5_000_000);
}

test "BBR heeds a router that marks what waits long, and the line stays busy" {
    var setup = setupOf(.{ .rate = 1_000_000, .marked_past = .literal("20ms") }, .bbr);
    setup.client.marks = true;
    setup.server.marks = true;
    const tally = try flowOf(setup, .literal("10s"));
    errdefer std.debug.print("{any}\n", .{tally});
    try expect.equal(@as(u64, 0), tally.dropped);
    try std.testing.expect(tally.came > 7_000_000);
}
