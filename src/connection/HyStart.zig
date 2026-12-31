//! When slow start ends before a packet is lost (HyStart++, RFC 9406): once the round trips of a round are longer than
//! those of the round before, the window grows slower for five rounds and then growing by doubling is over, unless the
//! round trips got shorter again.
const time = @import("time.zig");
const Span = time.Span;

// The constants of §4.3. A paced sender needs no limit on how much an ACK grows the window.
const least_threshold: Span = .literal("4ms");
const most_threshold: Span = .literal("16ms");
const round_share = 8;
const samples_needed = 8;
const conservative_rounds = 5;
/// By how much less the window grows in the second phase.
pub const conservative_divisor = 4;

/// Past the longest round trip there is.
const infinite: Span = .fromRaw(@import("std").math.maxInt(i64));

phase: enum { standard, conservative } = .standard,
/// The round ends when a packet numbered so or later is acknowledged.
round_end: u62 = 0,
last_least: Span = infinite,
least: Span = infinite,
samples: u32 = 0,
/// The least round trip of the round the second phase began in.
baseline: Span = infinite,
rounds: u32 = 0,

const HyStart = @This();

/// Takes an ACK that gave a round trip. `largest` is the number it newly acknowledged, `next` the one to be sent next.
/// Returns whether slow start is over.
pub fn sample(hystart: *HyStart, largest: u62, next: u62, measured: Span) bool {
    hystart.least = time.shorter(hystart.least, measured);
    hystart.samples += 1;
    const is_judged = hystart.samples >= samples_needed;
    switch (hystart.phase) {
        .standard => if (is_judged and hystart.isLonger()) {
            hystart.phase = .conservative;
            hystart.baseline = hystart.least;
            hystart.rounds = 0;
        },
        .conservative => if (is_judged and hystart.least.compare(hystart.baseline) == .lt) {
            hystart.phase = .standard;
            hystart.baseline = infinite;
        },
    }
    if (largest < hystart.round_end) return false;
    return hystart.endRound(next);
}

fn isLonger(hystart: *const HyStart) bool {
    if (hystart.last_least.eql(infinite)) return false;
    const share = time.scaled(hystart.last_least, 1, round_share);
    const threshold = time.longer(least_threshold, time.shorter(share, most_threshold));
    return hystart.least.compare(hystart.last_least.saturatingAdd(threshold)) != .lt;
}

fn endRound(hystart: *HyStart, next: u62) bool {
    hystart.round_end = next;
    hystart.last_least = hystart.least;
    hystart.least = infinite;
    hystart.samples = 0;
    if (hystart.phase == .standard) return false;
    hystart.rounds += 1;
    return hystart.rounds >= conservative_rounds;
}
