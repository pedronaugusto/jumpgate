//! The times a connection works with: moments of the caller's monotonic clock and spans between them. Nothing here reads
//! a clock.
const aegis = @import("aegis");

/// A moment of a clock that does not go back. Its zero is the caller's.
pub const Instant = aegis.units.Instant(.awake, .nanosecond, i64);
/// A length of time.
pub const Span = aegis.units.Duration(.nanosecond, i64);

pub const zero: Span = .literal("0");

/// The nanoseconds of a second, for a rate.
const second: f64 = @floatFromInt(aegis.units.Unit.second.nanoseconds());

/// Whether `at` has come.
pub fn isDue(at: Instant, now: Instant) bool {
    return at.compare(now) != .gt;
}

/// Whether there is an `at` and it has come.
pub fn isPast(at: ?Instant, now: Instant) bool {
    return isDue(at orelse return false, now);
}

/// The time from `from` to `to`, none where `to` is earlier.
pub fn between(from: Instant, to: Instant) Span {
    return longer(from.saturatingDurationTo(to), zero);
}

/// The earlier of two moments, where null is never.
pub fn earliest(a: ?Instant, b: ?Instant) ?Instant {
    const first = a orelse return b;
    const second_one = b orelse return a;
    return if (first.compare(second_one) == .gt) second_one else first;
}

pub fn longer(a: Span, b: Span) Span {
    return if (a.compare(b) == .lt) b else a;
}

pub fn shorter(a: Span, b: Span) Span {
    return if (a.compare(b) == .gt) b else a;
}

/// `span` times `numerator` over `denominator`, which is not 0.
pub fn scaled(span: Span, numerator: i64, denominator: i64) Span {
    return span.saturatingMul(numerator).divTrunc(denominator) catch |err| switch (err) {
        error.DivisionByZero, error.Overflow => aegis.assert.never("a share is of a positive number of parts"),
    };
}

/// The span of so many seconds, rounded up to a nanosecond: none for a negative number, a century for one too large.
pub fn fromSeconds(seconds: f64) Span {
    const most: Span = .literal("36500d");
    if (!(seconds > 0)) return zero;
    if (seconds >= most.toSeconds(f64)) return most;
    return .fromRaw(@intFromFloat(@ceil(seconds * second))); // safe: between 0 and a century of nanoseconds
}

/// So many bytes over so long, as bytes in a second. Over no time at all it is as over a nanosecond.
pub fn rate(bytes: f64, over: Span) f64 {
    return bytes / longer(over, .literal("1ns")).toSeconds(f64);
}
