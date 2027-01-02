//! Whether a connection lives, why it ended, and the times that belong to that: idle time, keep-alive, and how long
//! it goes on answering once it is closed (RFC 9000 §10).
const std = @import("std");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Fault = @import("Fault.zig");
const Instant = time.Instant;
const Span = time.Span;

/// What is kept of the words a connection was closed with.
pub const max_reason = 128;

/// Why a connection is over.
pub const Ending = union(enum) {
    /// This end closed it, with this code.
    here: wire.frame.ConnectionClose.Cause,
    /// The peer did.
    peer: wire.frame.ConnectionClose.Cause,
    /// The peer broke a rule, or something went wrong here.
    fault: Fault.Error,
    /// Nothing came for the idle time.
    idle,
    /// The peer does not know the connection any more (§10.3).
    reset,
    /// The system has no way to the server, and nothing was ever heard of it.
    no_route,
    /// The server speaks no version this end does.
    no_common_version,
    /// The server does not speak the version this end began in, and says that it speaks this one. Another connection may
    /// begin in it: `Options.Client.after_negotiation`. Where none does, `qlog.Trace.giveUp` ends the trace, if there is one.
    other_version: wire.SpokenVersion,
    /// `finish` waited as long as it was to.
    unfinished,
};

pub const Phase = enum {
    alive,
    /// This end closed: it answers what still comes with the frame that says so.
    closing,
    /// The peer closed: nothing is sent any more.
    draining,
    over,
};

/// For what a connection is kept from being idle.
pub const KeptFor = enum {
    /// For itself, for as long as it lives: a game's.
    connection,
    /// For its bidirectional streams, for as long as there is one, from its first bytes until it is over and the program has
    /// let go of it. After that it may end by its idle time: a client's that has asked all it wants to know. Streams one way
    /// do not count, as protocols keep some open for the connection's whole life.
    streams,
};

phase: Phase = .alive,
ending: ?Ending = null,
/// The words of the one who closed.
reason: [max_reason]u8 = undefined,
reason_len: usize = 0,
/// The idle time both ends agreed on. None: null.
idle: ?Span,
keep_alive: ?Span,
kept_for: KeptFor = .connection,
/// From when the idle time counts, and whether a packet that asks for an ACK went since something came.
idle_from: Instant,
is_asked: bool = false,
/// When something last came or was asked, and when something last came.
quiet_from: Instant,
heard_at: Instant,
/// When closing or draining ends.
ends_at: Instant = .epoch,
/// The closing frame is to go. One goes for the first packet that comes, then for the second, the fourth.
is_farewell_due: bool = false,
unanswered: u32 = 0,
answer_after: u32 = 1,
/// Whether the closing frame went unasked, as it does once. Each after it is an answer.
is_told: bool = false,
/// The bytes that came while the connection closes, and those that answered them.
late: u64 = 0,
answered: u64 = 0,

const Lifetime = @This();

pub fn init(now: Instant, idle: ?Span, keep_alive: ?Span) Lifetime {
    return .{ .idle = idle, .keep_alive = keep_alive, .idle_from = now, .quiet_from = now, .heard_at = now };
}

/// The peer said what its idle time is. The shorter counts (§10.1); none given is null.
pub fn agree(lifetime: *Lifetime, peer: ?Span) void {
    const theirs = peer orelse return;
    lifetime.idle = if (lifetime.idle) |ours| time.shorter(ours, theirs) else theirs;
}

pub fn isAlive(lifetime: *const Lifetime) bool {
    return lifetime.phase == .alive;
}

/// A packet of the peer's was opened.
pub fn heard(lifetime: *Lifetime, now: Instant) void {
    lifetime.idle_from = now;
    lifetime.quiet_from = now;
    lifetime.heard_at = now;
    lifetime.is_asked = false;
}

/// A packet that asks for an ACK went. The first after something came begins the idle time anew.
pub fn asked(lifetime: *Lifetime, now: Instant) void {
    lifetime.quiet_from = now;
    if (lifetime.is_asked) return;
    lifetime.is_asked = true;
    lifetime.idle_from = now;
}

/// When the connection ends for want of an answer: never before three probe timeouts.
fn idleAt(lifetime: *const Lifetime, probe_timeout: Span) ?Instant {
    const idle = lifetime.idle orelse return null;
    return lifetime.idle_from.saturatingAdd(time.longer(idle, probe_timeout.saturatingMul(3)));
}

/// When a PING is to keep the connection from being idle.
fn keepAliveAt(lifetime: *const Lifetime) ?Instant {
    return lifetime.quiet_from.saturatingAdd(lifetime.keep_alive orelse return null);
}

pub fn isKeepAliveDue(lifetime: *const Lifetime, now: Instant) bool {
    return lifetime.phase == .alive and time.isPast(lifetime.keepAliveAt(), now);
}

/// When something is to be done by itself. `is_quiet`: a PING may go, and nothing in flight will bring an answer anyway.
pub fn deadline(lifetime: *const Lifetime, probe_timeout: Span, is_quiet: bool) ?Instant {
    return switch (lifetime.phase) {
        .alive => time.earliest(lifetime.idleAt(probe_timeout), if (is_quiet) lifetime.keepAliveAt() else null),
        .closing, .draining => lifetime.ends_at,
        .over => null,
    };
}

/// Ends what has had its time.
pub fn expire(lifetime: *Lifetime, now: Instant, probe_timeout: Span) void {
    switch (lifetime.phase) {
        // Nobody is told: the peer has given up too, or cannot be reached.
        .alive => if (time.isPast(lifetime.idleAt(probe_timeout), now)) lifetime.end(.idle),
        .closing, .draining => if (time.isDue(lifetime.ends_at, now)) {
            lifetime.phase = .over;
        },
        .over => {},
    }
}

/// Over at once, without a word.
pub fn end(lifetime: *Lifetime, ending: Ending) void {
    if (lifetime.ending == null) lifetime.ending = ending;
    lifetime.phase = .over;
}

/// This end closes, and says so to what still comes for three probe timeouts.
pub fn close(lifetime: *Lifetime, now: Instant, ending: Ending, reason: []const u8, probe_timeout: Span) void {
    if (lifetime.phase != .alive) return;
    lifetime.phase = .closing;
    lifetime.settle(now, ending, reason, probe_timeout);
    lifetime.is_farewell_due = true;
}

/// The peer closed. Nothing is sent from here on.
pub fn drain(lifetime: *Lifetime, now: Instant, ending: Ending, reason: []const u8, probe_timeout: Span) void {
    switch (lifetime.phase) {
        .alive => lifetime.settle(now, ending, reason, probe_timeout),
        .closing => {},
        .draining, .over => return,
    }
    lifetime.phase = .draining;
    lifetime.is_farewell_due = false;
}

fn settle(lifetime: *Lifetime, now: Instant, ending: Ending, reason: []const u8, probe_timeout: Span) void {
    lifetime.ending = ending;
    lifetime.reason_len = @min(reason.len, max_reason);
    @memcpy(lifetime.reason[0..lifetime.reason_len], reason[0..lifetime.reason_len]);
    lifetime.ends_at = now.saturatingAdd(probe_timeout.saturatingMul(3));
}

/// A datagram of `len` bytes came while the connection closes.
pub fn heardLate(lifetime: *Lifetime, len: usize) void {
    if (lifetime.phase != .closing) return;
    lifetime.late +|= len;
    lifetime.unanswered += 1;
    if (lifetime.unanswered < lifetime.answer_after) return;
    lifetime.unanswered = 0;
    lifetime.answer_after *|= 2;
    lifetime.is_farewell_due = true;
}

/// How many bytes the closing frame's datagram may have. Answers have three times what came: nothing is opened any more, so
/// that may be anybody's (§10.2.1).
pub fn farewellRoom(lifetime: *const Lifetime) u64 {
    if (!lifetime.is_told) return std.math.maxInt(u64);
    return lifetime.late *| 3 -| lifetime.answered;
}

/// The closing frame went, in a datagram of `len` bytes.
pub fn told(lifetime: *Lifetime, len: usize) void {
    lifetime.is_farewell_due = false;
    if (lifetime.is_told) lifetime.answered +|= len;
    lifetime.is_told = true;
}

/// The words the connection was closed with, as many as were kept.
pub fn words(lifetime: *const Lifetime) []const u8 {
    return lifetime.reason[0..lifetime.reason_len];
}
