//! How a trace tells of a connection's end.
const wire = @import("../wire.zig");
const Fault = @import("../connection/Fault.zig");
const Lifetime = @import("../connection/Lifetime.zig");
const Trace = @import("Trace.zig");

/// Tells how the connection ended and how it stands now. It may be called again after each change. `alert` is the TLS alert
/// of a failed handshake.
pub fn note(trace: *Trace, lifetime: *const Lifetime, alert: ?u8) void {
    const ending = lifetime.ending orelse return;
    trace.closed(closingOf(&ending, lifetime.words(), alert));
    trace.enter(switch (lifetime.phase) {
        .alive => return,
        .closing => .closing,
        .draining => .draining,
        .over => .closed,
    });
}

fn closingOf(ending: *const Lifetime.Ending, words: []const u8, alert: ?u8) Trace.Closing {
    return switch (ending.*) {
        .here => |*cause| ofCause(.local, cause, words),
        .peer => |*cause| ofCause(.remote, cause, words),
        .fault => |err| .{ .initiator = .local, .code = Fault.codeOf(err, alert), .reason = words, .trigger = .@"error" },
        .idle => .{ .trigger = .idle_timeout },
        .reset => .{ .initiator = .remote, .trigger = .stateless_reset },
        .no_route => .{ .initiator = .local, .trigger = .unspecified },
        // After the second the trace is with the next attempt, and nothing of this one's end is told.
        .no_common_version, .other_version => .{ .initiator = .local, .trigger = .version_mismatch },
        .unfinished => .{ .initiator = .local, .trigger = .application },
    };
}

fn ofCause(initiator: Trace.Initiator, cause: *const wire.frame.ConnectionClose.Cause, words: []const u8) Trace.Closing {
    return switch (cause.*) {
        .application => |code| .{ .initiator = initiator, .application_code = code, .reason = words, .trigger = .application },
        .transport => |*transport| .{
            .initiator = initiator,
            .code = transport.code,
            .reason = words,
            .trigger = if (transport.code == .no_error) .unspecified else .@"error",
        },
    };
}
