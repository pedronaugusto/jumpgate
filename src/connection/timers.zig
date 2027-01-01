//! What time alone brings about: when that is, and doing it.
const time = @import("time.zig");
const State = @import("State.zig");
const measures = @import("../qlog/measures.zig");
const Instant = time.Instant;

/// The next moment `expire` or `send` has something to do that nothing else will set off. Null: none.
pub fn deadline(state: *const State) ?Instant {
    const own = state.lifetime.deadline(state.probeTimeout(), state.isQuiet());
    if (!state.lifetime.isAlive()) return own;
    var first = time.earliest(own, state.recovery.deadline(state.situation(0)));
    first = time.earliest(first, state.keyring.deadline());
    first = time.earliest(first, state.datagrams.expires);
    first = time.earliest(first, state.pathDeadline());
    if (state.finishing) |*finishing| first = time.earliest(first, finishing.until);
    // Nothing goes before the peer sends more, so there is no moment to wait for.
    if (state.isHeld()) return first;
    first = time.earliest(first, state.paced_at);
    for (&state.acks.values) |*acks| first = time.earliest(first, acks.due);
    return first;
}

/// Does what is due at `state.now`. What there is to send for it, `send` gives.
pub fn expire(state: *State) void {
    state.lifetime.expire(state.now, state.probeTimeout());
    if (!state.lifetime.isAlive()) return state.endDatagrams();
    state.keyring.expire(state.now);
    state.datagrams.expire(state.now);
    state.expirePaths() catch |err| return state.fail(err);
    state.recovery.expire(state.gpa, state.now, state.situation(0), state) catch |err| return state.fail(err);
    if (state.trace) |trace| measures.note(trace, &state.recovery);
    state.settleFinish();
}
