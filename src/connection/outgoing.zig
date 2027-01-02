//! What goes: datagrams filled with the packets of the levels there are keys for, and those with what the parts have
//! to send (RFC 9000 §12.2 and §13). What is most pressing goes first, and no more than the window, the pacer and an
//! unproven address allow.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const State = @import("State.zig");
const Builder = @import("Builder.zig");
const Record = @import("Sent.zig").Record;
const Fault = @import("Fault.zig");
const LocalIds = @import("LocalIds.zig");
const Path = @import("Path.zig");
const Urgency = @import("Urgency.zig").Urgency;
const Space = wire.packet_number.Space;
const Instant = time.Instant;
const packet = wire.packet;

/// With less room than this left in a datagram no other packet is begun in it.
const least_packet = 128;
/// What the packet of any level takes that says by its code alone that the connection is over: 54 bytes of header at most,
/// 18 of frame and 16 of tag. A client's Initial packet may have a token besides, and its datagram is full.
const least_farewell = 96;
/// With so many ranges to report and nothing in flight, an ACK asks for one itself, so that the ranges get fewer.
const many_ranges = 32;

/// A datagram to send, where, by which of this end's sockets, and the ECN mark it is to have.
pub const Outgoing = struct { to: std.Io.net.IpAddress, via: u8 = 0, bytes: []u8, mark: wire.Mark = .none };

/// The next datagram to send at `state.now`, in `buffer`. Null where there is none now.
pub fn send(state: *State, buffer: []u8) ?Outgoing {
    state.paced_at = null;
    aegis.assert.invariant(buffer.len >= State.max_packet, "a datagram is written into room for the largest");
    if (state.lifetime.isAlive()) {
        const first = tryPathOrSize(state, buffer) catch |err| blk: {
            state.fail(err);
            break :blk null;
        };
        if (first) |outgoing| return outgoing;
    }
    if (state.isHeld()) {
        noteLimit(state);
        return null;
    }
    // To an address nobody has proven no more goes than may: small datagrams, that is, until it is.
    const space = buffer[0..@intCast(@min(state.datagramSize(), state.path.budget()))]; // safe: at most a packet
    var plan: Plan = .{};
    const len = switch (state.lifetime.phase) {
        .alive => fillDatagram(state, space, &plan) catch |err| blk: {
            state.fail(err);
            break :blk sayFarewell(state, space);
        },
        .closing => sayFarewell(state, space),
        .draining, .over => 0,
    };
    if (len == 0) {
        noteLimit(state);
        return null;
    }
    state.path.spend(len);
    return .{ .to = state.path.address, .via = state.path.way.number, .bytes = space[0..len], .mark = plan.mark };
}

/// Has the window's controller know where neither the window nor the pacer is what holds packets back, but that there is
/// nothing to send, or an address that is not proven.
fn noteLimit(state: *State) void {
    if (state.recovery.control == .cubic or state.lifetime.phase != .alive) return;
    if (!state.isHeld()) for (std.enums.values(Space)) |space| {
        if (state.keyring.canWrite(space) and hasMore(state, space)) return;
    };
    state.recovery.limit();
}

fn tryPathOrSize(state: *State, buffer: []u8) Fault.Error!?Outgoing {
    if (try tryPaths(state, buffer[0..State.least_packet])) |outgoing| return outgoing;
    return trySize(state, buffer);
}

/// The datagram that shows whether the path carries a larger one (RFC 9000 §14.4): a PING, and PADDING to the size in
/// question. It goes as the window and the pacer allow, like any other: behind the end of the handshake and the datagrams
/// that wait, which it would hold up, and before streams, which leave no room for it.
fn trySize(state: *State, buffer: []u8) Fault.Error!?Outgoing {
    if (!state.is_confirmed or !state.path.is_validated or state.finishing != null) return null;
    if (state.handshake_done == .due or state.datagrams.isWaiting()) return null;
    const size = state.recovery.sizeToTry(state.now) orelse return null;
    switch (state.recovery.permit(state.now, size, 0)) {
        .granted => {},
        .window => return null,
        .pacer => {
            state.paced_at = state.recovery.pacedAt(state.now, size, 0);
            return null;
        },
    }
    const number = state.recovery.number(.application) orelse return null;
    const truncated = wire.packet_number.truncate(number, state.recovery.largestAcknowledged(.application)) catch |err| switch (err) {
        error.TooFarAhead => return null,
        error.AlreadyAcknowledged => aegis.assert.never("an ACK of what was not sent is refused"),
    };
    const header = headerOf(state, .application);
    const draft = packet.Draft.begin(buffer[0..size], &header, truncated) catch |err| switch (err) {
        error.NoSpaceLeft => aegis.assert.never("a header is far smaller than a packet"),
    };
    try state.recovery.reserve(state.gpa, .application);
    var builder: Builder = .init(draft.room());
    _ = builder.add(.ping, null);
    const finished = draft.finish(builder.used, size) catch |err| switch (err) {
        error.NoSpaceLeft => aegis.assert.never("the frame was written into the draft's own room"),
    };
    if (state.trace) |trace| trace.sent(.{ .finished = &finished, .header = &header, .number = number, .number_len = truncated.len.bytes(), .to = .{ .address = &state.path.address, .via = state.path.way.number }, .is_mtu_probe = true });
    try state.keyring.seal(&finished, number);
    state.recovery.sent(state.now, .application, .{
        .size = size,
        .eliciting = true,
        .in_flight = true,
        .records = &.{},
    }, state.random.exposeMut().random());
    state.recovery.size.asked(number.int(), size);
    state.asked();
    return .{ .to = state.path.address, .via = state.path.way.number, .bytes = finished.bytes };
}

/// The next datagram that only tries a path: this end's challenges, and answers for an address that is not the peer's own
/// or not proven. Those for its own go with everything else.
fn tryPaths(state: *State, buffer: []u8) Fault.Error!?Outgoing {
    if (!state.is_confirmed) return null;
    try state.takeOffer();
    if (state.path.isAskDue(state.now) or (!state.path.is_validated and state.path.toAnswer() != null)) {
        if (try tryPath(state, &state.path, buffer)) |outgoing| return outgoing;
    }
    if (state.kept) |*kept| if (kept.isAskDue(state.now) or kept.toAnswer() != null) {
        if (try tryPath(state, kept, buffer)) |outgoing| return outgoing;
    };
    const tried = if (state.tried) |*tried| tried else return null;
    return if (tried.isAskDue(state.now) or tried.toAnswer() != null) tryPath(state, tried, buffer) else null;
}

/// Writes one of them. Null where the address may not be sent so much yet, or the peer gave no id for it. It is a full
/// datagram where it may be, which shows that the path carries one (§8.2.1).
fn tryPath(state: *State, path: *Path, buffer: []u8) Fault.Error!?Outgoing {
    const peer_id = path.peer_id orelse return null;
    const allowed: usize = @intCast(@min(buffer.len, path.budget())); // safe: at most the buffer
    if (allowed < Path.least_datagram) return null;
    const is_full = allowed == buffer.len;
    const number = state.recovery.number(.application) orelse return null;
    const truncated = wire.packet_number.truncate(number, state.recovery.largestAcknowledged(.application)) catch |err| switch (err) {
        error.TooFarAhead => return null,
        error.AlreadyAcknowledged => aegis.assert.never("an ACK of what was not sent is refused"),
    };
    const header: packet.Header = .{ .one_rtt = .{ .destination = state.ids.get(peer_id).*, .key_phase = state.keyring.phase } };
    const draft = packet.Draft.begin(buffer[0..allowed], &header, truncated) catch |err| switch (err) {
        error.NoSpaceLeft => return null,
    };
    try state.recovery.reserve(state.gpa, .application);
    var builder: Builder = .init(draft.room());
    if (state.trial != null) tellIds(state, &builder);
    if (path.isAskDue(state.now)) {
        var data: Path.Data = undefined;
        state.random.exposeMut().random().bytes(&data);
        if (builder.add(.{ .path_challenge = data }, null)) path.noteAsked(state.now, data, is_full);
    }
    while (path.toAnswer()) |data| {
        if (!builder.add(.{ .path_response = data }, null)) break;
        path.answered();
    }
    const finished = draft.finish(builder.used, if (is_full) allowed else 0) catch |err| switch (err) {
        error.NoSpaceLeft => aegis.assert.never("the frames were written into the draft's own room"),
    };
    if (state.trace) |trace| trace.sent(.{ .finished = &finished, .header = &header, .number = number, .number_len = truncated.len.bytes(), .to = .{ .address = &path.address, .via = path.way.number } });
    try state.keyring.seal(&finished, number);
    const is_here = path == &state.path;
    state.recovery.sent(state.now, .application, .{
        .size = @intCast(finished.bytes.len), // safe: at most a packet
        .eliciting = true,
        .in_flight = is_here,
        .is_elsewhere = !is_here,
        .records = &.{},
    }, state.random.exposeMut().random());
    if (is_here) state.asked() else state.lifetime.asked(state.now);
    path.spend(finished.bytes.len);
    return .{ .to = path.address, .via = path.way.number, .bytes = finished.bytes };
}

/// Tells the peer of the ids it may not have, before the challenge it is to answer by one of them. The frames are probes as
/// much as that is (§9.1).
fn tellIds(state: *State, builder: *Builder) void {
    var last: LocalIds.Number = .first;
    while (state.local_ids.unknown(last)) |new| {
        if (!builder.add(.{ .new_connection_id = new }, null)) return;
        last = @fromBackingInt(new.sequence);
        state.local_ids.told(last);
    }
}

/// What one datagram is to have, seen from its first packet to its last.
const Plan = struct {
    /// Whether the datagram is filled up to its full size.
    is_full: bool = false,
    /// Whether a Handshake packet is in it.
    has_handshake: bool = false,
    mark: wire.Mark = .none,
};

fn fillDatagram(state: *State, buffer: []u8, plan: *Plan) Fault.Error!usize {
    var used: usize = 0;
    if (state.is_confirmed and (state.is_update_wanted or state.keyring.isWorn()) and state.keyring.canUpdate()) {
        state.keyring.update();
        state.is_update_wanted = false;
    }
    for (std.enums.values(Space)) |space| {
        if (!state.keyring.canWrite(space)) continue;
        const left = buffer[used..];
        const is_followed = isFollowed(state, space);
        // Where the datagram is to be full, its last packet is written whether it has something or not.
        if (!hasSomething(state, space) and (is_followed or !plan.is_full)) continue;
        const is_last = !is_followed or left.len < 2 * least_packet;
        // The room of a packet behind this one is kept.
        used += try writePacket(state, space, if (is_last) left else left[0 .. left.len - least_packet], plan, is_last);
        if (is_last) break;
    }
    // The server has shown that it can read them, so Initial packets are over for a client (RFC 9001 §4.9.1).
    if (plan.has_handshake and state.role == .client) state.discard(.initial);
    return used;
}

/// Whether another level has something to send after this one.
fn isFollowed(state: *const State, space: Space) bool {
    for (std.enums.values(Space)) |later| {
        if (@backingInt(later) > @backingInt(space) and state.keyring.canWrite(later) and hasSomething(state, later)) return true;
    }
    return false;
}

/// Whether a level has something to send, be it that the window holds it back.
fn hasSomething(state: *const State, space: Space) bool {
    return state.acks.getPtrConst(space).isDue(state.now) or hasMore(state, space);
}

fn headerOf(state: *const State, space: Space) packet.Header {
    const destination = state.peerId().*;
    return switch (space) {
        .initial => .{ .initial = .{
            .version = state.keyring.version,
            .destination = destination,
            .source = state.local_id,
            .token = if (state.role == .client) state.token.constItems() else "",
        } },
        .handshake => .{ .handshake = .{ .version = state.keyring.version, .destination = destination, .source = state.local_id } },
        .application => if (state.keyring.sealsEarly())
            // Early data stays in the version the client began in (RFC 9369 §4.1).
            .{ .zero_rtt = .{ .version = state.keyring.original, .destination = destination, .source = state.local_id } }
        else
            .{ .one_rtt = .{ .destination = destination, .key_phase = state.keyring.phase } },
    };
}

/// Writes one packet at the front of `buffer`. Returns its bytes, 0 where there was nothing it may have. The last
/// packet of a datagram that is to be full fills it.
fn writePacket(state: *State, space: Space, buffer: []u8, plan: *Plan, is_last: bool) Fault.Error!usize {
    const number = state.recovery.number(space) orelse return 0;
    const truncated = wire.packet_number.truncate(number, state.recovery.largestAcknowledged(space)) catch |err| switch (err) {
        // Two thousand million packets without an ACK: no more go until one comes.
        error.TooFarAhead => return 0,
        error.AlreadyAcknowledged => aegis.assert.never("an ACK of what was not sent is refused"),
    };
    const header = headerOf(state, space);
    const draft = packet.Draft.begin(buffer, &header, truncated) catch |err| switch (err) {
        error.NoSpaceLeft => return 0,
    };
    try state.recovery.reserve(state.gpa, space);
    var builder: Builder = .init(draft.room());
    const largest = fillPacket(state, space, &builder, buffer.len - draft.room().len);
    // A client's Initial packets are in full datagrams, and so are a server's that ask for an ACK (§14.1).
    const is_padded = plan.is_full or (space == .initial and (state.role == .client or builder.is_eliciting)) or state.is_full_wanted;
    // A datagram that is to be full, and whose later packet had nothing after all.
    if (builder.isEmpty()) {
        if (!plan.is_full) return 0;
        _ = builder.add(.ping, null);
    }
    plan.is_full = is_padded;
    if (space == .handshake) plan.has_handshake = true;
    state.is_full_wanted = false;
    // A full one has what every path carries, and not what only the last was known to.
    const least = if (is_padded and is_last) @min(buffer.len, State.least_packet) else 0;
    const finished = draft.finish(builder.used, least) catch |err| switch (err) {
        error.NoSpaceLeft => aegis.assert.never("the frames were written into the draft's own room"),
    };
    if (state.trace) |trace| trace.sent(.{ .finished = &finished, .header = &header, .number = number, .number_len = truncated.len.bytes(), .to = .{ .address = &state.path.address, .via = state.path.way.number }, .is_probe = state.recovery.isProbing(space) });
    try state.keyring.seal(&finished, number);
    if (largest) |reported| {
        state.acks.getPtr(space).sent();
        if (space == .application) state.keyring.answered(reported);
    }
    // Once the handshake is confirmed a datagram has one packet, so a mark is that packet's. An ACK alone goes without: its
    // loss would not be noticed.
    const is_marked = space == .application and state.is_confirmed and builder.is_eliciting and state.recovery.wantsMark(state.now, space);
    if (is_marked) plan.mark = .ect0;
    state.recovery.sent(state.now, space, .{
        .size = @intCast(finished.bytes.len), // safe: at most a packet
        .eliciting = builder.is_eliciting,
        .in_flight = builder.is_eliciting or least > 0,
        .is_marked = is_marked,
        .records = builder.records.constItems(),
    }, state.random.exposeMut().random());
    if (builder.is_eliciting) state.asked();
    return finished.bytes.len;
}

/// Fills a packet, whose header and tag take `overhead` bytes. Returns the largest number of the ACK in it, null where it
/// has none.
///
/// What goes is measured by what it needs: the packet is as large as the window and the pacer allow, so a small datagram
/// goes though there is no room for a full packet.
fn fillPacket(state: *State, space: Space, builder: *Builder, overhead: usize) ?wire.PacketNumber {
    const acks = state.acks.getPtr(space);
    const is_probing = state.recovery.isProbing(space);
    const whole = builder.space;
    const allowed = if (hasMore(state, space)) payloadAllowed(state, space, is_probing, overhead) else 0;
    // An ACK by itself waits for nothing (RFC 9002 §7).
    const is_ack_due = acks.isDue(state.now);
    const goes_along = acks.isWanted() and allowed > 0 and !crowdsOut(state, space, @min(whole.len, allowed));
    var largest = if (is_ack_due or goes_along) writeAck(state, space, builder) else null;
    if (allowed > builder.used) {
        builder.space = whole[0..@min(whole.len, allowed)];
        const is_whole = allowed + overhead >= state.recovery.packetSize();
        if (is_whole) while (state.handshaking.writeData(state.gpa, builder, space)) {};
        if (space == .application and state.mayStream()) fillApplication(state, builder, is_probing, is_whole);
    }
    if (builder.is_eliciting) return largest;
    // Nothing but an ACK is in it.
    builder.space = whole;
    const is_crowded = is_ack_due and acks.ranges.len() >= many_ranges and state.recovery.spaces.getPtrConst(space).eliciting == 0;
    if (is_probing or is_crowded) {
        _ = builder.add(.ping, null);
    } else if (!is_ack_due) {
        // What it was to go along with had to wait, so it waits too.
        builder.* = .init(whole);
        largest = null;
    }
    state.paced_at = time.earliest(state.paced_at, pacedAt(state, space, overhead));
    return largest;
}

/// How many bytes of payload may go now besides an ACK.
fn payloadAllowed(state: *const State, space: Space, is_probing: bool, overhead: usize) usize {
    if (is_probing) return State.max_packet;
    // Packets of the handshake fill their datagrams.
    if (space != .application) return if (state.recovery.permit(state.now, State.least_packet, 0) == .granted) State.least_packet else 0;
    const allowed = @min(state.recovery.allowance(state.now), State.max_packet);
    return @as(usize, @intCast(allowed)) -| overhead; // safe: at most a packet
}

/// Whether an ACK that may still wait would take the room of the datagram that goes next. That would need a packet more.
fn crowdsOut(state: *const State, space: Space, room: usize) bool {
    if (space != .application) return false;
    const len = lenOfNext(state) orelse return false;
    if (len > room) return false;
    const report = state.acks.getPtrConst(space).report(state.now, exponentOf(space)) orelse return false;
    const fitting = (report.fitting(room) catch aegis.assert.never("the ranges are kept in their order")) orelse return false;
    const ack_len = fitting.encodedLen() catch aegis.assert.never("the ranges are kept in their order");
    return len + ack_len > room;
}

/// The bytes of the shortest frame for the datagram that goes next. Null where none waits.
fn lenOfNext(state: *const State) ?usize {
    const frame: wire.Frame = .{ .datagram = .{ .data = state.datagrams.foremost() orelse return null, .extent = .rest } };
    return frame.encodedLen();
}

/// When the pacer lets go what waits. Null where nothing does, or the window holds it back: an ACK ends that.
fn pacedAt(state: *const State, space: Space, overhead: usize) ?Instant {
    var at: ?Instant = null;
    const whole = state.recovery.packetSize();
    if (hasControl(state, space)) at = pacedFor(state, whole, 0);
    if (space != .application or !state.mayStream()) return at;
    if (lenOfNext(state)) |len| at = time.earliest(at, pacedFor(state, @min(State.max_packet, overhead + len), 0));
    if (hasStreamData(state)) at = time.earliest(at, pacedFor(state, whole, state.spare()));
    return at;
}

fn pacedFor(state: *const State, size: usize, spare: u64) ?Instant {
    if (state.recovery.permit(state.now, size, spare) != .pacer) return null;
    return state.recovery.pacedAt(state.now, size, spare);
}

/// Whether a level has something to send besides an ACK.
fn hasMore(state: *const State, space: Space) bool {
    if (hasControl(state, space)) return true;
    if (space != .application or !state.mayStream()) return false;
    return state.datagrams.isWaiting() or hasStreamData(state);
}

/// Whether a level has something to send that is neither a stream's data nor a datagram.
fn hasControl(state: *const State, space: Space) bool {
    if (state.recovery.isProbing(space) or state.handshaking.isWaiting(space)) return true;
    if (space != .application or !state.mayStream()) return false;
    if (state.is_ping_due or state.handshake_done == .due or state.path.toAnswer() != null or state.ids.toRetire() != null) return true;
    if (state.local_ids.due() != null or state.address_token.due() != null) return true;
    return state.isKeepAliveDue() or state.streams.hasControl();
}

fn hasStreamData(state: *const State) bool {
    for (std.enums.values(Urgency)) |urgency| if (state.streams.isWaiting(urgency)) return true;
    return false;
}

fn exponentOf(space: Space) wire.ack.DelayExponent {
    return if (space == .application) (wire.Parameters{}).ack_delay_exponent else .literal(0);
}

fn writeAck(state: *State, space: Space, builder: *Builder) ?wire.PacketNumber {
    return builder.addAck(state.acks.getPtr(space).report(state.now, exponentOf(space)) orelse return null);
}

/// `is_whole`: a full packet may go.
fn fillApplication(state: *State, builder: *Builder, is_probing: bool, is_whole: bool) void {
    const round = state.recovery.rtt.smoothed;
    if (state.handshake_done == .due and builder.add(.handshake_done, .handshake_done)) state.handshake_done = .sent;
    while (is_whole) {
        const data = state.path.toAnswer() orelse break;
        if (!builder.add(.{ .path_response = data }, null)) break;
        state.path.answered();
        // The answer shows that the path carries a full packet (§8.2.2).
        state.is_full_wanted = true;
    }
    // And the PING, which is no probe, that this end is here: a peer that took a copy of a packet for a move comes back
    // (§9.3.3).
    if (state.is_full_wanted) _ = builder.add(.ping, null);
    while (state.ids.toRetire()) |sequence| {
        if (!builder.add(.{ .retire_connection_id = @backingInt(sequence) }, .{ .retire_connection_id = sequence })) break;
        state.ids.retireSent();
    }
    while (state.local_ids.due()) |new| {
        const sequence: LocalIds.Number = @fromBackingInt(new.sequence);
        if (!builder.add(.{ .new_connection_id = new }, .{ .new_connection_id = sequence })) break;
        state.local_ids.sent(sequence);
    }
    if (state.address_token.due()) |token| {
        if (builder.add(.{ .new_token = token }, .{ .new_token = state.address_token.number })) state.address_token.sent();
    }
    state.streams.writeControl(builder, state.now, round);
    if (state.is_ping_due or state.isKeepAliveDue()) {
        if (builder.add(.ping, null)) state.is_ping_due = false;
    }
    fillByUrgency(state, builder, is_probing);
    state.is_streams_turn = !state.is_streams_turn;
}

/// Streams and datagrams, the most urgent first. Streams leave a part of the window alone; what goes into that part
/// are datagrams as urgent as the streams that wait, or more.
fn fillByUrgency(state: *State, builder: *Builder, is_probing: bool) void {
    const may_stream = is_probing or state.recovery.permit(state.now, state.recovery.packetSize(), state.spare()) == .granted;
    for (std.enums.values(Urgency)) |urgency| {
        if (state.is_streams_turn and may_stream) writeStreams(state, builder, urgency);
        writeDatagrams(state, builder, urgency);
        if (!state.streams.isWaiting(urgency)) continue;
        if (!may_stream) return;
        writeStreams(state, builder, urgency);
    }
}

fn writeStreams(state: *State, builder: *Builder, urgency: Urgency) void {
    while (state.streams.writeData(state.gpa, builder, urgency)) {}
}

fn writeDatagrams(state: *State, builder: *Builder, urgency: Urgency) void {
    var next = state.datagrams.first(urgency);
    while (next) |message| {
        const following = state.datagrams.behind(&message);
        // The peer changed to a longer id since, and it fits no packet any more.
        if (message.bytes.len > state.mostDatagram()) {
            state.datagrams.dropWaiting(state.now, &message);
            next = following;
            continue;
        }
        const counted: wire.Frame = .{ .datagram = .{ .data = message.bytes } };
        const rest: wire.Frame = .{ .datagram = .{ .data = message.bytes, .extent = .rest } };
        // Its length is left out only where it would not fit, here or in what the peer takes.
        const is_long = counted.encodedLen() > @min(builder.room(), state.agreed.?.max_datagram_frame_size);
        const record: ?Record = if (message.report) |number| .{ .datagram = number } else null;
        if (builder.add(if (is_long) rest else counted, record)) {
            state.datagrams.sent(state.now, &message, state.recovery.rtt.smoothed);
        } else if (state.path.is_validated) return;
        // An address that is not proven takes little for a round trip or more: what is too large waits, and a smaller one
        // behind it goes.
        next = following;
    }
}

/// The datagram that says the connection is over, where one is due: at every level the peer may be able to read
/// (§10.2.3).
fn sayFarewell(state: *State, buffer: []u8) usize {
    if (!state.lifetime.is_farewell_due) return 0;
    const room: usize = @intCast(@min(buffer.len, state.lifetime.farewellRoom())); // safe: at most the buffer
    const used = writeFarewells(state, buffer[0..room]);
    // Where nothing went it is still due, and goes with what the next datagram of the peer's allows.
    if (used > 0) state.lifetime.told(used);
    return used;
}

fn writeFarewells(state: *State, buffer: []u8) usize {
    var levels: usize = 0;
    for (std.enums.values(Space)) |space| levels += @intFromBool(state.keyring.canWrite(space));
    // A client's datagram with an Initial packet is full.
    const is_full = state.role == .client and state.keyring.canWrite(.initial);
    // Nobody knows which level the peer can read, so it is all of them or none.
    if (levels > 1 and buffer.len < levels * least_farewell) return 0;
    if (is_full and buffer.len < State.least_packet) return 0;
    var used: usize = 0;
    for (std.enums.values(Space)) |space| {
        if (!state.keyring.canWrite(space)) continue;
        levels -= 1;
        // The words of one level leave the later ones their room.
        const room = buffer[used .. buffer.len - levels * least_farewell];
        used += writeFarewell(state, space, room, if (is_full and levels == 0) room.len else 0) orelse return used;
    }
    return used;
}

/// Writes the packet that ends the connection at one level. Null where that cannot be said: the connection ends all the
/// same.
fn writeFarewell(state: *State, space: Space, buffer: []u8, least: usize) ?usize {
    const number = state.recovery.number(space) orelse return null;
    const truncated = wire.packet_number.truncate(number, state.recovery.largestAcknowledged(space)) catch |err| switch (err) {
        error.TooFarAhead, error.AlreadyAcknowledged => return null,
    };
    const header = headerOf(state, space);
    const draft = packet.Draft.begin(buffer, &header, truncated) catch |err| switch (err) {
        error.NoSpaceLeft => return null,
    };
    var builder: Builder = .init(draft.room());
    const farewell = farewellFor(state, space);
    // The code is what the peer has to know. An address that is not proven may have no room for the words.
    if (!builder.add(.{ .connection_close = farewell }, null) and
        !builder.add(.{ .connection_close = .{ .cause = farewell.cause } }, null)) return null;
    const finished = draft.finish(builder.used, least) catch |err| switch (err) {
        error.NoSpaceLeft => aegis.assert.never("the frame was written into the draft's own room"),
    };
    if (state.trace) |trace| trace.sent(.{ .finished = &finished, .header = &header, .number = number, .number_len = truncated.len.bytes(), .to = .{ .address = &state.path.address, .via = state.path.way.number } });
    state.keyring.seal(&finished, number) catch |err| switch (err) {
        error.CipherWornOut => return null,
    };
    state.recovery.sent(state.now, space, .{ .size = 0, .eliciting = false, .in_flight = false, .records = &.{} }, state.random.exposeMut().random());
    return finished.bytes.len;
}

fn farewellFor(state: *const State, space: Space) wire.frame.ConnectionClose {
    const cause: wire.frame.ConnectionClose.Cause = switch (state.lifetime.ending orelse .idle) {
        .here => |cause| cause,
        .fault => |err| .{ .transport = .{ .code = Fault.codeOf(err, state.handshaking.alert()), .frame = state.fault_frame } },
        .unfinished => if (state.finishing) |*finishing| finishing.cause else .{ .transport = .{ .code = .no_error } },
        .peer, .idle, .reset, .no_route, .no_common_version, .other_version => .{ .transport = .{ .code = .no_error } },
    };
    // An application's code is not for the levels anybody can read (§10.2.3).
    if (cause == .application and space != .application) return .{ .cause = .{ .transport = .{ .code = .application_error } } };
    return .{ .cause = cause, .reason = state.lifetime.words() };
}
