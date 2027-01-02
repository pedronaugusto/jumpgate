//! What comes: a datagram's packets opened, their frames handed to the parts they concern (RFC 9000 §12 and §13). A
//! packet that does not open is dropped. A fault in one that did closes the connection.
const std = @import("std");
const aegis = @import("aegis");
const cloak = @import("cloak");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const State = @import("State.zig");
const Fault = @import("Fault.zig");
const Keyring = @import("Keyring.zig");
const LocalIds = @import("LocalIds.zig");
const Trace = @import("../qlog/Trace.zig");
const measures = @import("../qlog/measures.zig");
const Instant = time.Instant;
const Arrival = State.Arrival;
const Space = wire.packet_number.Space;
const Sealed = wire.packet.Sealed;

/// What became of a packet.
const Outcome = enum { dropped, opened };
/// When a packet can be read: when its keys are here, and its time has come.
const Readiness = enum { now, later, never };

/// Takes a datagram that came from `from` to this end's socket `via` at `told`, by the caller's clock, with `mark`. Its
/// bytes are changed.
pub fn receive(state: *State, told: Instant, via: u8, from: *const std.Io.net.IpAddress, mark: wire.Mark, datagram: []u8) void {
    if (!state.isFollowed(from, via)) return;
    const arrival: Arrival = .{ .at = state.now, .told = told, .from = from.*, .via = via, .len = datagram.len, .mark = mark };
    if (state.path.isAt(from, via)) state.path.received +|= datagram.len;
    switch (state.lifetime.phase) {
        .alive => {},
        .closing => return state.lifetime.heardLate(datagram.len),
        .draining, .over => return,
    }
    var is_opened = false;
    var packets: wire.packet.Packets = .init(datagram, .clamp(state.local_id.len()));
    while (state.lifetime.isAlive()) {
        const packet = (packets.next() catch |err| switch (err) {
            // One packet is dropped, and what follows it read (§12.2).
            error.Truncated, error.NoFixedBit, error.NoSample, error.OtherDestination, error.EmptyRetryToken, error.NoVersions, error.ConnectionIdTooLong => {
                state.unreadable += 1;
                if (state.trace) |trace| trace.dropped(.{}, null, from, if (err == error.OtherDestination) .connection_unknown else .invalid);
                continue;
            },
        }) orelse break;
        const outcome: Outcome = switch (packet) {
            .sealed => |*sealed| receiveSealed(state, sealed, &arrival) catch |err| blk: {
                state.fail(err);
                break :blk .opened;
            },
            .retry => |*retry| receiveRetry(state, retry) catch |err| blk: {
                state.fail(err);
                break :blk .dropped;
            },
            .negotiation => |*negotiation| receiveNegotiation(state, negotiation),
            .unsupported => .dropped,
        };
        if (state.trace) |trace| if (outcome == .dropped and packet != .sealed) trace.dropped(.ofOther(&packet), null, from, if (packet == .unsupported) .unsupported else .rejected);
        if (outcome == .opened) is_opened = true;
    }
    if (!is_opened) checkReset(state, datagram);
}

/// A datagram nothing of opened may be the peer's word that it knows nothing of the connection (§10.3.1). Opening
/// leaves its last bytes as they came.
fn checkReset(state: *State, datagram: []const u8) void {
    const least = 5 + wire.ResetToken.len;
    if (!state.lifetime.isAlive() or datagram.len < least) return;
    if (!state.ids.isReset(datagram[datagram.len - wire.ResetToken.len ..][0..wire.ResetToken.len])) return;
    state.lifetime.drain(state.now, .reset, "", state.probeTimeout());
    state.endDatagrams();
}

fn receiveSealed(state: *State, sealed: *const Sealed, arrival: *const Arrival) Fault.Error!Outcome {
    if (!isForUs(state, sealed, arrival.len)) return drop(state, sealed, arrival, .invalid);
    const space = sealed.type.space();
    switch (readiness(state, sealed)) {
        .now => {},
        .later => {
            const waiting = state.too_soon.len();
            try state.keepForLater(sealed.bytes, arrival.*);
            if (state.too_soon.len() == waiting) return drop(state, sealed, arrival, .keys_unavailable);
            if (state.trace) |trace| trace.buffered(sealed.type, sealed.bytes.len);
            return .dropped;
        },
        .never => return drop(state, sealed, arrival, .keys_unavailable),
    }
    const acks = state.acks.getPtr(space);
    if (sealed.type == .initial) listen(state, sealed);
    const keep = state.probeTimeout().saturatingMul(Keyring.kept_timeouts);
    const opened = try state.keyring.open(state.now, sealed, acks.largest(), keep) orelse return drop(state, sealed, arrival, .decryption_failure);
    if (acks.isDuplicate(opened.number)) {
        _ = drop(state, sealed, arrival, .duplicate);
        if (sealed.type == .one_rtt) state.heardTwice(opened.number.int(), arrival);
        return .opened;
    }
    try opened.unmasked.checkReserved();
    if (state.trace) |trace| trace.received(.{ .sealed = sealed, .unmasked = &opened.unmasked, .number = opened.number, .payload = opened.payload, .from = .{ .address = &arrival.from, .via = arrival.via }, .was_kept = arrival.at.compare(state.now) == .lt });
    noteSource(state, sealed);
    noteVersion(state, sealed);
    // Only the client has the Handshake keys, and it has them from an address that is its own (§8.1).
    if (state.role == .server and sealed.type == .handshake) {
        state.path.is_validated = true;
        state.discard(.initial);
    }
    state.lifetime.heard(state.now);
    if (sealed.type == .one_rtt) try state.cameFrom(arrival, numberOf(state, sealed));
    const had = try readFrames(state, sealed, opened.payload, arrival);
    if (!state.lifetime.isAlive()) return .opened;
    if (!had.is_whole) {
        // Its sender takes it for lost and sends the rest again, in a packet of another number.
        acks.withhold(opened.number);
        return .opened;
    }
    const is_newest = if (acks.largest()) |largest| opened.number.order(largest) == .gt else true;
    if (sealed.type == .one_rtt and is_newest and !had.only_probes) try state.move(arrival, opened.number.int());
    acks.record(opened.number, state.now, had.eliciting, if (space == .application) State.ack_delay else time.zero);
    acks.noteMark(state.now, arrival.mark);
    // The wait for keys is in what the peer is told of the delay (§13.2.5).
    acks.cameAt(opened.number, arrival.at);
    try goOn(state);
    return .opened;
}

/// Tells the trace of a packet nothing is done with.
fn drop(state: *State, sealed: *const Sealed, arrival: *const Arrival, why: Trace.Drop) Outcome {
    if (state.trace) |trace| trace.dropped(.of(sealed), sealed.bytes.len, &arrival.from, why);
    return .dropped;
}

fn readiness(state: *const State, sealed: *const Sealed) Readiness {
    const keyring = &state.keyring;
    return switch (sealed.type) {
        // A server that goes over to another version still reads the one its client began in, until that has heard of it.
        .initial => if (state.role == .server)
            if (keyring.canReadInitial(versionOf(sealed))) .now else .never
        else if (keyring.canRead(.initial) and state.handshaking.admits(keyring, versionOf(sealed))) .now else .never,
        // All but the first flight is in the version that was settled (RFC 9369 §4.1).
        .handshake => if (!state.handshaking.admits(keyring, versionOf(sealed)))
            .never
        else if (keyring.canRead(.handshake)) .now else if (state.is_confirmed) .never else .later,
        // They wait until the client has proven itself, though a server has their keys before (RFC 9001 §5.7).
        .one_rtt => if (state.agreed != null) .now else .later,
        // They may overtake the hello that says what they are sealed with, and only then. They stay in the version the client
        // began in.
        .zero_rtt => if (versionOf(sealed) != keyring.original)
            .never
        else if (keyring.canReadEarly()) .now else if (state.handshaking.awaitsEarly()) .later else .never,
    };
}

fn versionOf(sealed: *const Sealed) wire.SpokenVersion {
    return sealed.version orelse aegis.assert.never("a long header says its version");
}

/// Whether the packet can be this connection's, by what stands in the clear.
fn isForUs(state: *const State, sealed: *const Sealed, datagram_len: usize) bool {
    // A client sends them, and nobody else (§5.6).
    if (sealed.type == .zero_rtt and state.role == .client) return false;
    if (sealed.type == .one_rtt) return state.local_ids.numberOf(&sealed.destination) != null;
    if (sealed.type == .initial) {
        if (state.role == .client and sealed.token.len > 0) return false;
        if (state.role == .server and datagram_len < wire.packet.min_initial_datagram) return false;
    }
    if (state.peer_source) |*source| if (!sealed.source.eql(source)) return false;
    if (sealed.destination.eql(&state.local_id)) return true;
    // Until the client has heard from the server it sends to the id it chose, or to the Retry's.
    const is_first_flight = sealed.type == .initial or sealed.type == .zero_rtt;
    return state.role == .server and is_first_flight and sealed.destination.eql(state.firstId());
}

/// The number of the id of this end's that a 1-RTT packet came to.
fn numberOf(state: *const State, sealed: *const Sealed) LocalIds.Number {
    return state.local_ids.numberOf(&sealed.destination) orelse aegis.assert.never("a packet to another id is not opened");
}

/// The first packet of the peer's that opens says the id it is sent to by (§7.2).
fn noteSource(state: *State, sealed: *const Sealed) void {
    if (sealed.type == .one_rtt or state.peer_source != null) return;
    state.peer_source = sealed.source;
    state.ids.setFirst(sealed.source);
}

/// Makes the keys for a first packet of the server's in another version than this end, a client, began in.
fn listen(state: *State, sealed: *const Sealed) void {
    const version = versionOf(sealed);
    if (!state.keyring.canReadInitial(version)) state.keyring.listen(state.role, version, state.firstId());
}

/// A client goes over to the version of the server's first packet that is not in the one it began in (RFC 9369 §4.1).
fn noteVersion(state: *State, sealed: *const Sealed) void {
    if (state.role == .server or sealed.type != .initial) return;
    const version = versionOf(sealed);
    if (version == state.keyring.version) return;
    state.keyring.goOver(.client, version, state.firstId());
    state.handshaking.is_settled = true;
}

/// What a packet may have set in motion: the handshake, and with its keys the packets that came too soon.
fn goOn(state: *State) Fault.Error!void {
    if (state.agreed == null or state.handshaking.hasInput()) try state.drive();
    for (0..state.too_soon.len()) |_| {
        // A packet read below may have gone on with the others itself.
        if (state.too_soon.len() == 0) return;
        const kept = state.too_soon.remove(0) catch aegis.assert.never("one is left");
        defer state.gpa.free(kept.bytes);
        var packets: wire.packet.Packets = .init(kept.bytes, .clamp(state.local_id.len()));
        const packet = (packets.next() catch aegis.assert.never("the packet was read once")) orelse continue;
        // One that has to wait on is kept again.
        _ = try receiveSealed(state, &packet.sealed, &kept.arrival);
        if (!state.lifetime.isAlive()) return;
    }
}

/// What a packet's frames say of it: whether it asks for an ACK, whether it does nothing but try a path (§9.1), and whether
/// there was room for all its data.
const Had = struct { eliciting: bool = false, only_probes: bool = true, is_whole: bool = true };

/// Reads a packet's frames, `payload`.
fn readFrames(state: *State, sealed: *const Sealed, payload: []const u8, arrival: *const Arrival) Fault.Error!Had {
    const in = sealed.type;
    var frames: wire.Frames = .init(payload, .{
        .in = in,
        .receiver = state.role,
        .max_datagram_frame_size = state.max_datagram_frame_size,
        .takes_reset_stream_at = state.streams.limits.reset_at,
    });
    errdefer state.fault_frame = frames.type;
    var had: Had = .{};
    while (try frames.next()) |frame| {
        if (frames.type.isAckEliciting()) had.eliciting = true;
        switch (frame) {
            .padding, .path_challenge, .path_response, .new_connection_id => {},
            else => had.only_probes = false,
        }
        switch (frame) {
            .connection_close => |*end| {
                state.lifetime.drain(state.now, .{ .peer = end.cause }, end.reason, state.probeTimeout());
                state.endDatagrams();
                return had;
            },
            .padding, .ping => {},
            .ack => |*ack| try receiveAck(state, in.space(), ack, arrival),
            .crypto => |*crypto| if (!try state.handshaking.receive(state.gpa, in.space(), crypto)) {
                had.is_whole = false;
            },
            .stream => |*data| if (!try state.streams.onStream(state.gpa, state.now, data)) {
                had.is_whole = false;
            },
            .handshake_done => state.confirm(),
            // The answer goes where the challenge came from (§8.2.2).
            .path_challenge => |data| if (state.pathAt(&arrival.from, arrival.via)) |path| {
                path.challenge(data);
                state.askBack(path);
            },
            .path_response => |*data| try state.heardResponse(data),
            // As long as packets sent before may come after: three probe timeouts.
            .retire_connection_id => |sequence| {
                try state.local_ids.giveUp(state.now, @fromBackingInt(sequence), numberOf(state, sealed), state.probeTimeout().saturatingMul(3));
            },
            else => try readApplicationFrame(state, &frame, arrival.told),
        }
    }
    return had;
}

fn readApplicationFrame(state: *State, frame: *const wire.Frame, at: Instant) Fault.Error!void {
    const gpa = state.gpa;
    const streams = &state.streams;
    switch (frame.*) {
        .reset_stream => |reset| try streams.onReset(gpa, state.now, reset),
        .reset_stream_at => |reset| try streams.onResetAt(gpa, state.now, reset),
        .stop_sending => |stop| try streams.onStop(gpa, state.now, stop),
        .max_data => |maximum| streams.onMaxData(maximum),
        .max_stream_data => |limit| try streams.onMaxStreamData(gpa, state.now, limit),
        .max_streams => |limit| streams.raise(limit.direction, limit.maximum),
        .stream_data_blocked => |limit| try streams.onStreamDataBlocked(gpa, state.now, limit),
        .datagram => |message| {
            try state.datagrams.receive(gpa, at, message.data);
            state.news.datagrams = true;
        },
        .new_connection_id => |*new| try state.takeId(new),
        .new_token => |token| state.takeToken(token),
        // The peer says what this end can see for itself.
        .data_blocked, .streams_blocked => {},
        .padding, .ping, .ack, .crypto, .stream, .connection_close, .handshake_done => aegis.assert.never("`readFrames` takes these"),
        .path_challenge, .path_response, .retire_connection_id => aegis.assert.never("and these"),
    }
}

fn receiveAck(state: *State, space: Space, ack: *const wire.ack.Ack, arrival: *const Arrival) Fault.Error!void {
    const held = if (space == .application and state.is_confirmed) blk: {
        const agreed = &state.agreed.?;
        const said = ack.delay(agreed.ack_delay_exponent).convertClamped(.nanosecond, i64, .exact);
        break :blk time.shorter(said, state.peerDelay());
    } else time.zero;
    // The server has the client's packets of this level, so it knows the address (RFC 9002 §6.2.2.1).
    if (space == .handshake) state.is_seen = true;
    const before = state.recovery.largestAcknowledged(space);
    try state.recovery.acknowledge(state.gpa, state.now, space, ack, held, state.situation(state.spare()), state);
    if (state.trace) |trace| measures.note(trace, &state.recovery);
    if (space != .application) return;
    state.keyring.acknowledged(ack.largest);
    const is_news = if (before) |last| ack.largest.order(last) == .gt else true;
    if (is_news and state.path.isAt(&arrival.from, arrival.via)) state.answered();
}

/// A server asks for a token before it does anything (§17.2.5). One Retry is taken, and none after another packet of
/// the server's.
fn receiveRetry(state: *State, retry: *const wire.packet.Retry) Fault.Error!Outcome {
    if (state.role == .server or state.retry != null or state.peer_source != null) return .dropped;
    if (!retry.destination.eql(&state.local_id) or retry.source.eql(&state.original)) return .dropped;
    if (retry.token.len > State.max_token or retry.version != state.keyring.original) return .dropped;
    const expected = cloak.tls.quic.retry.tag(Keyring.ciphersOf(retry.version), state.original.slice(), retry.covered) catch |err| switch (err) {
        error.InvalidConnectionId => aegis.assert.never("an id has 20 bytes at most in both versions"),
    };
    if (!aegis.secret.equal(wire.packet.tag_len, &expected, retry.tag).declassify("a Retry with a bad tag is dropped")) return .dropped;
    if (state.trace) |trace| trace.receivedRetry(retry);
    // It takes the place of an earlier connection's (§8.1.3).
    state.token = .init;
    state.token.appendSlice(retry.token) catch aegis.assert.never("the token's length was checked, and there is one Retry");
    state.retry = retry.source;
    state.ids.setFirst(retry.source);
    state.keyring.installInitial(.client, retry.version, &retry.source);
    // The hello goes again, in packets whose numbers go on (§17.2.5.3).
    state.recovery.discard(state.gpa, state.now, .initial);
    try state.handshaking.restart(state.gpa, .initial);
    // It is no word on early data. The packets that held some were most likely dropped (§17.2.3).
    if (state.keyring.sealsEarly()) try state.recovery.resend(state.gpa, state.now, state);
    return .opened;
}

/// The server does not speak the version this end began in. A packet that names it is a mistake or a lie, and one after
/// another packet of the server's comes too late (§6.2). An attempt that such a packet led to takes no other (RFC 9368 §4).
fn receiveNegotiation(state: *State, negotiation: *const wire.invariant.Negotiation) Outcome {
    if (state.role == .server or state.peer_source != null or state.retry != null) return .dropped;
    if (!std.mem.eql(u8, negotiation.destination, state.local_id.slice())) return .dropped;
    if (!std.mem.eql(u8, negotiation.source, state.original.slice())) return .dropped;
    const versions = &state.handshaking.versions;
    if (versions.is_second or negotiation.versions.contains(versions.original.number())) return .dropped;
    var offered: wire.VersionOrder = .{};
    var listed = negotiation.versions;
    while (listed.next()) |version| if (version.spoken()) |spoken| {
        _ = offered.add(spoken);
    };
    const version = versions.own.choose(&offered);
    if (state.trace) |trace| trace.receivedVersions(negotiation, version);
    state.lifetime.end(if (version) |other| .{ .other_version = other } else .no_common_version);
    if (version != null) state.passTrace();
    state.endDatagrams();
    return .opened;
}
