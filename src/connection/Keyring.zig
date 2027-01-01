//! The keys a connection's packets are sealed and opened with (RFC 9001): which key a packet has, when a key is made
//! and when it is erased, key phases, and how often a key may be used. The ciphers are cloak's.
//!
//! Each version of QUIC makes its keys by other constants (RFC 9369 §3.3). A connection that goes over to another version
//! while its handshake lasts has the keys of Initial packets of both for a while, those of early data of the version it
//! began in, and all others of the version it goes on in.
//!
//! It is used where it lies: keys are not copied.
const std = @import("std");
const aegis = @import("aegis");
const cloak = @import("cloak");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Trace = @import("../qlog/Trace.zig");
const Keys = cloak.tls.quic.Keys;
const Instant = time.Instant;
const Span = time.Span;
const PacketNumber = wire.PacketNumber;
const Space = wire.packet_number.Space;
const Packet = wire.packet;
const Spoken = wire.SpokenVersion;

pub const Suite = Keys.Suite;
pub const Direction = cloak.tls.quic.Handshake.Direction;

/// How many probe timeouts the keys of the last phase are kept, for packets that come late (§6.5).
pub const kept_timeouts = 3;

const Slot = struct {
    keys: Keys = undefined,
    is_live: bool = false,

    fn drop(slot: *Slot) void {
        if (slot.is_live) slot.keys.deinit();
        slot.is_live = false;
    }

    /// Makes `into` the keys of the phase after this one's.
    fn follow(slot: *const Slot, into: *Slot) void {
        into.drop();
        slot.keys.next(&into.keys);
        into.is_live = true;
    }
};

const Pair = struct { read: Slot = .{}, write: Slot = .{} };

/// The version packets are sent in, early ones apart, and keys are made for.
version: Spoken = .v1,
/// The version the client began in, which early data stays in (RFC 9369 §4.1).
original: Spoken = .v1,
/// What Initial packets are opened with, by their version, and what they are sealed with.
initial_reads: std.enums.EnumArray(Spoken, Slot) = .initFill(.{}),
initial_write: Slot = .{},
/// A client's early data (§5.6): one end seals with it and the other opens.
early: Pair = .{},
handshake: Pair = .{},
/// The keys 1-RTT packets are opened with: of the last phase, this one and the next. `turn` is where this one lies.
reads: [3]Slot = @splat(.{}),
turn: usize = 0,
/// The keys they are sealed with, and the place of the next phase's.
writes: [2]Slot = @splat(.{}),
phase: u1 = 0,
suite: ?Suite = null,
/// The lowest and the highest number that opened in this phase.
opened_from: ?u62 = null,
opened_to: ?u62 = null,
/// Whether an ACK of a packet of this phase has gone: only then may the peer change keys again. The first change needs
/// none, once the handshake is confirmed (§6.1).
is_answered: bool = true,
/// The first number sealed in this phase, and whether the peer has acknowledged that or a later one.
sealed_from: ?u62 = null,
is_acknowledged: bool = false,
/// How many packets were sealed in this phase.
sealed: u64 = 0,
/// How many did not open, since the connection began.
refused: u64 = 0,
/// When the last phase's keys go, and that for early data.
previous_until: ?Instant = null,
early_until: ?Instant = null,
trace: ?*Trace = null,

const Keyring = @This();

pub fn deinit(keyring: *Keyring) void {
    keyring.discard(.initial);
    keyring.discard(.handshake);
    keyring.discard(.application);
    keyring.* = undefined;
}

/// Makes the Initial keys of the version the client begins in, from the id its first packet went to, or its first after a
/// Retry.
pub fn installInitial(keyring: *Keyring, role: wire.Role, version: Spoken, id: *const wire.ConnectionId) void {
    keyring.discard(.initial);
    keyring.original = version;
    keyring.goOver(role, version, id);
}

/// Goes on in `version`: Initial packets are sealed for it from here on, and the keys to come are made for it. Those of the
/// version before still open, for what comes late and for a client that has not heard of it (RFC 9369 §4.1).
pub fn goOver(keyring: *Keyring, role: wire.Role, version: Spoken, id: *const wire.ConnectionId) void {
    keyring.version = version;
    keyring.initial_write.drop();
    initInitial(&keyring.initial_write, role, version, id);
    keyring.listen(role, version, id);
    const trace = keyring.trace orelse return;
    if (keyring.hasGoneOver()) trace.versionIs(version);
    trace.initialKeys();
}

/// Whether the connection goes on in another version than it began in.
pub fn hasGoneOver(keyring: *const Keyring) bool {
    return keyring.version != keyring.original;
}

/// Makes the keys that Initial packets of `version` are opened with, where they are not here yet.
pub fn listen(keyring: *Keyring, role: wire.Role, version: Spoken, id: *const wire.ConnectionId) void {
    const slot = keyring.initial_reads.getPtr(version);
    if (!slot.is_live) initInitial(slot, role.peer(), version, id);
}

fn initInitial(slot: *Slot, sender: wire.Role, version: Spoken, id: *const wire.ConnectionId) void {
    slot.keys.initInitial(ciphersOf(version), if (sender == .client) .client else .server, id.slice()) catch |err| switch (err) {
        error.InvalidConnectionId => aegis.assert.never("an id has 20 bytes at most in both versions"),
    };
    slot.is_live = true;
}

/// The version as cloak names it.
pub fn ciphersOf(version: Spoken) cloak.tls.quic.Version {
    return switch (version) {
        .v1 => .v1,
        .v2 => .v2,
    };
}

/// Makes the keys of a secret the handshake gave.
pub fn install(keyring: *Keyring, space: Space, direction: Direction, suite: Suite, secret: []const u8) void {
    const slot = switch (space) {
        .initial => aegis.assert.never("the handshake gives no Initial secret"),
        .handshake => if (direction == .read) &keyring.handshake.read else &keyring.handshake.write,
        .application => if (direction == .read) &keyring.reads[keyring.turn] else &keyring.writes[keyring.phase],
    };
    slot.drop();
    slot.keys.init(ciphersOf(keyring.version), suite, secret);
    slot.is_live = true;
    if (keyring.trace) |trace| trace.keysSet(if (direction == .write) .sending else .receiving, if (space == .handshake) .handshake_secret else .@"1rtt_secret");
    if (space != .application) return;
    keyring.suite = suite;
    // No early packet goes after one of these (§5.6).
    if (direction == .write) keyring.early.write.drop();
    if (keyring.trace) |trace| if (direction == .write and !keyring.canReadEarly()) trace.keysDiscarded(.@"0rtt_secret");
    // Made before a packet asks for them, so that the time it takes tells nobody that the phase changed (§6.3).
    if (direction == .read) slot.follow(keyring.nextRead()) else slot.follow(&keyring.writes[keyring.phase ^ 1]);
}

/// Makes the key of early data, which a client writes with and a server reads with.
pub fn installEarly(keyring: *Keyring, direction: Direction, suite: Suite, secret: []const u8) void {
    const slot = if (direction == .read) &keyring.early.read else &keyring.early.write;
    slot.drop();
    slot.keys.init(ciphersOf(keyring.original), suite, secret);
    slot.is_live = true;
    if (keyring.trace) |trace| trace.keysSet(if (direction == .write) .sending else .receiving, .@"0rtt_secret");
    keyring.suite = suite;
}

/// Erases it.
pub fn discardEarly(keyring: *Keyring) void {
    keyring.early.read.drop();
    keyring.early.write.drop();
    if (keyring.trace) |trace| trace.keysDiscarded(.@"0rtt_secret");
    keyring.early_until = null;
}

pub fn canReadEarly(keyring: *const Keyring) bool {
    return keyring.early.read.is_live;
}

/// Whether packets of the application's space go sealed as early data.
pub fn sealsEarly(keyring: *const Keyring) bool {
    return keyring.early.write.is_live;
}

/// Erases a space's keys. Packets of it are neither read nor written from here on.
pub fn discard(keyring: *Keyring, space: Space) void {
    switch (space) {
        .initial => {
            for (&keyring.initial_reads.values) |*slot| slot.drop();
            keyring.initial_write.drop();
            if (keyring.trace) |trace| trace.keysDiscarded(.initial_secret);
        },
        .handshake => {
            keyring.handshake.read.drop();
            keyring.handshake.write.drop();
            if (keyring.trace) |trace| trace.keysDiscarded(.handshake_secret);
        },
        .application => {
            keyring.discardEarly();
            for (&keyring.reads) |*slot| slot.drop();
            for (&keyring.writes) |*slot| slot.drop();
            if (keyring.trace) |trace| trace.keysDiscarded(.@"1rtt_secret");
        },
    }
}

/// Whether an Initial packet of `version` can be opened.
pub fn canReadInitial(keyring: *const Keyring, version: Spoken) bool {
    return keyring.initial_reads.getPtrConst(version).is_live;
}

/// Whether packets of a space can be opened, early ones left aside: `canReadEarly`.
pub fn canRead(keyring: *const Keyring, space: Space) bool {
    return switch (space) {
        .initial => keyring.canReadInitial(keyring.version),
        .handshake => keyring.handshake.read.is_live,
        .application => keyring.reads[keyring.turn].is_live,
    };
}

pub fn canWrite(keyring: *const Keyring, space: Space) bool {
    return switch (space) {
        .initial => keyring.initial_write.is_live,
        .handshake => keyring.handshake.write.is_live,
        .application => keyring.writes[keyring.phase].is_live or keyring.sealsEarly(),
    };
}

fn nextRead(keyring: *Keyring) *Slot {
    return &keyring.reads[(keyring.turn + 1) % 3];
}

fn previousRead(keyring: *Keyring) *Slot {
    return &keyring.reads[(keyring.turn + 2) % 3];
}

/// A packet that opened.
pub const Opened = struct { number: PacketNumber, unmasked: Packet.Unmasked, payload: []const u8 };

pub const OpenError = error{ KeyUpdateRefused, CipherWornOut };

/// Opens a packet in place. Its keys are here: `canRead`, `canReadEarly`, and of its version `canReadInitial`. Null where it
/// does not open: it is somebody else's, and dropped. `largest` is the largest number received in its space, `keep` how long
/// the last phase's keys stay where this packet begins a new one.
pub fn open(keyring: *Keyring, now: Instant, sealed_packet: *const Packet.Sealed, largest: ?PacketNumber, keep: Span) OpenError!?Opened {
    const header_keys = switch (sealed_packet.type) {
        .initial => keyring.initial_reads.getPtr(sealed_packet.version orelse aegis.assert.never("a long header says its version")),
        .zero_rtt => &keyring.early.read,
        .handshake => &keyring.handshake.read,
        .one_rtt => &keyring.reads[keyring.turn],
    };
    const mask = header_keys.keys.mask(sealed_packet.sample());
    const unmasked = sealed_packet.unmask(&mask);
    const number = wire.packet_number.restore(unmasked.number, largest);
    // One key is tried: a packet that did not open is garbled, and a second try would tell the two apart by its time.
    const slot = if (sealed_packet.type == .one_rtt) keyring.readerOf(&unmasked, number) else header_keys;
    const payload = slot.keys.open(.{ .number = number.int(), .header = unmasked.header, .sealed = unmasked.payload }) catch |err| switch (err) {
        error.AuthenticationFailed => {
            if (sealed_packet.type != .initial) keyring.refused += 1;
            if (keyring.refused >= integrityLimit(keyring.suite)) return error.CipherWornOut;
            return null;
        },
    };
    if (sealed_packet.type == .one_rtt) try keyring.noteOpened(now, slot, number.int(), keep);
    return .{ .number = number, .unmasked = unmasked, .payload = payload };
}

/// The keys of a 1-RTT packet, by its phase and its number (§6.3): one of the other phase is of the last where it was
/// numbered before this one began, else of the next.
fn readerOf(keyring: *Keyring, unmasked: *const Packet.Unmasked, number: PacketNumber) *Slot {
    if (unmasked.keyPhase() == keyring.phase) return &keyring.reads[keyring.turn];
    const is_earlier = if (keyring.opened_from) |from| number.int() < from else true;
    const previous = keyring.previousRead();
    return if (previous.is_live and is_earlier) previous else keyring.nextRead();
}

fn noteOpened(keyring: *Keyring, now: Instant, slot: *Slot, number: u62, keep: Span) error{KeyUpdateRefused}!void {
    // The client sends no early packet any more: what comes of them was overtaken (§4.9.3).
    if (keyring.canReadEarly() and keyring.early_until == null) keyring.early_until = now.saturatingAdd(keep);
    if (slot == keyring.previousRead()) return;
    if (slot == keyring.nextRead()) {
        // The peer changed keys. Not a second time before it heard that the first worked, nor for a number below this
        // phase's (§6.2, §6.4).
        if (!keyring.is_answered or number < (keyring.opened_to orelse 0)) return error.KeyUpdateRefused;
        keyring.advance();
        if (keyring.trace) |trace| trace.keysAdvanced(.remote_update);
    }
    if (keyring.opened_from == null and keyring.previousRead().is_live) keyring.previous_until = now.saturatingAdd(keep);
    keyring.opened_from = @min(keyring.opened_from orelse number, number);
    keyring.opened_to = @max(keyring.opened_to orelse number, number);
}

/// Both directions go on to the next phase.
fn advance(keyring: *Keyring) void {
    keyring.previousRead().drop();
    keyring.turn = (keyring.turn + 1) % 3;
    keyring.reads[keyring.turn].follow(keyring.nextRead());
    const last = &keyring.writes[keyring.phase];
    keyring.phase ^= 1;
    keyring.writes[keyring.phase].follow(last);
    keyring.opened_from = null;
    keyring.opened_to = null;
    keyring.is_answered = false;
    keyring.sealed_from = null;
    keyring.is_acknowledged = false;
    keyring.sealed = 0;
    keyring.previous_until = null;
}

/// Whether this end may change keys: the peer has acknowledged a packet of this phase, and the last phase's keys are
/// gone (§6.1, §6.5). The handshake has to be confirmed, which is the caller's to know.
pub fn canUpdate(keyring: *Keyring) bool {
    return keyring.canWrite(.application) and keyring.is_acknowledged and !keyring.previousRead().is_live;
}

/// Changes keys. `canUpdate` said yes.
pub fn update(keyring: *Keyring) void {
    aegis.assert.invariant(keyring.canUpdate(), "keys change only once the last change is acknowledged");
    keyring.advance();
    if (keyring.trace) |trace| trace.keysAdvanced(.local_update);
}

/// Whether so many packets were sealed in this phase that it is time for the next: seven eighths of the limit.
pub fn isWorn(keyring: *const Keyring) bool {
    const limit = confidentialityLimit(keyring.suite);
    return keyring.sealed >= limit - limit / 8;
}

/// Seals a packet and protects its header. It is a space's whose keys are here, and `number` was never used in it.
pub fn seal(keyring: *Keyring, finished: *const Packet.Finished, number: PacketNumber) error{CipherWornOut}!void {
    const slot = switch (finished.type) {
        .initial => &keyring.initial_write,
        .zero_rtt => &keyring.early.write,
        .handshake => &keyring.handshake.write,
        .one_rtt => &keyring.writes[keyring.phase],
    };
    aegis.assert.invariant(slot.is_live, "a packet is sealed with keys that are here");
    // Early ones are no more than the first window: no ACK of them comes before the other keys.
    if (finished.type == .one_rtt) {
        if (keyring.sealed >= confidentialityLimit(keyring.suite)) return error.CipherWornOut;
        keyring.sealed += 1;
        if (keyring.sealed_from == null) keyring.sealed_from = number.int();
    }
    slot.keys.seal(.{ .number = number.int(), .header = finished.header(), .payload = finished.payload(), .tag = finished.tag() });
    const mask = slot.keys.mask(finished.sample());
    finished.mask(&mask);
}

/// An ACK of 1-RTT packets went, whose largest number was `largest`.
pub fn answered(keyring: *Keyring, largest: PacketNumber) void {
    const from = keyring.opened_from orelse return;
    if (largest.int() >= from) keyring.is_answered = true;
}

/// The peer acknowledged the 1-RTT packet `largest`.
pub fn acknowledged(keyring: *Keyring, largest: PacketNumber) void {
    const from = keyring.sealed_from orelse return;
    if (largest.int() >= from) keyring.is_acknowledged = true;
}

/// When `expire` has something to do.
pub fn deadline(keyring: *const Keyring) ?Instant {
    return time.earliest(keyring.previous_until, keyring.early_until);
}

/// Erases the last phase's keys, and that for early data, once their time is over.
pub fn expire(keyring: *Keyring, now: Instant) void {
    if (time.isPast(keyring.early_until, now)) keyring.discardEarly();
    if (!time.isPast(keyring.previous_until, now)) return;
    keyring.previousRead().drop();
    if (keyring.trace) |trace| trace.oldKeysDiscarded();
    keyring.previous_until = null;
}

/// How many packets one key seals (RFC 9001 §6.6 and appendix B). ChaCha20-Poly1305 has no limit a connection reaches.
fn confidentialityLimit(suite: ?Suite) u64 {
    return switch (suite orelse return std.math.maxInt(u64)) {
        .aes_128_gcm_sha256, .aes_256_gcm_sha384 => 1 << 23,
        .aes_128_ccm_sha256 => ccm_limit,
        .chacha20_poly1305_sha256 => std.math.maxInt(u64),
    };
}

/// How many packets may fail to open in a connection.
fn integrityLimit(suite: ?Suite) u64 {
    return switch (suite orelse return std.math.maxInt(u64)) {
        .aes_128_gcm_sha256, .aes_256_gcm_sha384 => 1 << 52,
        .aes_128_ccm_sha256 => ccm_limit,
        .chacha20_poly1305_sha256 => 1 << 36,
    };
}

/// 2^21.5, rounded down.
const ccm_limit = 2_965_820;
