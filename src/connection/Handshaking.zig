//! The handshake (RFC 9001 §4): cloak's TLS, the bytes of its messages in CRYPTO frames at three levels, the secrets it
//! gives to the keyring, and both ends' transport parameters.
//!
//! It is used where it lies: cloak reads this end's parameters from it.
const std = @import("std");
const aegis = @import("aegis");
const cloak = @import("cloak");
const wire = @import("../wire.zig");
const Keyring = @import("Keyring.zig");
const SendBuffer = @import("SendBuffer.zig");
const Assembler = @import("Assembler.zig");
const Builder = @import("Builder.zig");
const Fault = @import("Fault.zig");
const Range = @import("Ranges.zig").Range;
const Allocator = std.mem.Allocator;
const Space = wire.packet_number.Space;
const ConnectionId = wire.ConnectionId;
const Tls = cloak.tls.quic.Handshake;
const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;

/// How far ahead of the bytes that are missing a CRYPTO frame may reach (RFC 9000 §7.5 asks for 4096 at least). A
/// chain of certificates has to fit.
pub const max_ahead = 64 * 1024;
/// The same for a client's hello, which comes from an address nobody has proven: one datagram makes a server keep no more.
pub const max_hello_ahead = 16 * 1024;
/// The most random bytes one step of the handshake asks for.
const max_entropy = 1024;
/// The longest `EarlyData.context`.
pub const max_context = 128;

pub const Request = Tls.Request;
pub const Answer = Tls.Answer;
pub const Info = Tls.Info;
pub const InitError = Tls.InitError || wire.Parameters.Invalid;

/// By what a server takes early data. It needs `tickets` in its TLS options.
pub const EarlyData = struct {
    /// Says of each first message whether it is new. One for all of a server's connections, and it outlasts them.
    guard: *cloak.tls.quic.ReplayGuard,
    /// What the program's protocol was set to, where a client goes by that before it hears of it, as HTTP/3's settings. It is
    /// sealed into the tickets, `max_context` bytes at most, and early data is refused where it has changed since.
    context: []const u8 = "",
    /// Whether it is taken from an address nothing has proven yet, neither the token of an earlier connection nor that of a
    /// Retry. Without the word a client there is refused it as by the guard, which is not asked: the handshake goes on, and
    /// its new session is as good for early data as any.
    ///
    /// To refuse costs a client that changed its network since, or has no token left, one round trip. To take it lets whoever
    /// was here once write any address on a copy of its first words, or on many of its own: each such address, which nobody
    /// may hold, has a connection, its streams and what the program does with them for as long as a handshake may take.
    takes_unproven: bool = false,
};

/// What a server seals its tickets with.
pub const TicketKeys = cloak.tls.TicketKeys;

/// The versions of a connection as it begins (RFC 9368).
pub const Versions = struct {
    /// Those this end speaks, the one it likes best first.
    own: wire.VersionOrder,
    /// The one of them the client's first packet is in.
    original: wire.SpokenVersion,
    /// Whether a client begins in that one because of the versions a server listed, which it then holds the server to.
    is_second: bool = false,
};

/// What cloak needs to know, for either role. `parameters` is left empty, and so is what cloak itself is told of early data:
/// the connection fills both in.
pub const Terms = union(wire.Role) {
    client: struct {
        tls: Tls.Options,
        /// Whether data may go before the handshake is done, and sessions are kept for that.
        early: bool,
    },
    server: struct {
        /// Its `tickets` are those of version 1.
        tls: Tls.ServerOptions,
        tickets_v2: ?*TicketKeys,
        early: ?EarlyData,
        /// Whether the client's address is proven by what its first packet brought.
        is_proven: bool,
    },
};

/// How far early data has come.
pub const Early = enum {
    /// There is none, or a server has not seen whether there is.
    none,
    /// A client may send it: it has the key, and remembers the limits.
    offered,
    /// The server takes it.
    taken,
    /// The server takes none of it.
    refused,
};

/// What a session is kept with, by the client in its cache and by the server in the ticket: the length of the server's
/// parameters, those, and the server's `context`.
const Memory = struct {
    parameters: wire.Parameters,
    context: []const u8,

    const max_len = 1 + wire.Parameters.max_remembered_len + max_context;

    fn write(memory: *const Memory, into: *[max_len]u8) []const u8 {
        var w: std.Io.Writer = .fixed(into[1..]);
        memory.parameters.write(&w, .server) catch |err| switch (err) {
            error.WriteFailed => aegis.assert.never("the buffer holds what is remembered"),
            error.ServerOnlyParameter, error.MissingConnectionId, error.PreferredAddressWithoutId, error.ChosenVersionNotListed => aegis.assert.never("it has the two ids, no other address and no version"),
        };
        into[0] = @intCast(w.end); // safe: at most `max_remembered_len`
        w.writeAll(memory.context) catch |err| switch (err) {
            error.WriteFailed => aegis.assert.never("the context's length was checked"),
        };
        return into[0 .. 1 + w.end];
    }

    /// Null for bytes `write` never gave: another version's, or a cache somebody changed.
    fn read(bytes: []const u8) ?Memory {
        if (bytes.len == 0 or bytes[0] > bytes.len - 1) return null;
        const len = bytes[0];
        const parameters: ?wire.Parameters = wire.Parameters.read(bytes[1..][0..len], .server) catch null;
        return .{ .parameters = parameters orelse return null, .context = bytes[1 + len ..] };
    }
};

/// The ids the peer's parameters have to name (RFC 9000 §7.3).
pub const Expected = struct {
    /// The source of the peer's first packet.
    source: ConnectionId,
    /// Where the client sent its first packet, and the source of a Retry. For a client to check.
    original: ConnectionId,
    retry: ?ConnectionId,

    /// The id both ends make the keys of Initial packets from.
    fn firstId(expected: *const Expected) *const ConnectionId {
        return if (expected.retry) |*retry| retry else &expected.original;
    }
};

/// Where the messages after the handshake begin and end. cloak puts messages together itself, and of one it refuses it
/// gives the TLS alert alone; what QUIC says of it depends on what message it was.
const Cut = struct {
    /// The type of the message that is read, how many bytes of its header came, and how many are left of it.
    kind: u8 = 0,
    header: u3 = 0,
    left: u24 = 0,

    const header_len = 4;
    const ticket = 4;
    const certificate_request = 13;

    /// Goes past those of `bytes` that belong to one message, and returns how many they are.
    fn advance(cut: *Cut, bytes: []const u8) usize {
        if (cut.header == header_len and cut.left == 0) cut.* = .{};
        var used: usize = 0;
        while (cut.header < header_len and used < bytes.len) : (used += 1) {
            if (cut.header == 0) cut.kind = bytes[used] else cut.left = (cut.left << 8) | bytes[used];
            cut.header += 1;
        }
        const of_body = @min(cut.left, bytes.len - used);
        cut.left -= @intCast(of_body); // safe: at most `left`
        return used + of_body;
    }
};

/// The bytes of one level, both ways.
const Level = struct { out: SendBuffer = .{}, in: Assembler = .{} };

tls: Tls,
role: wire.Role,
versions: Versions,
/// Whether the version the connection goes on in is known: the keyring's (RFC 9369 §4.1).
is_settled: bool = false,
/// What a client keeps its sessions of version 2 under.
namespace: [Hmac.mac_length]u8 = undefined,
levels: std.enums.EnumArray(Space, Level) = .initFill(.{}),
/// The message of the level `application` that is read.
cut: Cut = .{},
/// This end's parameters, as cloak sends them.
encoded: [wire.Parameters.max_encoded_len]u8 = undefined,
encoded_len: usize = 0,
/// What the peer said of itself. To be relied on once there is an `info`.
peer: ?wire.Parameters = null,
early: Early = .none,
/// The server's limits that a client's early data keeps to.
remembered: ?wire.Parameters = null,
/// What a server's tickets of this handshake have sealed in them: cloak reads it from here.
memory: [Memory.max_len]u8 = undefined,
/// What a server allows now, which early data has to have been sent by, and its program's `context`. Null for a client, and
/// for a server that takes none.
offer: ?Memory = null,
/// Whether a server with an `offer` takes this client's, whatever else speaks for it.
is_open: bool = false,
/// What was agreed, once the peer proved who it is and that it saw the same handshake. It stays whatever comes after, and
/// what it lends lasts as long as this.
info: ?Info = null,

const Handshaking = @This();

/// Makes the handshake in place. `parameters` name `versions.original` as the one chosen.
pub fn init(handshaking: *Handshaking, gpa: Allocator, terms: Terms, versions: *const Versions, parameters: *const wire.Parameters) InitError!void {
    if (!versions.own.contains(versions.original)) return error.InvalidOptions;
    handshaking.* = .{ .tls = undefined, .role = std.meta.activeTag(terms), .versions = versions.* };
    var w: std.Io.Writer = .fixed(&handshaking.encoded);
    parameters.write(&w, handshaking.role) catch |err| switch (err) {
        error.WriteFailed => aegis.assert.never("the buffer holds any parameters"),
        else => |refused| return refused,
    };
    handshaking.encoded_len = w.end;
    switch (terms) {
        .client => |*given| {
            if (given.tls.parameters.len > 0 or given.tls.early_data) return error.InvalidOptions;
            var options = given.tls;
            options.parameters = w.buffered();
            options.early_data = given.early;
            // A session is good for the version it came in alone (RFC 9369 §5).
            if (options.resumption) |*resumption| if (versions.original == .v2) {
                Hmac.create(&handshaking.namespace, resumption.namespace, "jumpgate sessions of QUIC version 2");
                resumption.namespace = &handshaking.namespace;
            };
            handshaking.tls = try Tls.client(gpa, options);
        },
        .server => |*given| {
            if (given.tls.parameters.len > 0 or given.tls.early_data != null) return error.InvalidOptions;
            var options = given.tls;
            options.parameters = w.buffered();
            // Keys that open tickets of both versions would have those of one believed in the other.
            if (given.tickets_v2) |keys| if (given.tls.tickets == keys) return error.InvalidOptions;
            if (versions.original == .v2) options.tickets = given.tickets_v2;
            if (given.early) |*early| if (versions.original == .v1 or options.tickets != null) {
                if (early.context.len > max_context) return error.InvalidOptions;
                handshaking.offer = .{ .parameters = parameters.remembered(), .context = early.context };
                handshaking.is_open = given.is_proven or early.takes_unproven;
                options.early_data = .{ .guard = early.guard, .remembered = handshaking.offer.?.write(&handshaking.memory) };
            };
            handshaking.tls = try Tls.server(gpa, options);
        },
    }
}

pub fn deinit(handshaking: *Handshaking, gpa: Allocator) void {
    handshaking.tls.deinit();
    for (&handshaking.levels.values) |*level| {
        level.out.deinit(gpa);
        level.in.deinit(gpa);
    }
    handshaking.* = undefined;
}

/// Lets go of a level that is over.
pub fn discard(handshaking: *Handshaking, gpa: Allocator, space: Space) void {
    const level = handshaking.levels.getPtr(space);
    level.out.release(gpa);
    level.in.release(gpa);
    level.out = .{};
    level.in = .{};
}

/// Takes a CRYPTO frame. `drive` goes on with what it completed. False where its bytes have to come again: they are in too
/// many pieces.
pub fn receive(handshaking: *Handshaking, gpa: Allocator, space: Space, frame: *const wire.frame.Crypto) Fault.Error!bool {
    const in = &handshaking.levels.getPtr(space).in;
    const end = frame.offset + @as(u62, @intCast(frame.data.len)); // safe: `Frames` refuses one that ends past 2^62-1
    const most: u62 = if (space == .initial and handshaking.role == .server) max_hello_ahead else max_ahead;
    if (end -| in.read > most) return error.CryptoBufferExceeded;
    // A server sends them in the version the connection goes on in, and in no other.
    if (space == .initial and handshaking.role == .client) handshaking.is_settled = true;
    return in.insert(gpa, frame.offset, frame.data);
}

/// Goes on with the handshake as far as it can: until it needs more bytes, or an answer from the application
/// (`request`). `wall` is the calendar's time.
pub fn drive(handshaking: *Handshaking, gpa: Allocator, keyring: *Keyring, random: std.Random, wall: std.Io.Timestamp, expected: *const Expected) Fault.Error!void {
    const tls = &handshaking.tls;
    while (true) {
        if (tls.next()) |event| {
            try handshaking.take(gpa, keyring, event, expected);
            continue;
        }
        if (tls.request()) |asked| {
            const answer_given = switch (asked.service) {
                .entropy => |len| giveEntropy(tls, asked, len, random),
                .time => tls.provide(asked.token, .{ .time = wall }),
                .choose, .verify, .sign => return,
            };
            answer_given catch |err| return faultOf(err);
            continue;
        }
        if (!try handshaking.feed(gpa, keyring)) return;
    }
}

fn giveEntropy(tls: *Tls, asked: Request, len: usize, random: std.Random) Tls.Error!void {
    var bytes: [max_entropy]u8 = undefined;
    defer aegis.secret.wipe(&bytes);
    if (len > bytes.len) return tls.provide(asked.token, .entropy_failed);
    random.bytes(bytes[0..len]);
    return tls.provide(asked.token, .{ .entropy = bytes[0..len] });
}

/// Does what one event of cloak's asks for.
fn take(handshaking: *Handshaking, gpa: Allocator, keyring: *Keyring, event: Tls.Event, expected: *const Expected) Fault.Error!void {
    const tls = &handshaking.tls;
    switch (event) {
        .handshake_data => |data| {
            // A server that says something before it has read the client's parameters, as to ask for another hello, says it in
            // the version the client began in, and that settles it.
            if (data.level == .initial and handshaking.role == .server) handshaking.is_settled = true;
            // After the handshake a server sends tickets alone. Their keys are those of the version the client began in, and
            // they would count as of the one it went over to (RFC 9369 §5).
            if (data.level == .application and keyring.hasGoneOver()) return tls.ack(data.bytes.len);
            try handshaking.levels.getPtr(spaceOf(data.level)).out.write(gpa, data.bytes);
            tls.ack(data.bytes.len);
        },
        .secret => |secret| {
            if (secret.level == .early) {
                // A client that does not know the limits sends nothing.
                if (handshaking.role == .server or handshaking.early == .offered) keyring.installEarly(secret.direction, secret.suite, secret.bytes);
                return tls.ack(0);
            }
            // What cloak did not take of an earlier level belongs to nothing any more (§4.1.3).
            const level = spaceOf(secret.level);
            for (std.enums.values(Space)) |earlier| {
                const is_over = @backingInt(earlier) < @backingInt(level);
                if (is_over and handshaking.levels.getPtrConst(earlier).in.isWaiting()) return error.HandshakeDataMisplaced;
            }
            keyring.install(spaceOf(secret.level), secret.direction, secret.suite, secret.bytes);
            tls.ack(0);
        },
        .peer_parameters => |bytes| {
            const parameters = handshaking.readParameters(bytes, expected) catch |err| {
                tls.rejectParameters(.illegal_parameter);
                return err;
            };
            handshaking.settle(keyring, &parameters, expected) catch |err| {
                tls.rejectParameters(.illegal_parameter);
                return err;
            };
            handshaking.peer = parameters;
            tls.ack(0);
            tls.acceptParameters() catch |err| return faultOf(err);
        },
        .early_offer => |offer| try handshaking.weigh(&offer),
        .early_data => |verdict| {
            tls.ack(0);
            // A client that had nothing to go by sent nothing, whatever the server thinks of it.
            if (handshaking.role == .client and handshaking.early != .offered) return;
            handshaking.early = switch (verdict) {
                .taken => .taken,
                .refused => .refused,
            };
        },
        .authenticated => |info| {
            handshaking.info = info;
            tls.ack(0);
            if (handshaking.role == .client) handshaking.remember();
        },
        .alert => return error.HandshakeFailed,
    }
}

/// Early data is offered under an earlier session. A client learns what it may do by that. A server says whether all the
/// client may do by it still holds here.
fn weigh(handshaking: *Handshaking, offer: *const Tls.EarlyOffer) Fault.Error!void {
    const tls = &handshaking.tls;
    const memory = Memory.read(offer.remembered);
    if (handshaking.role == .client) {
        if (memory) |*known| {
            handshaking.remembered = known.parameters;
            handshaking.early = .offered;
        }
        return tls.ack(0);
    }
    const own = if (handshaking.offer) |*own| own else aegis.assert.never("a server without a guard is offered nothing");
    // What is lent is read before it goes back.
    const does_hold = if (memory) |*sealed| own.parameters.holds(&sealed.parameters) and std.mem.eql(u8, own.context, sealed.context) else false;
    tls.ack(0);
    const answer_given = if (does_hold and handshaking.is_open) tls.allowEarlyData() else tls.refuseEarlyData();
    answer_given catch |err| return faultOf(err);
}

/// Has the sessions of this connection kept with what the server said of itself.
fn remember(handshaking: *Handshaking) void {
    const peer = if (handshaking.peer) |*peer| peer else aegis.assert.never("a server is proven after its parameters came");
    const memory: Memory = .{ .parameters = peer.remembered(), .context = "" };
    var bytes: [Memory.max_len]u8 = undefined;
    handshaking.tls.remember(memory.write(&bytes)) catch |err| switch (err) {
        error.TooLong => aegis.assert.never("cloak keeps twice as much"),
    };
}

/// Whether this end, a server, may yet be told that it takes a client's early data: the hello has not been read.
pub fn awaitsEarly(handshaking: *const Handshaking) bool {
    return handshaking.is_open and handshaking.peer == null and handshaking.early == .none;
}

fn readParameters(handshaking: *const Handshaking, bytes: []const u8, expected: *const Expected) Fault.PeerError!wire.Parameters {
    const parameters = wire.Parameters.read(bytes, handshaking.role.peer()) catch |err| return Fault.ofParameters(err);
    try isSame(&parameters.initial_source_connection_id, &expected.source);
    if (handshaking.role == .server) return parameters;
    if (handshaking.early == .taken) if (handshaking.remembered) |*before| {
        if (!parameters.holds(before)) return error.LimitsLowered;
    };
    try isSame(&parameters.original_destination_connection_id, &expected.original);
    if (expected.retry) |*retry| {
        try isSame(&parameters.retry_source_connection_id, retry);
    } else if (parameters.retry_source_connection_id != null) return error.ConnectionIdMismatch;
    return parameters;
}

/// Goes by what the peer says of its versions (RFC 9368 §4): a server takes the one the connection goes on in, and a client
/// checks it. A peer that says nothing stays in the version the client began in, as one that knows version 1 alone.
fn settle(handshaking: *Handshaking, keyring: *Keyring, peer: *const wire.Parameters, expected: *const Expected) error{VersionMismatch}!void {
    const information = if (peer.version_information) |*information| information else null;
    if (handshaking.role == .client) return handshaking.checkVersions(keyring, information);
    defer handshaking.is_settled = true;
    const client = information orelse return;
    if (client.chosen != keyring.original.number()) return error.VersionMismatch;
    if (handshaking.is_settled) return;
    // The client's version is in both lists.
    const version = handshaking.versions.own.choose(&client.available) orelse keyring.original;
    if (version == keyring.original) return;
    keyring.goOver(.server, version, expected.firstId());
    // cloak reads the parameters when it writes them into its answer, which comes after this.
    handshaking.nameChosen(version);
}

/// `said` is what the server says, null where it says nothing.
fn checkVersions(handshaking: *const Handshaking, keyring: *const Keyring, said: ?*const wire.Parameters.VersionInformation) error{VersionMismatch}!void {
    const is_second = handshaking.versions.is_second;
    const server = said orelse {
        // A server of version 1 alone need not know the parameter: where the attempt began in that version, it counts as one
        // that lists it (§8).
        if (is_second and (keyring.original != .v1 or keyring.version != .v1)) return error.VersionMismatch;
        return;
    };
    if (server.chosen != keyring.version.number()) return error.VersionMismatch;
    if (!is_second) return;
    // Whoever wrote the list that led here may have left out what the server would have been asked for first.
    if (server.available.len == 0 and server.other == null) return error.VersionMismatch;
    var known = server.available;
    _ = known.add(keyring.version);
    if (handshaking.versions.own.choose(&known) != keyring.original) return error.VersionMismatch;
}

/// Writes another chosen version into this end's parameters.
fn nameChosen(handshaking: *Handshaking, version: wire.SpokenVersion) void {
    var cursor: wire.Cursor = .init(handshaking.encoded[0..handshaking.encoded_len]);
    while (!cursor.isEmpty()) {
        const id = cursor.number() catch aegis.assert.never("this end wrote them");
        const value = cursor.prefixed() catch aegis.assert.never("this end wrote them");
        if (id != wire.Parameters.VersionInformation.id) continue;
        const end = handshaking.encoded_len - cursor.rest.len;
        std.mem.writeInt(u32, handshaking.encoded[end - value.len ..][0..4], @backingInt(version.number()), .big);
        return;
    }
}

/// Whether a packet with a long header of `version` may be this connection's, as far as its version is known: where it is
/// not yet, in any this end speaks.
pub fn admits(handshaking: *const Handshaking, keyring: *const Keyring, version: wire.SpokenVersion) bool {
    return version == keyring.version or (!handshaking.is_settled and handshaking.versions.own.contains(version));
}

fn isSame(given: *const ?ConnectionId, expected: *const ConnectionId) error{ConnectionIdMismatch}!void {
    const id = given.* orelse return error.ConnectionIdMismatch;
    if (!id.eql(expected)) return error.ConnectionIdMismatch;
}

/// Hands cloak bytes that are in their order. Returns whether it took any.
fn feed(handshaking: *Handshaking, gpa: Allocator, keyring: *const Keyring) Fault.Error!bool {
    for (std.enums.values(Space)) |space| {
        const in = &handshaking.levels.getPtr(space).in;
        const bytes = in.peek();
        if (bytes.len == 0) continue;
        // After the handshake cloak is given one message at a time, so that a refusal is of a known one.
        var cut = handshaking.cut;
        const part = if (space == .application) bytes[0..cut.advance(bytes)] else bytes;
        // cloak would keep it under the version this client began in, and it is of the one it went over to (RFC 9369 §5).
        if (space == .application and cut.kind == Cut.ticket and handshaking.role == .client and keyring.hasGoneOver()) {
            handshaking.cut = cut;
            in.take(gpa, part.len);
            in.fit(gpa);
            return true;
        }
        const used = handshaking.tls.receive(levelOf(space), part) catch |err| {
            return if (space == .application and handshaking.isForbidden(cut.kind, err)) error.HandshakeMessageForbidden else faultOf(err);
        };
        if (space == .application) _ = handshaking.cut.advance(part[0..used]);
        in.take(gpa, used);
        in.fit(gpa);
        if (used > 0) return true;
    }
    return false;
}

/// Whether cloak refused a message of the server's for what QUIC has a code of its own for.
fn isForbidden(handshaking: *const Handshaking, kind: u8, err: Tls.Error) bool {
    if (handshaking.role == .server) return false;
    return (kind == Cut.certificate_request and err == error.UnexpectedMessage) or (kind == Cut.ticket and err == error.TicketEarlyDataLimit);
}

/// Whether there are bytes `drive` would go on with.
pub fn hasInput(handshaking: *const Handshaking) bool {
    for (&handshaking.levels.values) |*level| if (level.in.ready() > 0) return true;
    return false;
}

/// What an error of cloak's means for the connection. The TLS alert it stands for is kept: `alert`.
fn faultOf(err: Tls.Error) Fault.Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        // Bytes at a level that is over, or behind the last message of one.
        error.LevelClosed, error.RecordAlignment => error.HandshakeDataMisplaced,
        else => error.HandshakeFailed,
    };
}

/// Answers `request`. `drive` goes on from there.
pub fn provide(handshaking: *Handshaking, asked: Request, answer: Answer) Fault.Error!void {
    handshaking.tls.provide(asked.token, answer) catch |err| return faultOf(err);
}

fn spaceOf(level: cloak.tls.quic.Level) Space {
    return switch (level) {
        .initial => .initial,
        .early => aegis.assert.never("the handshake says nothing at that level"),
        .handshake => .handshake,
        .application => .application,
    };
}

fn levelOf(space: Space) cloak.tls.quic.Level {
    return switch (space) {
        .initial => .initial,
        .handshake => .handshake,
        .application => .application,
    };
}

/// What the handshake waits for from the application: a choice, a verification, a signature.
pub fn request(handshaking: *Handshaking) ?Request {
    const asked = handshaking.tls.request() orelse return null;
    return switch (asked.service) {
        .entropy, .time => null,
        .choose, .verify, .sign => asked,
    };
}

/// The TLS alert the handshake failed with.
pub fn alert(handshaking: *const Handshaking) ?u8 {
    return @backingInt(handshaking.tls.failure() orelse return null);
}

/// Whether a level has bytes to send.
pub fn isWaiting(handshaking: *const Handshaking, space: Space) bool {
    return handshaking.levels.getPtrConst(space).out.pending() != null;
}

/// Writes a CRYPTO frame. Returns whether one was written.
pub fn writeData(handshaking: *Handshaking, gpa: Allocator, builder: *Builder, space: Space) bool {
    const out = &handshaking.levels.getPtr(space).out;
    const pending = out.pending() orelse return false;
    const most = wire.frame.Crypto.mostData(pending.start, builder.room()) orelse return false;
    const data = out.peek(pending, most);
    if (data.len == 0) return false;
    const range: Range = .{ .start = pending.start, .end = pending.start + @as(u62, @intCast(data.len)) }; // safe: within the row
    if (!builder.add(.{ .crypto = .{ .offset = range.start, .data = data } }, .{ .crypto = range })) return false;
    out.take(gpa, range);
    return true;
}

pub fn dataAcknowledged(handshaking: *Handshaking, gpa: Allocator, space: Space, range: Range) Allocator.Error!void {
    const out = &handshaking.levels.getPtr(space).out;
    try out.acknowledge(gpa, range);
    out.fit(gpa);
}

pub fn dataLost(handshaking: *Handshaking, gpa: Allocator, space: Space, range: Range) Allocator.Error!void {
    return handshaking.levels.getPtr(space).out.lose(gpa, range);
}

/// Everything sent at a level goes again: a Retry asks for that.
pub fn restart(handshaking: *Handshaking, gpa: Allocator, space: Space) Allocator.Error!void {
    const out = &handshaking.levels.getPtr(space).out;
    return out.lose(gpa, .{ .start = 0, .end = out.sent });
}
