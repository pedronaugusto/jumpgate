//! What a client brings to show that it is where it says (RFC 9000 §8.1): the token of a Retry, and one a connection
//! gives for the next. Both are sealed, so a client can neither read nor make one, and hold the address and the version of
//! QUIC they are good for and the time they were made (RFC 9369 §5). A Retry's holds the id the client first sent to as
//! well: the server has kept nothing.
//!
//! ```
//! kind (1), nonce (24), sealed { seconds since 1970 (8), id's length (1), id (20) }, tag (16)
//! ```
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const time = @import("../connection/time.zig");
const Keys = @import("Keys.zig");
const Aead = std.crypto.aead.chacha_poly.XChaCha20Poly1305;
const ConnectionId = wire.ConnectionId;
const IpAddress = std.Io.net.IpAddress;

const plain_len = 8 + 1 + ConnectionId.max_len;
/// The bytes of a token. Each has as many, so its length says nothing.
pub const len = 1 + Aead.nonce_length + plain_len + Aead.tag_length;

/// The calendar's time in whole seconds.
pub const Date = aegis.units.Instant(.real, .second, i64);

/// The first byte.
const Kind = enum(u8) { retry = 1, address = 2, _ };

/// The start of a token's nonce, which tells it from all others: it was drawn at random, and a client that changes it has a
/// token that does not open.
pub const Mark = [16]u8;

/// What a token turned out to be.
pub const Opened = union(enum) {
    /// The client comes back with a Retry's: where it first sent to.
    retry: ConnectionId,
    /// It was at this address before. A server that believes a token once asks `Spent` for this one.
    address: Mark,
    /// A Retry's that is too old, or was given to somebody else.
    refused,
    /// Not one of this server's, or an old one of an earlier connection's: as if there were none.
    unknown,
};

/// How long each kind is good for.
pub const Lifetimes = struct {
    /// A client brings a Retry's at once.
    retry: time.Span = .literal("15s"),
    /// How long an address is taken to be the same client's. `Dispatch.addressToken` makes such a token, and an endpoint
    /// gives one to each client whose handshake is done.
    address: time.Span = .literal("24h"),
};

/// Who a token is for, or who brings one.
pub const Bearer = struct {
    address: *const IpAddress,
    /// That of the packet a Retry answers or a token comes in. To be good for a later connection, the version the one that
    /// gives it has at its end.
    version: wire.SpokenVersion,
};

/// Writes the token of a Retry whose source id is `source`, to a client that first sent to `original`.
pub fn sealRetry(out: *[len]u8, keys: *const Keys, random: std.Random, now: Date, client: Bearer, source: *const ConnectionId, original: *const ConnectionId) void {
    seal(out, keys, random, now, .retry, &bindingOf(.retry, client, source), original);
}

/// Writes a token for the next connection of a client whose address is proven.
pub fn sealAddress(out: *[len]u8, keys: *const Keys, random: std.Random, now: Date, client: Bearer) void {
    seal(out, keys, random, now, .address, &bindingOf(.address, client, &.empty), &.empty);
}

fn seal(out: *[len]u8, keys: *const Keys, random: std.Random, now: Date, kind: Kind, binding: *const Binding, original: *const ConnectionId) void {
    var plain: [plain_len]u8 = @splat(0);
    std.mem.writeInt(i64, plain[0..8], now.raw(), .big);
    plain[8] = @intCast(original.len()); // safe: at most 20
    @memcpy(plain[9..][0..original.len()], original.slice());
    out[0] = @backingInt(kind);
    const nonce = out[1..][0..Aead.nonce_length];
    random.bytes(nonce);
    const sealed = out[1 + Aead.nonce_length ..][0..plain_len];
    Aead.encrypt(sealed, out[len - Aead.tag_length ..], &plain, binding.constSlice(), nonce.*, keys.forTokens().*);
}

/// Reads what a client brought in a packet to `destination`.
pub fn open(token: []const u8, keys: *const Keys, now: Date, lifetimes: Lifetimes, client: Bearer, destination: *const ConnectionId) Opened {
    if (token.len != len) return .unknown;
    const kind: Kind = @fromBackingInt(token[0]);
    const binding = switch (kind) {
        .retry => bindingOf(.retry, client, destination),
        .address => bindingOf(.address, client, &.empty),
        _ => return .unknown,
    };
    const failed: Opened = if (kind == .retry) .refused else .unknown;
    var plain: [plain_len]u8 = undefined;
    const sealed = token[1 + Aead.nonce_length ..][0..plain_len];
    Aead.decrypt(&plain, sealed, token[len - Aead.tag_length ..][0..Aead.tag_length].*, binding.constSlice(), token[1..][0..Aead.nonce_length].*, keys.forTokens().*) catch |err| switch (err) {
        error.AuthenticationFailed => return failed,
    };
    const made: Date = .fromRaw(std.mem.readInt(i64, plain[0..8], .big));
    const age = made.saturatingDurationTo(now).convertClamped(.nanosecond, i64, .down);
    // One from the future was made before the clock was set back: its age is not known.
    const most = if (kind == .retry) lifetimes.retry else lifetimes.address;
    if (age.compare(time.zero) == .lt or age.compare(most) == .gt) return failed;
    if (kind == .address) return .{ .address = token[1..][0..@sizeOf(Mark)].* };
    return .{ .retry = ConnectionId.init(plain[9..][0..@min(plain[8], ConnectionId.max_len)]) catch aegis.assert.never("the id was cut to its most bytes") };
}

/// What a token is good for without having it inside.
const Binding = struct {
    bytes: [1 + 4 + 16 + 2 + ConnectionId.max_len]u8 = undefined,
    used: usize = 0,

    fn append(binding: *Binding, bytes: []const u8) void {
        @memcpy(binding.bytes[binding.used..][0..bytes.len], bytes);
        binding.used += bytes.len;
    }

    fn constSlice(binding: *const Binding) []const u8 {
        return binding.bytes[0..binding.used];
    }
};

/// A Retry's holds for the port too and for the id the Retry gave: the client answers from where it asked. A later
/// connection comes from another port.
fn bindingOf(kind: Kind, client: Bearer, source: *const ConnectionId) Binding {
    var binding: Binding = .{};
    binding.append(&.{@backingInt(kind)});
    var version: [4]u8 = undefined;
    std.mem.writeInt(u32, &version, @backingInt(client.version.number()), .big);
    binding.append(&version);
    switch (client.address.*) {
        .ip4 => |ip4| binding.append(&ip4.bytes),
        .ip6 => |ip6| binding.append(&ip6.bytes),
    }
    if (kind != .retry) return binding;
    var port: [2]u8 = undefined;
    std.mem.writeInt(u16, &port, client.address.getPort(), .big);
    binding.append(&port);
    binding.append(source.slice());
    return binding;
}
