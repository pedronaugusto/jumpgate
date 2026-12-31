//! What a connection is made with.
const std = @import("std");
const cloak = @import("cloak");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Streams = @import("Streams.zig");
const Datagrams = @import("Datagrams.zig");
const Lifetime = @import("Lifetime.zig");
const Path = @import("Path.zig");
const Handshaking = @import("Handshaking.zig");

/// What both roles set.
pub const Settings = struct {
    /// Fresh bytes of the system's randomness, for this connection alone. All the connection draws comes from them, the
    /// handshake's keys too.
    seed: [32]u8,
    /// The calendar's time at the moment the connection is made: certificates are checked against it.
    wall: std.Io.Timestamp,
    /// After so long without a word from the peer the connection is over. Null for no limit of this end's.
    idle: ?time.Span = .literal("30s"),
    /// Sends something when nothing came or went for so long, so that the connection is not idle. Below half of the idle
    /// time, or it does little.
    keep_alive: ?time.Span = null,
    /// Whether that is for as long as the connection lives, or only while a bidirectional stream is open.
    keep_alive_for: Lifetime.KeptFor = .connection,
    streams: Streams.Limits = .{},
    datagrams: Datagrams.Limits = .{},
    /// The largest packet that is sent. They begin with 1200 bytes, which every path carries, and become larger as the path
    /// is found to carry it, up to this: 1472 at most, and 1452 to an address of IPv6.
    ///
    /// Only for a socket whose datagrams no system on the way may cut into pieces (IP's "don't fragment"): on another one a
    /// packet that arrives says nothing of what the path carries (RFC 9000 §14).
    packet_ceiling: u16 = 1200,
    /// Whether packets go with an ECN mark, so that a router whose row is long can say so instead of dropping them. It is
    /// tried first, and given up where the path does not carry marks. Only where `Outgoing.mark` is sent and `receive` is
    /// told each datagram's; what the peer marks is reported to it in any case.
    marks: bool = false,
    /// Whether a client's connection that has no answer for three probe timeouts is to be given another way: `wantsWay` says
    /// when, and `deadline` counts it. Only for a caller that then calls `move`, or `noWay` where it has none.
    roams: bool = false,
    /// Whether the peer is asked not to go over to another network (`disable_active_migration`), for a server behind
    /// something that sorts packets by their addresses: the client would be lost to it. One that comes from elsewhere all
    /// the same is followed, as a router may have moved it, and nobody else can tell.
    pins_peer: bool = false,
    /// Whether a client goes over to the address the server prefers, where the handshake named one (RFC 9000 §9.6): once it
    /// has answered there, and with everything the connection has. For a server the program trusts to say where it is to
    /// send to: such an address may be one of the program's own network.
    goes_to_preferred: bool = false,
    /// The largest datagram taken from the peer, with its frame's few bytes. 0: none are.
    max_datagram_frame_size: u16 = 65535,
};

pub const Client = struct {
    /// Who the server is to be, and the protocols offered. `parameters` stays empty.
    tls: cloak.tls.quic.Handshake.Options,
    /// Whether data may go before the handshake is done, under a session `tls.resumption` has of an earlier connection that
    /// said so too: the event `early` says when. Each stream needs the word again, by `openEarly`. What goes so may be sent
    /// to the server a second time by whoever saw it, so it is for what does no harm twice (RFC 9001 §9.2).
    early: bool = false,
    settings: Settings,
    /// Where the server is. What comes from elsewhere is not looked at (RFC 9000 §9).
    address: std.Io.net.IpAddress,
    /// The id the first packet goes to: random, 8 bytes at least (RFC 9000 §7.2).
    destination: wire.ConnectionId,
    /// The id this end is sent to by. It may have no bytes where the address is enough to find the connection.
    local_id: wire.ConnectionId,
    /// What an earlier connection to this server gave for this one, by `Connection.newToken`: each is for one connection.
    /// Empty where there is none. At most 512 bytes, copied.
    token: []const u8 = "",
};

pub const Server = struct {
    /// Whom the server is, and the protocols it takes. `parameters` stays empty.
    tls: cloak.tls.quic.Handshake.ServerOptions,
    /// By what the server takes data that comes before the handshake is done. Null: it takes none. Where the address is not
    /// validated it takes some only with `EarlyData.takes_unproven`.
    early: ?EarlyData = null,
    settings: Settings,
    /// Where the client is, to begin with.
    address: std.Io.net.IpAddress,
    /// The id the client sent its very first packet to.
    original_destination: wire.ConnectionId,
    /// The source id of the Retry the client answers. Null where there was none.
    retry_source: ?wire.ConnectionId = null,
    /// The id this end is sent to by.
    local_id: wire.ConnectionId,
    /// The token of a stateless reset for `local_id`.
    reset_token: ?wire.ResetToken = null,
    /// Whether the client's address is known to be its own: by the token of a Retry, or an earlier connection's.
    is_address_validated: bool = false,
    /// Another address of the server's, which its client is asked to go over to once the handshake is done.
    preferred: ?Preferred = null,
};

pub const EarlyData = Handshaking.EarlyData;

/// A server's other address (RFC 9000 §9.6).
pub const Preferred = struct {
    /// Where clients reach it, one of each family at most, with an id of this connection's as long as `local_id` and the
    /// token of a stateless reset for that.
    told: wire.Parameters.PreferredAddress,
    /// The caller's socket there: another number than 0, by which the client came.
    way: Path.Way,
};

pub const Options = union(wire.Role) { client: Client, server: Server };
