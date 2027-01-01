//! What an endpoint and its connections are made with.
const std = @import("std");
const cloak = @import("cloak");
const wire = @import("../wire.zig");
const time = @import("../connection/time.zig");
const Settings = @import("../connection/Options.zig").Settings;
const Handshaking = @import("../connection/Handshaking.zig");
const Lifetime = @import("../connection/Lifetime.zig");
const PacketSize = @import("../connection/PacketSize.zig");
const Trace = @import("../qlog/Trace.zig");
const Dispatch = @import("../dispatch/Dispatch.zig");
const Tokens = @import("Tokens.zig");
const clock = @import("clock.zig");
const system = @import("system.zig");
const Io = std.Io;
const Span = time.Span;

/// What an endpoint is made with.
pub const Options = struct {
    /// Whether clients are met: `accept` gives them. An endpoint that does not serve can still connect.
    is_serving: bool = false,
    /// The versions of QUIC clients are met in, the one the server likes best first: a client that knows more than one is
    /// taken over to the first it has too, within the handshake (RFC 9368 §2.3). One that comes in another version is
    /// answered with these. At least one. What the endpoint connects with `Connect.versions` says.
    versions: wire.VersionOrder = .default,
    limits: Dispatch.Limits = .{},
    /// How long a client waits for `accept` at most. After that it is forgotten: its own handshake has most likely ended.
    patience: Span = .literal("10s"),
    /// From where reset tokens and address tokens come. Kept over a restart, the peers of before are told that their
    /// connections are gone, and those who come back with a token are believed at once. Null: random. The endpoints of a
    /// `Group` have one.
    secret: ?*const [Dispatch.secret_len]u8 = null,
    /// Sends by this network interface alone, whatever the system's routes say, by `Interface.Name.resolve` or `index`. Linux
    /// receives by it alone too, macOS and Windows by all. On another system the endpoint is not made:
    /// `error.OptionUnsupported`. The socket has to be one of the system's own.
    interface: Io.net.Interface = .none,
    /// Whether a client's connection that has no answer for three probe timeouts tries another socket by itself: a fresh
    /// one, which goes wherever the system's routes lead by then. For a player whose phone leaves the Wi-Fi the match goes
    /// on after some 300 ms where the round trip is 40. It needs no word from the system, and what it sends has to ask for
    /// an answer, as datagrams and streams do: a connection that only listens notices with its next packet, so give it a
    /// `keep_alive`.
    ///
    /// Only for an endpoint of `bind`'s on the unspecified address, that does not serve: one at an address of its own was
    /// told where it is to be, and one with a socket of the program's has options nobody else knows. Those go by
    /// `Connection.move`.
    roams: bool = true,
    /// Has the endpoint set its socket to what std's `Io` has no option for, as far as the system goes along: packets as
    /// large as the path carries, up to 1472 bytes instead of 1200, ECN marks, and on Linux many datagrams in one call both
    /// ways. `Endpoint.abilities` says what came of it; what the system refuses the endpoint does without.
    ///
    /// Only where the `Io`'s sockets are the system's own, as those of std's threaded one are. A simulated one's handles are
    /// numbers of its own, and to the system they are nothing, or another file of the program's: so it is not the default.
    is_full_speed: bool = false,
    /// How many datagrams are received in one call where the `Io` can, 64 at most. Each has 64 KiB of memory. std's
    /// threaded one gives one at a time.
    receive_batch: u16 = 16,
    /// How many are sent in one.
    send_batch: u16 = 64,
    /// How many datagrams of other protocols wait for `receiveForeign`, each of 2048 bytes at most. Others are dropped, and
    /// `Census` counts them.
    foreign: u16 = 0,
};

pub const Abilities = system.Abilities;

/// Where the packets of a connection leave, for `Connection.move`.
pub const Way = union(enum) {
    /// Wherever the system's routes lead now: a fresh socket on the unspecified address, or one another connection of the
    /// endpoint's asked for within the last three seconds.
    system,
    /// This network interface alone, whatever the routes say, as `Options.interface` has it.
    interface: Io.net.Interface,
    /// A socket of the program's.
    socket: Given,
};

/// A socket of the program's, with what it was set up to do. It is the endpoint's from the call on, whatever comes of it.
pub const Given = struct { socket: Io.net.Socket, abilities: Abilities = .{} };

/// Where a server asks its clients to go once their handshake is done, for `Endpoint.prefer`.
pub const Preferred = struct {
    own: union(enum) {
        /// The endpoint binds a socket there, set up as its first one was.
        address: Io.net.IpAddress,
        socket: Given,
    },
    /// Where clients reach that socket, for each family it has. Null for both: at the address it is bound to. A machine
    /// behind a translator says the outer address, and one bound to the unspecified address has to say.
    ip4: ?Io.net.Ip4Address = null,
    ip6: ?Io.net.Ip6Address = null,
};

/// What either role sets for a connection, for as long as it lives. The endpoint adds the randomness and the calendar's time.
pub const Tuning = struct {
    /// After so long without a word from the peer the connection is over. Null for no limit of this end's.
    idle: ?Span = .literal("30s"),
    /// Sends something when nothing came or went for so long.
    keep_alive: ?Span = null,
    /// Whether that is for as long as the connection lives, or only while a bidirectional stream is open: a client that keeps
    /// its connection for later asks for `.streams`, and one that nobody needs ends by its idle time.
    keep_alive_for: Lifetime.KeptFor = .connection,
    streams: @FieldType(Settings, "streams") = .{},
    datagrams: @FieldType(Settings, "datagrams") = .{},
    /// The largest datagram taken from the peer, with its frame's few bytes. 0: none are.
    max_datagram_frame_size: u16 = 65535,
    /// The largest packet that is sent, from 1200 bytes to 1472, where the path carries it and the socket has
    /// `Abilities.is_unfragmented`. Without that all stay at 1200.
    packet_ceiling: u16 = PacketSize.most,
    /// What decides how much is in flight and how fast it goes. Each end decides for what it sends itself.
    controller: @FieldType(Settings, "controller") = .cubic,
    /// A server's: asks its clients not to go over to another network. It is for one behind a balancer that sorts packets by
    /// their addresses and not by connection ids: such a client's would reach another server. A game loses its players then
    /// when their network changes, so it is off.
    pins_peer: bool = false,
    /// A client's: goes over to the address the server prefers, where it names one, once the server has answered there and
    /// with everything the connection has. `Connection.moves` says so. It is off, as such an address is the server's word
    /// alone, and may be one of the client's own network: for a server the program trusts, as a game does its own.
    goes_to_preferred: bool = false,
    /// Where what this one connection does is written down, if anywhere: see `qlog`. It and its memory stay where they are
    /// until `Trace.follow` has returned without an error, which is after the connection was let go. One that another
    /// connection had is `InvalidOptions`.
    qlog: ?*Trace = null,

    pub fn settings(tuning: *const Tuning, io: Io, abilities: *const Abilities) Io.RandomSecureError!Settings {
        var seed: [32]u8 = undefined;
        try io.randomSecure(&seed);
        return .{
            .seed = seed,
            .wall = clock.wall(io),
            .idle = tuning.idle,
            .keep_alive = tuning.keep_alive,
            .keep_alive_for = tuning.keep_alive_for,
            .streams = tuning.streams,
            .datagrams = tuning.datagrams,
            .max_datagram_frame_size = tuning.max_datagram_frame_size,
            .packet_ceiling = if (abilities.is_unfragmented) tuning.packet_ceiling else PacketSize.least,
            .controller = tuning.controller,
            .marks = abilities.marks,
            .pins_peer = tuning.pins_peer,
            .goes_to_preferred = tuning.goes_to_preferred,
            .qlog = tuning.qlog,
        };
    }
};

/// What answers the questions of a handshake: which certificate for this client, whether a chain is good, a signature by
/// a key that is elsewhere. It runs on the task that makes the connection, and may wait. Where a wait of its own is
/// canceled it calls `io.recancel()` before it returns: std tells a task once, and the handshake is to hear of it.
pub const Answerer = struct {
    context: ?*anyopaque = null,
    /// Null ends the handshake.
    answer: *const fn (context: ?*anyopaque, io: Io, asked: Handshaking.Request) ?Handshaking.Answer,
};

/// Why no connection came of an attempt. Each attempt it is given to empties it first, so that it speaks of the last alone.
/// It has something to say after `error.HandshakeFailed` and `error.NetworkUnreachable`, and nothing after any other error,
/// or where there is a connection.
pub const Failure = struct {
    /// How the handshake ended. Null where there is nothing to say.
    ending: ?Lifetime.Ending = null,
    /// The peer's words, or this end's. For a person; anybody may have written them.
    words: [Lifetime.max_reason]u8 = @splat(0),
    words_len: usize = 0,
    /// The TLS alert this end ended the handshake with. One of the peer's is in `ending`, by `wire.Code.alert`.
    alert: ?u8 = null,
    /// Whether the server asked for a certificate: a client that has one, and was refused without, may try again.
    is_certificate_requested: bool = false,
    /// Where the server did not take the client's Encrypted Client Hello: the configurations to try again with, or nothing
    /// where it has none any more and the true name may go without (RFC 9849 §6.1.6). Null for any other outcome, so for
    /// every client that did not ask for it.
    ///
    /// Allocated with the endpoint's allocator, and the caller's. The next attempt lends it as its `config_list`, until that
    /// connection's `deinit`. So move it out of here first, and put null in its place: an attempt that is given this
    /// `Failure` again forgets the list, and does not free it.
    ech_retry: ?[]u8 = null,

    /// Frees the configurations, if they are still here. `gpa` is the endpoint's allocator.
    pub fn deinit(failure: *Failure, gpa: std.mem.Allocator) void {
        if (failure.ech_retry) |configs| gpa.free(configs);
        failure.* = undefined;
    }

    pub fn reason(failure: *const Failure) []const u8 {
        return failure.words[0..failure.words_len];
    }
};

/// By what a server takes early data: a guard, which lets each client's first words in once, and what the program itself has
/// to have been set to when the client was here before.
pub const EarlyData = Handshaking.EarlyData;

/// How a stream is opened. `.{}` is one that goes both ways.
pub const Opening = struct {
    direction: wire.Direction = .bidirectional,
    /// Whether it may begin before the handshake is done, on a connection that was made with that word too. Without it the
    /// stream waits for the handshake.
    ///
    /// Whoever saw a client's early data can send it to the server a second time, so this says of what goes on the stream
    /// that it does no harm twice. A server's stream goes to a client that has not shown yet that it is there. Once the
    /// handshake is done the word changes nothing.
    early: bool = false,
};

/// What a handshake is made with, by either role.
pub const Handshake = struct {
    /// How long the handshake may take.
    timeout: Span = .literal("10s"),
    answerer: ?Answerer = null,
    /// Emptied when the attempt begins, and written where it ends with `error.HandshakeFailed`: why, and with which words.
    /// For a client's connection that began early it is written after `connect` returned, where the handshake fails then: it
    /// is to be read once `Connection.deinit` has returned, and stays in place until that.
    failure: ?*Failure = null,
};

pub const Connect = struct {
    /// Who the server is to be, and the protocols offered. `parameters` stays empty. What it refers to stays in place until
    /// the program's `Connection.deinit` returns, or `connect` has failed: nothing of it is used after that, though the
    /// endpoint may still answer the peer.
    tls: cloak.tls.quic.Handshake.Options,
    /// The versions of QUIC the client speaks, the one it likes best first. It begins in that one, and the server may go over
    /// to another of them within the handshake. A server that does not speak the first answers with those it does: then
    /// `connect` begins once more in the one that comes first here, a round trip later, and within the same
    /// `handshake.timeout`. At least one, or it is `error.InvalidOptions`.
    versions: wire.VersionOrder = .default,
    tuning: Tuning = .{},
    handshake: Handshake = .{},
    /// Whether data may go before the handshake is done (0-RTT). It does where `tls.resumption` has a session of an earlier
    /// connection to this server that was made with this word too: then `connect` returns at once, and the streams opened
    /// with the word in `Opening` go with the first packets. Anything else waits, as it does where there is no such session.
    ///
    /// `tls.resumption` is set with it: without any it is an option that cannot be.
    ///
    /// The rest of the handshake runs on a task of its own, where `handshake.answerer` is asked too. How it ended
    /// `Connection.confirmed` says. A server that does not speak the session's version any more is not asked again then:
    /// `Connection.ending` is `other_version`, and a `connect` without this word gets in.
    early: bool = false,
    /// What earlier connections were given by which this one is believed to be at its address at once, and where it puts
    /// what it is given itself. A server that is crowded, as after a restart, asks whoever brings nothing to come again: one
    /// round trip more. A token is brought in the version of QUIC it was given in alone. It stays in place for as long as
    /// what `tls` refers to, and one is for all connections of a program.
    tokens: ?*Tokens = null,
};

pub const Accept = struct {
    /// Whom the server is, and the protocols it takes. `parameters` stays empty. What it refers to stays in place until the
    /// program's `Connection.deinit` returns, or `accept` has failed: nothing of it is used after that, though the endpoint
    /// may still answer the peer.
    ///
    /// Its `tickets` are for clients that begin in version 1 of QUIC.
    tls: cloak.tls.quic.Handshake.ServerOptions,
    /// The same for clients that begin in version 2, with keys of their own: a ticket is good for its version alone (RFC 9369
    /// §5), and the keys of `tls.tickets` here are `error.InvalidOptions`. Null: those are given none, and no early data is
    /// taken of them. Who changes the version in the handshake is given none in either case.
    tickets_v2: ?*Handshaking.TicketKeys = null,
    tuning: Tuning = .{},
    handshake: Handshake = .{},
    /// By what early data is taken. Null: none is, and no client is told that it may send any. The guard stays in place for
    /// as long as what `tls` refers to, and is one for all clients: `cloak.tls.quic.ReplayGuard`.
    ///
    /// With it `accept` returns before the handshake is done where a client sent early data that is taken. The streams that
    /// came so say it (`Stream.early`), and may be a copy of what the client said before: a request that changes something
    /// waits for `Connection.confirmed`.
    ///
    /// It is taken where the client's address is proven (`Incoming.isProven`): by a token of an earlier connection, which a
    /// client with `Connect.tokens` brings, or by the answer to a Retry. A client without either is refused it and asks again
    /// after the handshake, a round trip later. `takes_unproven` has it taken there too, and says what that costs. The
    /// address may be another's then, which `Connection.isAddressProven` tells.
    early: ?EarlyData = null,
};
