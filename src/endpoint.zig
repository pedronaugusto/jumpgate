//! QUIC over a socket: `Endpoint` is where to begin.

pub const Endpoint = @import("endpoint/Endpoint.zig");
pub const Incoming = @import("endpoint/Incoming.zig");
pub const Connection = @import("endpoint/Connection.zig");
pub const Stream = @import("endpoint/Stream.zig");
/// Many connections' datagrams in one go, from a thread of the program's own.
pub const Outbox = @import("endpoint/Outbox.zig");
/// Several endpoints on one port, for a server that has more to do than one processor can.
pub const Group = @import("endpoint/Group.zig");

const options = @import("endpoint/options.zig");
pub const Options = options.Options;
pub const Abilities = options.Abilities;
/// Where a connection's packets leave, for `Connection.move`.
pub const Way = options.Way;
/// Where a server asks its clients to go, for `Endpoint.prefer`.
pub const Preferred = options.Preferred;
/// A socket of the program's, for either.
pub const Given = options.Given;
pub const Connect = options.Connect;
pub const Accept = options.Accept;
pub const Handshake = options.Handshake;
/// By what a server takes early data, for `Accept.early`.
pub const EarlyData = options.EarlyData;
/// How `Connection.open` opens a stream.
pub const Opening = options.Opening;
pub const Tuning = options.Tuning;
pub const Answerer = options.Answerer;
pub const Failure = options.Failure;

/// What servers gave to be believed by at once the next time, for `Connect.tokens`.
pub const Tokens = @import("endpoint/Tokens.zig");

const Hub = @import("endpoint/Hub.zig");
/// Why no connection came of `Endpoint.connect`.
pub const ConnectError = Hub.ConnectError;
/// Why none came of `Incoming.accept`, and of `connect` where the address was good.
pub const BeginError = Hub.BeginError;
/// Why `Connection.move` left a connection where it was.
pub const MoveError = Hub.MoveError;
/// Why `Endpoint.prefer` took no address.
pub const PreferError = Hub.PreferError;

/// A datagram of another protocol's.
pub const Foreign = @import("endpoint/Foreign.zig").Message;
pub const Census = Hub.Census;
