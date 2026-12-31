//! Whose a datagram is, for a program that drives its connections itself: `Dispatch` finds the connection, meets new
//! clients and answers for connections that are gone. No I/O, no clock, and no word of what a connection is.

pub const Dispatch = @import("dispatch/Dispatch.zig");
/// What the caller keeps for each connection, so that `Dispatch` finds it.
pub const Entry = Dispatch.Entry;
/// A client's first packet.
pub const Arrival = Dispatch.Arrival;
/// What strangers can have a server keep and do.
pub const Limits = Dispatch.Limits;
/// What the endpoints of one port have together, for `Dispatch.Options.common`.
pub const Common = @import("dispatch/Common.zig");
/// What became of datagrams that belonged to no connection.
pub const Counts = Dispatch.Counts;

const keys = @import("dispatch/Keys.zig");
/// The bytes of a server's secret, from which its reset tokens and address tokens come.
pub const secret_len = keys.secret_len;

const name = @import("dispatch/name.zig");
/// The bytes of the connection ids handed out here.
pub const id_len = name.len;
/// Which of a port's endpoints made an id.
pub const endpointOf = name.endpointOf;
