//! One QUIC connection without I/O, and what it is made with, says and takes. `Connection` is where to begin.

pub const Connection = @import("connection/Connection.zig");
/// A datagram to send, and where.
pub const Outgoing = Connection.Outgoing;
pub const Event = @import("connection/Event.zig").Event;
/// Why a connection is over.
pub const Ending = @import("connection/Lifetime.zig").Ending;
/// What a peer did wrong, or what went wrong here, and the codes for it.
pub const Fault = @import("connection/Fault.zig");

const options = @import("connection/Options.zig");
pub const Options = options.Options;
pub const Client = options.Client;
pub const Server = options.Server;
pub const Settings = options.Settings;
/// A server's other address.
pub const Preferred = options.Preferred;

const time = @import("connection/time.zig");
/// A moment of the caller's monotonic clock, in nanoseconds.
pub const Instant = time.Instant;
/// A length of time, in nanoseconds.
pub const Span = time.Span;

pub const Urgency = @import("connection/Urgency.zig").Urgency;
/// What decides how much a connection has in flight and how fast it sends.
pub const Controller = @import("connection/Recovery.zig").Controller;

const datagrams = @import("connection/Datagrams.zig");
/// How a datagram is to go.
pub const DatagramOptions = datagrams.Options;
/// What became of a datagram.
pub const Report = datagrams.Report;
/// A datagram that came, and when.
pub const Received = datagrams.Received;
/// How long the queues of datagrams get.
pub const DatagramLimits = datagrams.Limits;

const streams = @import("connection/Streams.zig");
/// What there is to read of a stream, lent and copied.
pub const Read = streams.Read;
pub const Copied = streams.Copied;
/// How a stream stands, each way.
pub const Fate = streams.Fate;
/// How much of a stream that is reset is still delivered.
pub const Reliable = streams.Reliable;
/// How many streams the peer may open, and the windows.
pub const StreamLimits = streams.Limits;

const handshaking = @import("connection/Handshaking.zig");
/// What a handshake asks of the application, and what it is told.
pub const Request = handshaking.Request;
pub const Answer = handshaking.Answer;
/// What was agreed in the handshake.
pub const Info = handshaking.Info;
