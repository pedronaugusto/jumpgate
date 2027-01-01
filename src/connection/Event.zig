//! What a connection tells its application.
const wire = @import("../wire.zig");
const Lifetime = @import("Lifetime.zig");
const IpAddress = @import("std").Io.net.IpAddress;
const StreamId = wire.StreamId;

/// Something the application should hear. Each is said once.
pub const Event = union(enum) {
    /// How early data stands. For a client whose options asked for it, and a server that takes it.
    early: Early,
    /// The handshake is done: the peer is who it was to be, and data can go. `info` says what was agreed.
    connected,
    /// Both ends know that the handshake is done.
    confirmed,
    /// The server gave this end, a client, a token for its next connection: `newToken` lends it.
    token,
    /// The connection is over, or is only answering that it is. Nothing more can be sent. What came before can still be
    /// read. This is the last event.
    closed: Lifetime.Ending,
    /// The peer opened a stream.
    opened: StreamId,
    /// A stream could not be opened before and can be now.
    more_streams: wire.Direction,
    /// There is something to read: data, or the end. Read until there is nothing.
    readable: StreamId,
    /// A write was cut short before, and more would go now.
    writable: StreamId,
    /// The peer gave up what it was sending, and said why. What was not read is gone. Where it still delivered the
    /// beginning, this comes once that was read.
    reset: Said,
    /// The peer does not want what is sent, and said why. The stream was reset with the same code, unless it was before.
    stopped: Said,
    /// The peer has all of a stream that was finished.
    finished: StreamId,
    /// Datagrams came.
    datagrams,
    /// There are reports of datagrams.
    reports,
    /// The connection goes another way from here on: the peer is proven to be at another address, or this end went over to
    /// another socket or to another address of the peer's.
    moved: Moved,
    /// `move` came to nothing: no answer came by the way it was to try. The connection goes on as it did.
    stayed,

    pub const Early = enum {
        /// Streams go though the handshake is not done: those a client opened with the word for it, and at a server its
        /// client's. Whatever comes of them now may come a second time from somebody else.
        ready,
        /// To a client: the server has what came early, and it counts.
        taken,
        /// To a client: the server did nothing with it. Every stream there was is gone, and the next is numbered 0 again.
        refused,
    };
    /// A way to the peer: where the peer is, and the number of this end's socket.
    pub const Place = struct { address: IpAddress, via: u8 };
    /// Several moves nobody was told of are one, from the first place to the last.
    pub const Moved = struct { from: Place, to: Place };
    pub const Said = struct { stream: StreamId, code: u62 };
};
