//! Stream ids (RFC 9000 §2.1) and the two roles they are divided between.
const aegis = @import("aegis");

/// Which end of a connection.
pub const Role = enum(u1) {
    client,
    server,

    /// The other end.
    pub fn peer(role: Role) Role {
        return switch (role) {
            .client => .server,
            .server => .client,
        };
    }
};

/// Whether one end or both send on a stream.
pub const Direction = enum(u1) { bidirectional, unidirectional };

/// How many streams of one kind may be opened over a connection's life: at most 2^60, past which a stream's id
/// has no encoding.
pub const StreamCount = aegis.int.Ranged(u64, 0, 1 << 60);

/// A stream's id: who opened it, whether both ends send on it, and its place among those of its kind.
pub const StreamId = enum(u62) {
    _,

    /// The stream at `index`, counted from 0, of those `opener` opens in this direction.
    pub fn init(opener: Role, way: Direction, place: u60) StreamId {
        return @fromBackingInt((@as(u62, place) << 2) | (@as(u62, @backingInt(way)) << 1) | @backingInt(opener));
    }

    /// An id as the wire has it. Every number of 62 bits is one.
    pub fn fromInt(value: u62) StreamId {
        return @fromBackingInt(value);
    }

    /// The id as the wire has it.
    pub fn int(id: StreamId) u62 {
        return @backingInt(id);
    }

    /// Who opens the stream.
    pub fn initiator(id: StreamId) Role {
        return if ((@backingInt(id) & 0b01) == 0) .client else .server;
    }

    pub fn direction(id: StreamId) Direction {
        return if ((@backingInt(id) & 0b10) == 0) .bidirectional else .unidirectional;
    }

    /// The stream's place among those of its initiator and direction, from 0.
    pub fn index(id: StreamId) u60 {
        return @truncate(@backingInt(id) >> 2); // safe: 60 bits are left
    }

    /// Whether a limit of `count` streams of this one's kind lets it be opened.
    pub fn isWithin(id: StreamId, count: StreamCount) bool {
        return count.compare(.clamp(id.index())) == .gt;
    }
};
