//! The bytes of QUIC: its headers, frames, packet numbers and transport parameters, read and written, and
//! nothing else. Nothing here allocates, reads a clock or holds a key, and every slice given back lies in the bytes it was
//! read from.
//!
//! What a peer sends is refused by a named error, never by an assertion or an index out of bounds. An error of
//! `packet` or `invariant` drops the packet; one of `frame` or `Parameters` closes the connection, with the code that
//! file's `codeOf` gives.

/// Variable-length integers (RFC 9000 §16).
pub const varint = @import("wire/varint.zig");
/// Reads fields off the front of untrusted bytes.
pub const Cursor = @import("wire/Cursor.zig");
/// What every version has in common (RFC 8999).
pub const invariant = @import("wire/invariant.zig");
/// Packets of versions 1 (RFC 9000 §17) and 2 (RFC 9369 §3.2).
pub const packet = @import("wire/packet.zig");
/// Packet numbers, cut and restored (RFC 9000 §17.1 and appendix A).
pub const packet_number = @import("wire/packet/number.zig");
/// Frames (RFC 9000 §19 and RFC 9221).
pub const frame = @import("wire/frame.zig");
/// Ranges of acknowledged packets (RFC 9000 §19.3).
pub const ack = @import("wire/ack.zig");
/// Transport parameters (RFC 9000 §18).
pub const Parameters = @import("wire/Parameters.zig");
/// A connection id of versions 1 and 2.
pub const ConnectionId = @import("wire/ConnectionId.zig");
/// The token of a stateless reset.
pub const ResetToken = @import("wire/ResetToken.zig");

/// A code for closing a connection.
pub const Code = @import("wire/code.zig").Code;
pub const Version = @import("wire/version.zig").Version;
/// One this package speaks.
pub const SpokenVersion = @import("wire/version.zig").Spoken;
/// Those an end speaks, in the order it likes them.
pub const VersionOrder = @import("wire/version.zig").Order;
pub const PacketNumber = packet_number.PacketNumber;
/// The ECN mark of an IP header.
pub const Mark = ack.Mark;
pub const Frame = frame.Frame;
pub const Frames = frame.Frames;

const stream = @import("wire/stream.zig");
pub const Role = stream.Role;
pub const Direction = stream.Direction;
pub const StreamId = stream.StreamId;
pub const StreamCount = stream.StreamCount;
