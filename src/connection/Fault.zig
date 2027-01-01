//! Why a connection closes itself: what the peer did wrong, or what went wrong here, each by its name. `codeOf` gives
//! the code the peer is told.
const std = @import("std");
const wire = @import("../wire.zig");
const Code = wire.Code;

/// What the peer did that no peer may.
pub const PeerError = wire.frame.Error || wire.Parameters.Error || wire.packet.ReservedError || error{
    /// An ACK of a packet that was never sent (RFC 9000 §13.1).
    AcknowledgedUnsent,
    /// More streams than it was allowed (§4.6).
    StreamLimitExceeded,
    /// A frame for a stream of this end's that this end never opened (§19.4 to §19.13).
    StreamNotOpened,
    /// Data on a stream only this end sends on, or a word about data on one only the peer sends on (§3).
    WrongDirection,
    /// More bytes than the stream's window or the connection's allows (§4.1).
    WindowExceeded,
    /// A stream whose end moved, or data past it (§4.5).
    FinalSizeChanged,
    /// A stream reset again with another code (draft-ietf-quic-reliable-stream-reset-11 §5.2).
    ResetCodeChanged,
    /// Bytes of the handshake too far ahead of those that are missing (§7.5).
    CryptoBufferExceeded,
    /// The connection ids in the parameters are not those of the packets (§7.3).
    ConnectionIdMismatch,
    /// More connection ids than this end keeps, or more given up than it can answer for (§5.1.1, §5.1.2).
    TooManyConnectionIds,
    /// A connection id given a second time with something else about it, or to an end that is sent to by none (§19.15).
    ConnectionIdReused,
    /// An id given up that was never given, or the one the packet itself came to (§19.16).
    UnknownConnectionId,
    /// Keys changed again before the last change was acknowledged, or changed back (RFC 9001 §6).
    KeyUpdateRefused,
    /// Bytes of the handshake at a level that is over, or left at one when the next began (RFC 9001 §4.1.3).
    HandshakeDataMisplaced,
    /// A message TLS knows and QUIC forbids: a request for a certificate after the handshake, or a ticket with a limit of
    /// its own on early data (RFC 9001 §4.4, §4.6.1).
    HandshakeMessageForbidden,
    /// The server took early data and allows less than its client remembered (RFC 9000 §7.4.1).
    LimitsLowered,
    /// What the peer says of its versions is not what its packets say, or a list of a server's versions led this end to one
    /// it would not have taken had it known them all (RFC 9368 §4).
    VersionMismatch,
    /// The handshake failed. The TLS alert says how.
    HandshakeFailed,
};

/// The parameters' refusals, told from the frames': both know bytes that end too soon.
pub fn ofParameters(err: wire.Parameters.Error) PeerError {
    return switch (err) {
        error.Truncated => error.WrongLength,
        else => |other| other,
    };
}

/// What went wrong at this end.
pub const OwnError = std.mem.Allocator.Error || error{
    /// As many packets as the cipher allows were sealed with a key, or were refused by one (RFC 9001 §6.6).
    CipherWornOut,
};

pub const Error = PeerError || OwnError;

/// The code a connection closes with. `alert` is the TLS alert of a failed handshake.
pub fn codeOf(err: Error, alert: ?u8) Code {
    return switch (err) {
        error.NoFrames,
        error.UnknownFrame,
        error.LongFrameType,
        error.FrameNotAllowed,
        error.ServerOnlyFrame,
        error.TooManyStreams,
        error.DatagramTooLarge,
        error.OffsetTooLarge,
        error.ReliableSizeTooLarge,
        error.EmptyToken,
        error.ConnectionIdLength,
        error.RetiredBeforeIssued,
        error.NegativePacketNumber,
        error.Truncated,
        => |refused| wire.frame.codeOf(refused),
        error.ServerOnlyParameter,
        error.MissingConnectionId,
        error.PreferredAddressWithoutId,
        error.ChosenVersionNotListed,
        error.ConnectionIdTooLong,
        error.DuplicateParameter,
        error.WrongLength,
        error.OutOfRange,
        error.ConnectionIdMismatch,
        => .transport_parameter_error,
        error.ReservedBits, error.AcknowledgedUnsent => .protocol_violation,
        error.HandshakeDataMisplaced, error.HandshakeMessageForbidden, error.LimitsLowered => .protocol_violation,
        error.ConnectionIdReused, error.UnknownConnectionId => .protocol_violation,
        error.StreamLimitExceeded => .stream_limit_error,
        error.StreamNotOpened, error.WrongDirection, error.ResetCodeChanged => .stream_state_error,
        error.WindowExceeded => .flow_control_error,
        error.FinalSizeChanged => .final_size_error,
        error.CryptoBufferExceeded => .crypto_buffer_exceeded,
        error.TooManyConnectionIds => .connection_id_limit_error,
        error.KeyUpdateRefused => .key_update_error,
        error.VersionMismatch => .version_negotiation_error,
        error.HandshakeFailed => if (alert) |description| .fromAlert(description) else .internal_error,
        error.OutOfMemory => .internal_error,
        error.CipherWornOut => .aead_limit_reached,
    };
}
