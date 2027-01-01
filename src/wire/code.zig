//! The transport's error codes (RFC 9000 §20.1): what a CONNECTION_CLOSE frame of type 0x1c gives as its
//! reason. An application's codes are its own, plain numbers.

/// A code for closing a connection. Any number of 62 bits may come from a peer.
pub const Code = enum(u62) {
    no_error = 0x00,
    internal_error = 0x01,
    connection_refused = 0x02,
    flow_control_error = 0x03,
    stream_limit_error = 0x04,
    stream_state_error = 0x05,
    final_size_error = 0x06,
    frame_encoding_error = 0x07,
    transport_parameter_error = 0x08,
    connection_id_limit_error = 0x09,
    protocol_violation = 0x0a,
    invalid_token = 0x0b,
    application_error = 0x0c,
    crypto_buffer_exceeded = 0x0d,
    key_update_error = 0x0e,
    aead_limit_reached = 0x0f,
    no_viable_path = 0x10,
    /// RFC 9368: what the two ends say of their versions does not fit the versions they used.
    version_negotiation_error = 0x11,
    _,

    /// CRYPTO_ERROR: the handshake failed with this TLS alert (RFC 9001 §4.8).
    pub fn fromAlert(description: u8) Code {
        return @fromBackingInt(crypto_error | @as(u62, description));
    }

    /// The TLS alert of a CRYPTO_ERROR, null for any other code.
    pub fn alert(code: Code) ?u8 {
        const value = @backingInt(code);
        if ((value >> 8) != (crypto_error >> 8)) return null;
        return @truncate(value); // safe: the low byte is the alert
    }

    /// The first of the 256 codes a failed handshake has.
    const crypto_error: u62 = 0x0100;
};
