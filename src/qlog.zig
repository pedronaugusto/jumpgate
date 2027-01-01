//! qlog: what a connection did, written down for the tools that read it (draft-ietf-quic-qlog-main-schema-16 and
//! draft-ietf-quic-qlog-quic-events-16). `Trace` is where to begin: the program makes one for a connection it wants to know
//! about, gives it with the connection's settings, and writes out what is put into it. A connection without one does
//! nothing for it.
//!
//! A trace has no keys, no tokens and none of what streams, datagrams and the handshake carry. It still tells who spoke to
//! whom, when and how much: see "What a connection did, written down" in
//! docs/design.md, and keep traces as carefully as that deserves.

pub const Trace = @import("qlog/Trace.zig");
/// What a trace is made with besides its memory.
pub const Options = Trace.Options;
/// The form a trace is written in, for a server that gives it out.
pub const media_type = "application/qlog+json-seq";
/// What the name of its file ends with.
pub const extension = ".sqlog";
