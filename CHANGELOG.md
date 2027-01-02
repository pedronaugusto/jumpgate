# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.1] - 2027-01-02

### Security

- While closing, a connection answers with at most three times the bytes it receives.

## [0.2.0] - 2027-01-01

### Breaking

- `dispatch.Dispatch.addressToken`, `endpoint.Tokens.put` and `endpoint.Tokens.take` take the version of QUIC the token is
  for.
- `connection.Server` has to be given the version of the client's first packet, which `dispatch.Arrival`
  (`dispatch.Dispatch.Arrival`) says. `dispatch.Dispatch`, `wire.packet.Sealed` and `wire.packet.Retry` have a version too.
- `connection.Ending` has the case `other_version`, which a `switch` without `else` needs an arm for.
- A client that chose a version it does not list is `error.ChosenVersionNotListed`, in `wire.Parameters.Invalid`,
  `wire.Parameters.Error`, `wire.Parameters.read`, `wire.Parameters.write` and `wire.Parameters.codeOf`, in
  `connection.Connection.InitError` and `connection.Connection.init`, and in `endpoint.BeginError`, `endpoint.ConnectError`,
  `Endpoint.ConnectError` (`endpoint.Endpoint.ConnectError`), `Endpoint.connect` (`endpoint.Endpoint.connect`),
  `endpoint.Incoming.accept`, `Hub.BeginError`, `Hub.ConnectError`, `Hub.connect` and `Hub.accept`.
- That one and `error.VersionMismatch` are in `connection.Fault.Error`, `connection.Fault.PeerError`,
  `connection.Fault.codeOf`, `connection.Fault.ofParameters` and `connection.Ending.fault`.
- `wire.Parameters.max_encoded_len` is larger.
- `wire.Frame` (`wire.frame.Frame`) has the case `reset_stream_at`, and `error.ReliableSizeTooLarge` is in
  `wire.frame.Error`, `wire.frame.Unencodable`, `wire.frame.codeOf`, `wire.Frame.write` (`wire.frame.Frame.write`) and
  `wire.Frames.next` (`wire.frame.Frames.next`), and with `error.ResetCodeChanged` in
  `connection.Fault.Error`.
- Address tokens and files of `Tokens.save` from 0.1.0 are not taken any more: a client is asked once more for proof of its
  address, and `Tokens.load` says `error.InvalidTokens`.

### Added

- Version 2 of QUIC (RFC 9369), and the choice between it and version 1 within the handshake or from a server's list
  (RFC 9368): `endpoint.Options.versions`, `Connect.versions`, `connection.Options.Settings.versions`, each a
  `wire.VersionOrder`. Both ends speak both and like version 1 better.
- `endpoint.Connection.version` and `connection.Connection.version`: the version a connection goes on in.
- `endpoint.Accept.tickets_v2`: the ring for sessions of version 2, which are kept apart from those of version 1.
- `wire.Parameters.version_information`, `wire.SpokenVersion`, and a `version` in the headers `wire.packet` reads and writes.
- A reset that still delivers the beginning of a stream (draft-ietf-quic-reliable-stream-reset-11):
  `connection.Connection.resetStreamAt` and the endpoint's `Stream.resetAt`, for what was `.written` so far or so many
  `.bytes`. The end that gets it offers it with `StreamLimits.reset_at`; without that the call fails with
  `ResetAtUnsupported`.
- `wire.Parameters.reset_stream_at`, the frame `wire.Frame.reset_stream_at`, and `takes_reset_stream_at` in the rules of
  `wire.Frames`.
- BBRv3 (draft-ietf-ccwg-bbr-07) beside CUBIC, which stays the default: `controller: connection.Controller`, `.cubic` or
  `.bbr`, in `connection.Settings` and `endpoint.Tuning`. With `.bbr`, `sending().rate` is what the path was found to
  deliver.
- `jumpgate.qlog.Trace`: what one connection did, as qlog in JSON text sequences, written by `follow` or `drain` into any
  `std.Io.Writer`. A writer that is slow or fails costs events of the trace, which counts them, and not the connection.
- `endpoint.Tuning.qlog` and `connection.Settings.qlog`: the trace a connection writes into. Null, as it is by default,
  costs nothing but the look.
- `Connection.note`, of both `Connection`s: an event of the program's own in the same trace.

### Changed

- A packet of a version that is not spoken is answered with both versions, or those `endpoint.Options.versions` has.
- almanac, which cloak brought in already, is a dependency of its own, for the calendar's time in a trace.
- Developed on preflight 0.28.1.

## [0.1.0] - 2026-12-31

### Added

- `jumpgate.wire`: the bytes of QUIC version 1, read and written without memory of its own, a clock or keys.
- `wire.packet`: the packets of a datagram, before and after their header's protection is taken off, Retry, and packets
  to write, filled up to the length asked for. The PADDING goes before the frames, so it is never read as the data of
  one that runs to the packet's end.
- `wire.invariant`: what every version has in common, and Version Negotiation packets.
- `wire.packet_number`: packet numbers cut to 1 to 4 bytes and restored, with RFC 9000's erratum 9281.
- `wire.Frame` and `wire.Frames`: every frame of RFC 9000 and the DATAGRAM frames of RFC 9221. A frame its packet or its
  receiver does not allow is refused.
- `wire.ack`: the ranges and ECN counts of an ACK frame, walked where they lie, and written from a list, as many as fit.
- `wire.Parameters`: transport parameters, with their bounds and `max_datagram_frame_size`.
- `wire.Code`: the transport's error codes. `codeOf` in `wire.frame`, `wire.Parameters` and `wire.packet` gives the one
  an error closes the connection with.
- `jumpgate.connection.Connection`: one connection, of a client or a server, without I/O. Its handshake is cloak's, with
  a peer known by a certificate or by the pin of a raw public key.
- Streams both ways, with credit for the stream and the connection, windows that grow, reset, stop and `finishStream`. The
  peer is told of credit by what it has left, so a stream goes on while others hold most of the connection's window.
- A stream that comes in more than 1024 pieces goes on: what is past them is not acknowledged and comes again.
- Datagrams with `urgency`, `expires`, `replaces` and `report`, in one order with the streams. A small one that is sent
  steadily never waits behind a download on the same connection.
- Loss detection and probes, CUBIC with HyStart++, pacing.
- Key updates from either end, and before a cipher's limit. Idle time, keep-alive, `close`, and `finish`, which waits until
  the peer has everything. `keep_alive_for = .streams` keeps a connection only while a stream is open both ways.
- A client follows a Retry.
- A server follows a client whose address changes: it challenges the new address, sends no more than three times what
  came from there until that is answered, and goes back where it is not. `connection.Connection.receive` is told where a
  datagram came from, `send` says where each goes, and `peerAddress` where the peer is.
- An endpoint gives each peer up to four connection ids, as many as it keeps, with reset tokens that hold after a
  restart, and another for each one it gives up. A client that goes elsewhere has one nobody saw before, and is sent to
  by another of its own. `connection.Connection.wantsId`, `giveId`, `hasGoneId` and `takeGoneId` are for a program that
  sorts datagrams itself, `Dispatch.assignMore` and `withdraw` its table's side.
- A client goes over to another network while it is connected, with its streams and datagrams. An endpoint of
  `Endpoint.bind`'s on the unspecified address does so by itself where nothing is answered any more, within some 300 ms at a
  round trip of 40: `endpoint.Options.roams`. `endpoint.Connection.move` goes to the system's routes, an interface or a
  socket of the program's at once, without a pause where both ways work. `moves` and the wait for `moved` say where the peer
  and this end went, on both sides, and `localAddress` where this end is.
- `Settings.pins_peer` and `endpoint.Tuning.pins_peer`: a server asks its clients not to go over to another network, where a
  balancer sorts packets by their addresses. A client keeps to it, and `move` is `error.MigrationDisabled`.
- A server hands its clients from the address they came to over to another once the handshake is done, as a game host does a
  match from the address all players know to the machine it is on: `endpoint.Endpoint.prefer`, and `Server.preferred` for a
  program with a loop of its own. A client goes with `goes_to_preferred`, in `endpoint.Tuning` and `Settings`. It is off, as
  the address is the server's word alone.
- A client that comes back goes on with its session where `tls.resumption` has a `cloak.tls.SessionCache` and the server's
  `tls.tickets` a ring of `cloak.tls.TicketKeys`: without the server's certificate and signature. Both outlast a restart
  where the program saves them.
- A client that comes back is believed to be at its address at once, by a token its server gave it before (RFC 9000
  §8.1.3). An endpoint gives one to each client by itself, and believes each once while `Limits.tokens` has room; a
  client's program keeps them in an `endpoint.Tokens`, given as `Connect.tokens`, which `save` and `load` carry over its
  end. For a program with a loop of its own: `connection.Connection.wantsToken`, `giveToken`, `newToken`, the event
  `token` and `Client.token`.
- For a program with a loop of its own: `connection.Connection.move`, `wantsWay` and `noWay`, `Settings.roams`, the
  events `moved` and `stayed`, `Outgoing.via` for the socket a datagram leaves by, and `socketInUse` and `uses` for
  those it has. `receive` is told the socket a datagram came by.
- `connection.Connection.receive` takes the moment a datagram arrived, which may lie before the call: the round trip is
  measured with it. Every datagram sent with `report` gets one, `.lost` where the connection ended first.
- `connection.Connection.unreadable`: how many packets came that could not be read.
- `connection.Connection.info` answers until `deinit`, however the connection ended.
- `connection.Connection.peerLeaf` and `certificateRequested`, also on `endpoint.Connection`;
  `connection.Connection.alertSent` and `echRetryConfigs`. `endpoint.Failure` has the alert, whether a certificate was
  asked for, and the configurations. Each attempt empties it first.
- `connection.Connection.isConfirmed`, `isAddressProven`, `progress`, `peerId` and `peerResetToken`, for whoever sorts
  datagrams by connection.
- Early data (0-RTT, RFC 9001 §4.6): `Client.early` and `Server.early` of `Options`, `connection.Connection.openEarly`,
  `isEarly` and `early`, and the event `early`. A client that comes back sends on streams opened with the word, by the
  limits it remembers. A server takes that by a `cloak.tls.quic.ReplayGuard`, once, and from an address that a token or a
  Retry proved; from any other with `EarlyData.takes_unproven`. Refused, its streams are gone and the next is numbered 0.
- The same between endpoints: `endpoint.Connect.early` has `connect` return at once for a client that comes back, and
  `endpoint.Accept.early` has a server take what such a one sends. `endpoint.Connection.open` and `tryOpen` take an
  `endpoint.Opening`, whose `early` is the word for one stream. `Stream.early` says which began so, every call on one the
  server did not take is `error.EarlyRejected`, `Connection.confirmed` waits for the handshake, `Connection.early` says how it
  stands, and `isAddressProven` whether the client is where it says. Early data that overtakes its client's first packet is
  kept, sixteen datagrams in all: `Dispatch.Route.ahead`.
- `wire.Parameters.remembered` and `holds`: what a session is kept with, and whether a server still allows as much.
- `connection.Connection.hold`, `letGo` and `fate`: a stream that is held can be asked about after its events, how each of
  its halves stands, and counts against its limit until it is let go.
- `endpoint.Stream.fate`: how a stream stands each way, with the code the peer reset it or stopped it with, after the
  connection's end too. A wait for what `Stream.changedSince` makes of it ends where that is otherwise than the caller saw
  it: when the peer has all of a stream, when it gives one up, and not for bytes that come.
- `jumpgate.dispatch`: which connection a datagram belongs to, new clients, Version Negotiation, Retry, tokens that prove
  an address, refusals and stateless resets, with a limit on what strangers can have a server keep and send. Datagrams of
  other protocols on the same port are given back.
- `dispatch.Limits.waiting`: an eighth of the row is for clients that have not proven their address, who are asked for a
  token past it. A client's first packet is opened before anything is kept for it. `Options.patience` says how long a
  client waits for `accept`; one that has proven its address goes first, and one whose address has a quarter of the
  handshakes lets others go before it, so that it holds no more while others wait. A handshake whose client is silent for
  three seconds makes room where others wait and no task is free, or for one second where its address has its quarter:
  `error.HandshakeDisplaced`, counted by `Census.displaced`.
- `jumpgate.Endpoint`: connections over a UDP socket and any `std.Io`, as client and server at once. Handshakes run on the
  task that connects or accepts; streams have a reader and a writer; `Outbox` sends many connections' datagrams in one go
  from a program's own thread.
- `endpoint.Group`: several endpoints on one port, for a server that has more to do than one processor can. With
  `Options.is_full_speed` each has a socket of its own on Linux and FreeBSD, and the system spreads what comes: on Linux by
  the connection ids. Elsewhere they have one socket, and the first deals out what it receives. `Group.spread` says how it
  came out, as a system may refuse the best. Tokens and `Options.limits`
  hold for all of them together, an `Outbox` sends for the connections of any, and `Census.handed` counts what one received
  for another. The clients of one that was closed alone, or whose socket failed, are met by the others.
- `endpoint.Stream.tryRead`, `tryWrite`, `take` and `release`, `endpoint.Connection.tryOpen`, `tryAccept` and `openable`,
  which never wait, and `Connection.wait` for the first of several things, with a timeout: it returns that one's place in
  the list. `Connection.nextReadable` names the streams with something to read, one after another, and `any_readable` waits
  for one, so that a driver of many streams does not ask each.
  `Connection.say` ends a wait for something the program itself says, and `sayOne` that of one task. A read after `stop` is
  `error.StreamEnded`, also one that waits already.
- `connection.Connection.writeParts` and `endpoint.Stream.tryWriteParts`: several slices and the stream's end in one
  call, so that a small answer is one packet.
- `endpoint.Stream.deinitWith` and `endpoint.Connection.deinitWith` let go with an error code of the program's own.
- A task may let go of an `endpoint.Stream` that another still waits on or asks about: the other is told `StreamEnded`.
- `Endpoint.census` says how many connections there are, what strangers sent, how many datagrams the system did not send,
  and what was dropped. A datagram the system has no room for is tried again a little later by the endpoint's own task:
  `Outbox.flush` never waits for the socket, and a tick's datagrams are dropped only where the next tick's wait too.
- `connection.Connection.held` and `endpoint.Stream.held`: how many bytes written the peer has not acknowledged, which
  tells a slow network from a peer that is gone.
- `connection.Connection.isSettled`, `endpoint.Connection.isSettled` and the wait for `settled`: no stream that goes
  both ways is left, the peer having all of each and the application done with it, `connection.Connection.letGoRefused`
  for one that was held as the server refused it; `connection.Connection.heldInAll` and `endpoint.Connection.held`, what
  it has not acknowledged of all of them.
- `examples/game.zig`: a small game server and three players, on the public interface alone.
- `endpoint.Connection.eql`: whether two handles are one connection's.
- `connection.Connection.heardAt` and `endpoint.Connection.heardAt`: when something of the peer's came last.
- `connection.Connection.prioritizeTheirs` and `endpoint.Connection.prioritize`: how soon a stream of the peer's goes,
  by its id, though the program let go of it or has not accepted it yet. `Which` says whether it is there, over, to come
  or not allowed. `which` says so without setting anything, of this end's streams too.
- `connection.Connection.sendDatagramParts` and `endpoint.Connection.sendDatagramParts`: several slices in one datagram.
- `connection.Connection.crowdedOut` and `endpoint.Connection.crowdedOut` count the datagrams that never went because
  the queue was full, and `endpoint.Connection.overflowed` those that came and gave way before the program took them.
- What a connection's streams hold is bounded by its window and `send_buffer`, on however many streams a peer spreads what
  it sends or keeps back.
- Packets become as large as each path carries, up to 1472 bytes (RFC 8899), and small again where a path begins to swallow
  them: `Settings.packet_ceiling`, and for an endpoint `Tuning.packet_ceiling` on a socket with
  `Abilities.is_unfragmented`. `maxDatagram` follows, and `Sending.packet` says how large they are.
- ECN (RFC 9000 §13.4): marks that come are counted and reported, and with `Settings.marks` packets go marked, which is
  tried on each path and given up where marks get lost. The window falls where a router marks.
  `connection.Connection.receive` is told each datagram's `wire.Mark`, `Outgoing.mark` says which one it is to have, and
  `Sending.marks` and `marked` how it fares. For an endpoint on a socket with `Abilities.marks`.
- `Endpoint.adopt` is told what a socket of the program's was set to do, by `endpoint.Abilities`.
- A packet that is acknowledged after later ones were has others given as long on that path before they are called lost,
  three probe timeouts at most, and that is judged anew after sixteen losses. What such a packet held goes once more
  when a probe would have gone, or as soon after as its stream has nothing else to send. The window gets back what a
  loss took once all its packets came. `Sending.returned` counts them. After a packet of the handshake was called lost
  and nobody can say any more whether it was, the window doubles as before.
- `endpoint.Options.is_full_speed` has an endpoint set its own socket to what std has no option for: large packets and ECN
  marks, and on Linux many datagrams in one send and one read. `Endpoint.abilities` says what the system gave.
- `endpoint.Abilities.segments` and `is_joined`, for a socket that cuts one send into many datagrams (`UDP_SEGMENT`) and joins
  many into one read (`UDP_GRO`). A send of several that the system refuses goes again one by one.
- `endpoint.Options.interface` keeps an endpoint to one network interface on Linux, macOS and Windows, and is
  `error.OptionUnsupported` elsewhere. The endpoints of a `Group` on Linux have it before they share their port, so that
  the system goes by the connection ids there too.
- `endpoint.ConnectError` and `endpoint.BeginError` name why no connection came of an attempt.
- `Endpoint.connect` ends at once with `error.NetworkUnreachable` where the system says of the first datagrams that nothing
  can go to the address. A refusal after one went is a lost datagram. `connection.Connection.noRoute` is that for a loop of
  the program's own, and the connection's end is `no_route`.
- `Endpoint.deinit` sends what its task had in its hands and what each connection has left: a peer hears of a `close` though the
  program lets go of the connection and the endpoint at once.
