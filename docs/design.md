# Architecture

jumpgate is QUIC for Zig. It is built from the bottom, and four layers are here: `wire`, the bytes of the protocol,
`connection`, one connection without I/O, `dispatch`, which sorts datagrams by
connection, and `endpoint`, all of it over a socket. Its runtime closure is jumpgate → cloak, almanac, aegis → std.

This describes the implementation in this repository. Change it with the code when a rule changes.

## Layers

One module, `jumpgate`, root `src/jumpgate.zig`. Each layer imports only those below it.

- `wire` reads and writes packets, frames, packet numbers and transport parameters. It allocates nothing, reads no
  clock, does no I/O and holds no key and no connection.

- `connection` is one connection of either role: the handshake through cloak, keys, streams, datagrams, loss,
  congestion, closing. Bytes and a time go in, bytes and a time come out. It reads no clock, asks for no randomness and
  does no I/O.

- `dispatch` finds the connection a datagram belongs to, meets new clients, and answers for connections that are not
  there: Version Negotiation, Retry, stateless reset, a refusal. It does no I/O either, and knows a connection by its ids
  alone.

- `endpoint` is a socket and the connections over it: two tasks, locks, waiting. It does its I/O through the `std.Io` it
  is given, but for one option of a socket std has no name for, and imports no package but aegis and cloak.

Beside them, `qlog` writes down what a connection did. `connection` tells it and reads nothing back.

`wire` knows nothing of keys: where one is needed, it says which bytes it
works on.

Inside `src/wire/`, lowest first:

- `varint.zig`, `code.zig`, `version.zig`: variable-length integers, error codes, versions and the order of those spoken.
- `Cursor.zig`: reads fields off the front of untrusted bytes.
- `stream.zig`, `ConnectionId.zig`, `ResetToken.zig`, `packet/number.zig`: the values packets and frames are made of.
- `invariant.zig`: what RFC 8999 says of every version.
- `packet.zig`: packets of versions 1 and 2. `ack.zig`: what an ACK frame holds.
- `frame.zig`, `Parameters.zig`: frames and transport parameters.

## Bytes from a peer

**Every malformed input is a named error.** Fields are taken through `Cursor`, which compares with what is left before
it takes. A length from the wire is compared as the 62-bit number it is and made a `usize` only once it is known to lie
in the slice, so a target with 32-bit addresses refuses what one with 64 does.

**An error drops a packet or closes the connection, and its set says which.** Nothing in a header is authenticated until
the payload opens, so an error of `packet.Packets` or `invariant` drops the packet: a connection that closed for one
could be closed by anybody. An error of `frame.Frames` or `Parameters.read` comes from bytes that opened, and closes.
`codeOf` maps it to the code RFC 9000 names. The mapping is a `switch` without an `else`, so a new error does not
compile until it has a code.

**Reserved bits wait.** `Unmasked.checkReserved` is a call of its own, made after the payload has opened. Done sooner it
would tell a sender something about the header's key (RFC 9001 §9.5).

**Work is bounded by the bytes.** An ACK frame may claim 2^62 ranges. Each takes two bytes, so a count past half of what
is left is refused before any is walked. The ranges are walked twice, once when the frame is read, which finds every
fault, and once by whoever uses them; no table is filled. A row of PADDING is one frame with a count.

**Nothing is copied but ids and tokens.** Data, reasons and tokens for a Retry lie in the datagram. Connection ids are
values of 20 bytes, because they outlive it.

## Values that cannot be written wrongly

A number that has no encoding cannot be named: variable-length integers are `u62`, stream counts end at 2^60, the
exponent of a delay at 20. What is left, an offset whose data runs past 2^62-1 or a token without bytes, is one
`check` that `Frame.write` and `Frames.next` share, so jumpgate sends no frame it would refuse.

Bytes that were written longer than needed are read, except a frame's type, where RFC 9000 §12.4 lets an endpoint
refuse them. All numbers are written in the fewest bytes but one: a packet's length has 2 bytes, or 4 in a large
buffer, as it is written before the payload is known.

## Packets

`Packets` walks a datagram. A packet is read as far as its unprotected fields go and given as `Sealed`, with the bytes of
that packet alone. The next is found by the length, so a packet that is dropped for its contents does not take the
others with it, and one whose length is unknown does.

A short header does not say how long its id is, so `Packets` is told what this endpoint's ids have. A packet to another
id than the first of its datagram is dropped (§12.2).

The order of unmasking is the RFC's: `sample`, a mask from the layer with keys, `unmask`, `packet_number.restore`, open,
`checkReserved`. Writing is the reverse: `Draft.begin`, frames into `room`, `finish`, seal, `mask`. `finish` adds PADDING
so that there is always a sample, and puts it before the frames: behind a STREAM or DATAGRAM frame that has no length it
would be read as that frame's data, and `Draft` does not know which frames were written.

A long header's type bits mean something else in each version (RFC 9369 §3.2), so a header that is read or written has its
version. A packet of a version that is not spoken is `unsupported`, with its two ids and nothing more.

## Packet numbers

`truncate` follows erratum 9281 to RFC 9000 appendix A.2: the algorithm as printed takes one byte too few when 2^7,
2^15 or 2^23 packets are unacknowledged, and the peer may then restore another number. `restore` is appendix A.3, with
one step more: where it would give a number past 2^62-1, it takes the one a window below.

## Transport parameters

A field that is not sent and one with its default value are the same to a peer, so `Parameters` has one form for both and
leaves defaults out. A known parameter given twice is refused. Of the unknown ones nothing is kept, so a repeat among
them is not seen: finding it would take memory as long as the peer likes, and the RFC does not ask for it.

Whether the ids in the parameters are those of the packets (§7.3) is the connection's to compare. `wire` checks that the
ones that are always sent are there.

## A connection

```zig
connection.receive(now, via, &from, mark, bytes); // a datagram came to socket `via`
while (connection.send(now, &buffer)) |out| ... // the datagrams to send now
connection.deadline();                          // when to call expire
connection.expire(now);
while (connection.next()) |event| ...           // what the application should hear
```

**It is a value the caller keeps in place.** It holds keys, so it is made where it stays (`init(&connection, ...)`) and
is not copied. A connection is used by one task at a time; the layer above it decides which.

**One owner for each state.** `State` puts the parts together and `incoming` and `outgoing` work on it. No part reaches
into another; what one needs of another is passed to it.

| File, in `src/connection/` | Owns |
| --- | --- |
| `time`, `list`, `Urgency` | the types of time, a list through its members, how soon something goes |
| `Ranges`, `Ring`, `Shelf` | a set of ranges, bytes by their offset, slots whose buffers are used again |
| `Acks` | the numbers received in one space, and when an ACK has to go |
| `Rtt`, `HyStart`, `Cubic`, `Bbr`, `Pacer` | the round trip, the congestion window by either way, how fast packets leave |
| `Missing` | the packets called lost that may have come after all, and how long one is waited for |
| `PacketSize`, `Marks`, `Strikes` | how large a packet the path carries; whether it keeps ECN's marks; rounds of losses in a row |
| `Sent`, `Builder` | the packets in flight of one space and what was in each; one packet while it is filled |
| `Recovery` | the three spaces' numbers, loss, probes |
| `Keyring` | the packet keys and the version they are of, key phases, the limits of use |
| `SendBuffer`, `Assembler` | a row of bytes on its way out, and one put together |
| `Handshaking` | cloak's handshake, the CRYPTO bytes of its three levels, which version it comes to, and what is remembered for early data |
| `Stream`, `Streams` | one stream; all of them, with their limits, credit and order |
| `Datagrams` | both queues of datagrams, and the reports |
| `PeerIds`, `LocalIds` | the ids the peer gave to send to, and those this end gave it |
| `AddressToken` | what a server gives its client for the next connection, until it has it |
| `Path` | one address of the peer's: what came and went until it is proven, the challenges to answer and those asked |
| `Lifetime`, `Fault` | idle time, closing, draining; why a connection closes itself |
| `Event`, `Options` | what the application hears, and what it gives |
| `State` | all of these for one connection, with where the peer is, its token and what it is about to say |
| `incoming`, `outgoing`, `timers` | nothing: they read packets into `State`, write them from it, and move it on with time |

**Errors.** What a peer does wrong is a named error in `Fault`, whose `codeOf` is a `switch` without an `else`. `receive`
returns nothing: a packet that cannot be read is dropped, and a fault in one that opened closes the connection, which the
application hears as the event `closed`. Memory that runs out while a packet is read or written closes it too, with
INTERNAL_ERROR; in a call of the application's it is `error.OutOfMemory`, and nothing has changed.

**Numbers and acknowledgements.** The ranges received are kept to 64; past that the lowest go, and whatever is below
them is taken for a duplicate. Every second packet that asks for an ACK gets one at once, and so does one out of order;
otherwise it waits for `max_ack_delay` or for a packet that goes anyway. In 1-RTT some numbers are skipped, at random
distances, and an ACK of one, or of a number not sent yet, closes the connection.

A packet with data that would be a stream's 1025th piece behind a gap is not acknowledged. Its sender takes it for lost
and sends the data again, the oldest first, and a piece at the front is always taken. The packet's other frames have
acted by then, so its number is kept, and a copy of it does nothing: sixteen such numbers in each space, and past them the
lowest goes and is taken for received, with every number below it. The data comes again under a new number.

**Loss** is RFC 9002's, with what a packet held kept as a list of records beside it. A lost packet is never sent again:
its records say what is to be sent anew, and the parts decide whether it still matters. A probe carries the oldest data
that is unacknowledged and did not go again yet.

**A loss costs what the lost frame holds**, not what else was acknowledged: the ranges are found by a search and taken off at
the front without moving the others. A peer that acknowledges every other packet makes 1024 pieces of a stream at most;
past them an ACK is not kept and its bytes go again.

**An ACK costs what it says that is new**: a search for each of its ranges, and a look at each packet it is the first to
name. A packet that is waited for holds all behind it in `Sent`, so thousands may lie there that are settled. A walk steps
over them: each knows how far on the next is that may still fly, and leads farther each time a walk comes by. What is lost
or late is looked for from the oldest in flight up to the first that is neither, as all behind that went later. So it does
not matter how many frames a peer writes, or how long it holds an ACK back. Of the packets behind one that is waited for a
space keeps 8192 at most: past that it is lost. Those in flight are bounded by the window.

**A loss may be none**: a network that lets packets overtake each other, as mobile ones do, has late ones look lost.
1-RTT packets that were called lost are remembered for three probe timeouts, 512 at most. Every packet that is
acknowledged after a later one was, called lost or not, says what the path needs: how many numbers late it was, and how
much longer than a round trip it took. From there on a packet is given as much before it is called lost, up to 8192
numbers and those three probe timeouts, past which nobody would hear of it.

One probe timeout is no bound for that, though a probe would ask for the packet then. The round trip is measured by the
newest packet of an ACK alone (RFC 9002 §5.1), and where packets overtake each other the newest there is was a fast one.
The smoothed round trip and four times its variation are those of the fast ones, and shorter than what late ones take:
on a way of 5 to 45 ms many come later than that, all those would be taken for losses, and the window would stay small.

**What is late goes again before it is lost.** Where the path needs longer than a probe timeout, what a packet held is
sent once more when a probe would have gone, so a reader waits no longer than if it had been called lost. The packet
stays in flight: the window is not cut, and no probe is counted. Where its stream has more to send that goes first: the
window is what holds it back, and copies would take room in it. What is late then goes as soon as nothing else is left, so
the end of a download does not wait for a loss either. Datagrams go once, as ever. RFC 9002
(§6.2.1) sets no probe while a packet waits to be lost by its age, as that comes sooner. Here it may not, so once all
such packets have gone again a probe is set for those behind them.

**What a path needs is judged anew after sixteen losses**: a packet is given then what the late ones among these needed,
and where none was late, as little as at first. RFC 8985 (§6.2) goes back to where it began after as many. But it learns
only from what it called lost in error, and has to do that again on a path that has not changed. The count is of losses
and not of time, as waiting costs nothing where nothing is lost.

**A peer that holds ACKs back** has its own losses found later, three probe timeouts after they went at most, and gets
nothing else by it. What it has not acknowledged keeps its place in the window, each loss takes its part of the window
when it is found, and until then its data comes later. The window grows by what was acknowledged alone, and a peer that
says it has what it never got can be told by the numbers left out.

Where all packets of the last loss came, the window, the curve and the threshold are again what they were before it (RFC
9438 §4.9.2). The handshake's packets are remembered too, for as long as there are keys for their ACKs. Where these go
before all is known, as they do a moment after the last packet, the window stays smaller but doubles again: one late
packet among the first ten is no measure of the path, and would cost a player on a mobile network the start of every
match. TCP goes on so after a lost SYN (RFC 5681 §3.1); RFC 9002 (§7.3.2) lowers the threshold for good. That gives
nothing back once a router marked or the path was dead. quic-go waits longer too, and msquic, quinn and Linux's TCP give
back the window; msquic and quinn call a packet lost after three numbers or nine eighths of a round trip on every path.
What was in the packet has gone a second time by then, and a datagram's report has said that it was lost.

Losses in a row are one row though they are found in several steps, so a path that was dead for three probe timeouts is
known as such (§7.6.2); its least round trip is measured anew.

**Congestion** is CUBIC (RFC 9438) with HyStart++ (RFC 9406), paced with a burst of ten packets. The window grows only
while it is what holds the sender back. NewReno stands beside the tests, as what CUBIC is compared with.

**BBR** (draft-ietf-ccwg-bbr-07) takes its place where the settings say so, each end for itself. The two are the arms of a
union inside `Recovery`, and nothing foreign can be put there. A packet that leaves keeps a snapshot beside its record: what
had been delivered and lost by then, what was in flight, and whether the program was the limit. The ACK of it gives a rate.
The highest of two cycles is the bandwidth and the shortest trip of ten seconds the round trip. The pace comes from the
first and the window from both. With CUBIC no snapshot is made. All is reckoned in whole numbers, products in 128 bits.
What the draft leaves open, or says of TCP, is this here:

- A recovery begins with a loss and ends with the ACK of a packet that went after the loss was found (RFC 9002 §7.3.2).
  What `Missing` says came after all gives back the bounds and the state of before, as the draft has it for a recovery that
  was none. Losses of the handshake that can no longer be judged give nothing back.
- Persistent congestion stands for the draft's retransmission timeout: four packets are left, the draft's least and not the
  two of RFC 9002, the round trip is measured anew, and the window comes back with the first ACK of a packet sent after it.
  A probe timeout by itself changes nothing.
- A mark of ECN counts as more loss than the draft's two of a hundred. It ends Startup and a probe, lowers the bounds of the
  short term, and is not taken back.
- A packet that was larger than the path was known to carry, and one sent by another way, say nothing of the path when they
  are lost. A new path begins with Startup and the round trip its challenge took.
- The program is the limit where nothing waits and the window has room, and also where an address is not proven and nothing
  more may go there.
- When the next probe for bandwidth comes is left to chance, drawn from the numbers that come with a packet that leaves.

**A packet is as large as the path is known to carry** (RFC 9000 §14.3, RFC 8899). It begins with the 1200 bytes every
path has to carry. Once the handshake is confirmed a PING padded to the largest size of use goes out: 1472 bytes, 1452
to an address of IPv6, or less by the settings and the peer. Where it is acknowledged that was all, one packet from each
end. A size that is lost three times is taken for too large, and the search goes on by halves to within 32 bytes:
fifteen lost packets on the worst path, once in ten minutes. None of them counts as congestion, and none holds anything
that has to arrive.

A path that begins to swallow large packets mostly tells nobody. Three rounds in which larger packets were lost, and
none as large came through that went later, bring the size back to 1200. Packets that go for a probe timeout have 1200
in any case, or a path that swallows would never answer. The search begins again after five seconds, and each time it
was too soon after twice as long. `maxDatagram` follows the size, so it may fall; a datagram that was accepted before
goes all the same, in a packet as large as it needs. A new path begins with 1200, and until an address is proven nothing
larger goes there.

An answer says something only where no router and no kernel cuts datagrams into pieces. So 1200 stays the size unless
the endpoint had the system forbid that, or the program says that its socket does.

**ECN** (RFC 9000 §13.4) lets a router whose row is long say so before it drops anything, and the window falls as for a
loss. What comes is counted by its mark and reported in every ACK. What goes is marked with ECT(0), once the handshake
is confirmed, and only where the socket is known to carry marks. The first ten packets, or those of three
probe timeouts, are a test. A path is marked on once the peer counted one as it went. It is marked no more where the
counts do not add up, where all of the test were lost, and where all came with the mark of congestion. Later three
rounds in which marked packets were lost and none came through end it too; packets larger than 1200 bytes do not count
there, as their size is the likelier cause. ACKs alone and packets that go for a probe timeout have no mark. A new path
is tested anew.

**One order for streams and datagrams.** Both have an `Urgency`, RFC 9218's 0 to 7. The most urgent goes first. Among
equals datagrams and streams take turns by packet, streams that share take turns by packet too, and those that do not go
one after another. A peer that says how soon it wants an answer names the stream by its id (RFC 9218 §7), and that may be one
the program let go of with data still to go, one nobody accepted yet, or one whose first frame has not come:
`prioritizeTheirs` sets the first two and tells the third from one that is over and one that was never allowed. `which` tells
the same and sets nothing, for a datagram that names its stream.

**A small steady sender never waits behind a download.** Streams leave a part of the window and of the pacer's burst alone:
twice what datagrams took in the last round trip, and always one more. A packet asks for the bytes it needs and not for a
full packet's, so what streams leave is enough. After a loss the window falls at once and what is in flight does not;
seven tenths of what arrives may go meanwhile (RFC 6937), and streams leave the same part of that. An ACK that may still
wait stays out of a packet that a datagram fills.

With BBR that holds too, and up to four packets in flight of a sender that has no more to send go without asking the pacer.
The window is never below those four, so a game's ticks do not notice when the round trip is measured anew. Who has more in
flight is held to half of what the path holds for that time: 200 ms, the round trip then under way, and before them the time
until few enough are in flight.

**Credit is taken when bytes are written**, not when they are sent. `write` takes as many bytes as the stream's and the
connection's windows and the buffer allow, so what is buffered can always go, and `credit` says before a write how much
it will take. The receiver's windows double when half of one is read within two round trips, to a cap. `read` gives
credit back; `peek`, `take` and `release` do its parts one by one. A stream that is let go gives back what was taken and
not released. One write may have several parts and the stream's end behind them (`writeParts`), so a small message with
its header is one frame of one packet; the end is taken only with the last byte.

**The peer hears of credit by eighths of a window**, and before that by what it has left: a new limit goes out where it
gives an eighth, as quinn's does, or as much as the peer still has, and a packet's worth at least. That is looked at
when bytes are given back and also when they come, as the peer may use up its limit after the last was given back. A
peer that has nothing left hears of every byte, so nothing that was given back is held back. No clock is asked: quinn,
quic-go (a quarter) and msquic have none for it either, and what a slow network has taken shows in the acknowledgements
(`held`), which come with every other packet and not with a window's part.

**A stream's memory follows its bytes.** It begins with 256 and doubles as far as the last byte that came, or was
written, needs, so a small message on each of a hundred streams takes 25 KiB. What came is counted against the
connection's window by that same last byte: so the window bounds the memory, whatever a peer sends and on however many
streams. What is not needed any more goes back when bytes are read or acknowledged, once a stream uses a quarter of its
memory or less, but only while the connection's streams have more than 64 KiB in that direction: below it they keep
theirs, and a reader or a peer that keeps up costs no call to the allocator. Each doubling needs new bytes and each
halving that three quarters were read, so a byte is copied a bounded number of times.

A reset is heard at once and ends the data that was unread, unless it promises some of it. A stream counts against the limit until its end or its reset
is acknowledged and the application has heard of its end. One that is held (`hold`) counts until it is let go: whoever
wakes tasks by stream asks about a stream later than the event came.

**A reset can leave a stream its beginning** (draft-ietf-quic-reliable-stream-reset-11), for a header that has to arrive
though the rest is given up. `resetStreamAt` promises what was written so far, or less of it. The send buffer is cut
there: what lies below is sent until it is acknowledged, what lies above is forgotten. Everything written has its credit
already, so the final size, the farthest byte that went or was promised, is always within the peer's limits. A later
call can promise less, never more, and a plain reset or the peer's STOP_SENDING takes all of it back. The code and the
final size stay those of the first reset, as the draft wants. Each frame that was sent is noted with its reliable size,
so an ACK of an older one that promised more does not end the stream.

The reader gets the promised bytes, and only then hears of the reset: `fate` is `open` and there is no event until the
last of them is read. What came past them is thrown away and its credit given back at once, though the draft would let it
be read: so a reader sees the same bytes whatever the network did. Of several resets the one that promises least holds,
in whatever order they come.

An end offers to take such resets with `reset_at`. Where it does not, the frame is unknown to it and closes the
connection, and where the peer does not, the call fails before anything is sent or changed: a plain reset in its place
would lose what the caller relies on. An end that promises nothing sends RESET_STREAM, which every peer knows. The offer
is remembered for early data, as the limits are.

**Datagrams** lie in two bounded queues. When the outgoing one is full the oldest of the least urgent goes; when the
incoming one is, the oldest. Both are counted, so a program that needs no report of each still sees that it sends too
much or reads too little. A datagram that `replaces` another takes its place in the row, so one that is replaced often
still gets its turn. Reports are collected and read in one go; their room is made when the datagram is queued. The
buffers are used again, so a connection that is warm allocates nothing for a datagram.

**Keys.** One key is tried for each packet: the phase bit and the packet's number say which. The keys of the next phase
are made before they are needed. An update comes from either end, or from the connection itself before a cipher's limit is
reached; a second one before the first was acknowledged is a fault.

**Codes.** A failed handshake closes with the code of its TLS alert, but for what RFC 9001 calls a violation of QUIC: bytes at
a level that is over, a request for a certificate after the handshake, a ticket with a limit of its own on early data.

**Keeping alive** is for the connection or for its bidirectional streams (`keep_alive_for`). A client that waits for an
answer may not lose its connection to the idle time, and one that keeps the connection for later has no reason to hold
it, and a server's memory with it, for as long as both live. Streams one way are not counted: a protocol has some that
never end.

**Closing.** `close` ends at once, `finish` once all that was finished is acknowledged and the datagrams have gone. The
closing state answers fewer and fewer packets, with at most three times the bytes that came since it began: it opens none of
them, so they may be anybody's. Draining says nothing. Both last three probe timeouts, then `isOver`.

**Where the peer is** (§9). A client's address may change once the handshake is confirmed, mostly because a router gave
it another port. `State` has a `Path` for the address in use, one for the address the client was last proven to be at
while the one in use is not proven, and one for another address it left or sent a probe from. That one is forgotten when
nothing came from it for three probe timeouts, a second at least each. A client looks at nothing that does not come from
its server.

- The server moves on the newest packet that is more than a probe, and sends there at once. Until the address is proven no
  more than three times what came from it goes there, in smaller datagrams where a full one may not: a tick's go on.
- It challenges the new address, and the old one too: a client that is still there answers with more than a probe, which
  brings the server back. The new one is given up after three probe timeouts, a second at least each, and the server goes
  back to where the client was.
- A small challenge proves the address, and a full one after it that the path carries full datagrams. Two challenges to one
  address are a probe timeout apart, 50 ms at least, however often the client comes and goes.
- What an address was asked is remembered when the client leaves it, so an answer proves it still, and the client that comes
  back goes on from there. One that sends from two addresses by turns is proven at both.
- Where more than the port changed, the round trip, the window and the pacing begin anew once the address is proven (§9.4).
  What was in flight is still acknowledged or lost, but takes no room and says nothing of the new way. Until it is proven the
  three times are the bound: what goes there takes no room in the window and measures nothing. Two addresses the client goes
  back and forth between share one window.
- An address has an id of its own where the peer sends to another of this end's from there: it means to move, and nobody is
  to see by the ids that it is the same peer (§9.5). Until it gave one more nothing goes there and it is not followed. One
  that goes on with the same id is behind a router that changed, or somebody else sends its packets on: it is sent to by the
  same as well, which the RFC allows for that, so neither uses up an id. The id of an address that is forgotten is given up,
  and not taken again, though the frame that brought it comes once more.
- A datagram that is too large for what an unproven address may be sent waits, and smaller ones behind it go.
- The packet the server moved on, come again from the address before, shows that one of the two is somebody's copy. The
  server goes back and asks both addresses. Where the one before answers, or the other does not, it follows nobody to the
  other for three seconds or more. Where only the other answers within two probe timeouts, the client went there.
- Somebody on the way of the packets can hold the client's move back for those seconds all the same, by bringing the
  challenge of the address before to the client; and who sends all on in both directions and keeps the client's own packets
  from the server is on the way from then on. Neither can read or change anything, and both could drop the packets as well.

**A client that goes over to another network** (§9.2) has another socket from its caller, and the connection knows each by a
number. It asks the server by the new one first, with an id nobody saw before, and all goes on by the old one meanwhile. Once
the answer came everything goes the new way, and a PING has the server follow. The server asks back in the moment it is
asked, so it knows the way is good when the client comes, and sends in full at once. Where both ways work nothing pauses.

- `move` is the program's word. `roams` has the client notice by itself, and `wantsWay` ask the caller for a socket.
- A way is dead when a packet that asks for an answer has had none for three probe timeouts. That is counted from the first
  such packet and not by probes that went: a game sends sixty packets a second, and each would put the probe off.
- So a match pauses for three probe timeouts, one round trip that proves the new way, and one until each end hears the other:
  some 300 ms where the round trip is 40. A probe timeout is the round trip, four times its variation and what the server may
  hold an ACK back, 25 ms. Fewer than three would take the losses of a crowded Wi-Fi for its end.
- What asks for no answer notices nothing: a connection that only listens needs a `keep_alive`, whose span is added then.
- Where the old way has an answer after all before the new one is proven, a client that moved by itself stays: what is known
  of it is worth more. One that was told to move goes. Where the new one has none for three seconds and the old one works, it
  stays too, and `stayed` says so.
- Where neither works it goes on asking by the new one, at growing gaps of 1.6 s at most and with the same id, as the server
  has given it no more than three to spare, and cannot give others. It is back within two seconds after the network is.
- With its challenges go the ids of this end's that the server has not said it has. It answers by one of them, and what told
  it of them may have been lost with the old network: one that goes in the first round trip after the handshake would leave
  a server that has no id to answer by, and a client that asks until its idle time is over.
- The new way begins with a window, a packet size and marks of its own, and the round trip of the challenge is the first guess
  of its round trip. The guess gives way to the first sample, as RFC 9002 §6.2.2 has it.
- A server never moves by itself, nobody does before the handshake is confirmed, and a server that said
  `disable_active_migration` is not left. One says so with `pins_peer`, where a balancer before it sorts packets by their
  addresses. It follows a client that comes from elsewhere all the same (§9 leaves it the choice): that is a router's doing
  mostly, and to drop the packets would end the connection.

**A server that hands its clients to another address** (§9.6) says which in the handshake, with an id for it, number 1. The
connection knows the server's socket there by a number, as it knows a client's.

- A client goes there by its settings alone, `goes_to_preferred`: the address is the server's word, and may be a machine of
  the client's own network (§21.5.3). It takes the one of the family it uses already, as its socket may reach no other.
- It asks there once the handshake is confirmed, as it does before any move, and goes when the answer came. Where none comes
  in three seconds it stays, says nothing of it and asks no more, but where its own network was gone too: then it asks again
  when that is back. One that looks for a network of its own at the same time does that first.
- The server answers there and asks back, and goes on from the first address until the client's next packet that is more than
  a probe comes to the second and the client has proven that it is behind it. A packet that somebody sent on came to an id
  of the first address, so it is not even asked. After that nothing brings the server back to the first (§9.6.2).
- The way to the second address is measured anew at both ends: it is another machine's line for all they know. A second port
  of one machine is not for the client, and is for the server, which does not know what lies before its two sockets.
- `disable_active_migration` speaks of the first address (§18.2), so whoever has gone to the second may change its network.
- A client that does not go keeps the id for any other way.

**Ids of this end's** (§5.1). The peer has up to four, as many as it keeps: one for each address it may be at and one to
spare. The connection says that it wants one (`wantsId`) and is given it with its reset token, as it is the caller that
finds connections by their ids. One the peer gives up has another in its place at once. It is still found for three probe
timeouts, for packets that were on their way, and `takeGoneId` gives it back then: when something comes, as no deadline is
worth it. There are eight in all, so a peer that gives them up as fast as they come waits until the first are gone. A frame
that gives up an id again does nothing; one that names an id the peer was never told of, or the one its own packet came to,
closes the connection (§19.16).

Each PATH_CHALLENGE is answered on the path it came by (§8.2.2), up to eight of one packet and 32 that wait: a peer sends
one in a packet, and only a flood meets a bound.

**Packets that come too soon.** Eight that come before their keys are kept as they are. 1-RTT packets wait until the
handshake is complete at both ends, though a server has their keys before. Those with early data wait for the client's
hello, and at a server that takes none they are dropped as they come.

## Versions

Versions 1 and 2 (RFC 9000, RFC 9369) differ in the numbers of their long headers' types, and in the salt and labels of their
keys. Everything else is the same, so a connection has one `version`, and one code for both.

**Which ones** each end speaks, and which it likes best, is a `wire.VersionOrder`. Both ends have version 1 first and
version 2 after it unless the program says otherwise. RFC 9369 does not mean version 2 to replace version 1, and a connection can do
nothing more in it; it is there so that the network between does not come to rely on version 1's bytes. A client's first
packet is best in the version the server most probably reads, as another costs a round trip where it does not.

**Within the handshake** (RFC 9368 §2.3): a client begins in the first version of its order and lists all of them in the
transport parameter `version_information`. The server takes the first of its own order that the client has too, answers in
that, and names it in its own parameter. No round trip is added. Until the server has read the client's parameters it
reads Initial packets of both versions. The client goes over with the first Initial packet of the other version that opens,
and then reads no more of the first. Handshake and 1-RTT packets are of the version agreed on alone, 0-RTT packets and a Retry
of the first. A server that has to ask for a second hello does so before cloak hands it the client's parameters, and stays in
the version the client began in.

**With a round trip more** (RFC 9368 §2.1): a server that does not speak the version of a client's first packet answers with
all it does speak. The connection then ends with `other_version`, which names the first of the client's order that is in the
list. `Endpoint.connect` begins another in that one, with what is left of the handshake's time. A list that names the version
it answers is ignored, as is any that comes after another packet of the server's. A second attempt follows no list. With
early data `connect` has returned by then, and its streams are the program's, so there is no second attempt: the program
hears `other_version` and connects again without the word.

**Against a downgrade** (RFC 9368 §4): anybody on the way can write such a list, and the handshake proves the parameters. So
the client compares. The version the server names must be the one its packets have, and after a list the client chooses once
more, from what the server now says it speaks: where that is another version than the one it was led to, the connection closes
with VERSION_NEGOTIATION_ERROR. A server without the parameter counts as one of version 1 alone.

**What is kept for later is for one version** (RFC 9369 §5). The server's tokens are sealed with the version, and
`endpoint.Tokens` gives one out only for a connection that begins in it. Tickets are cloak's, which is not told the version.
So jumpgate keeps them apart from outside: a client's sessions of version 2 are under another name in the same cache, and
a server seals the tickets of version 2 with a ring of their own, `tickets_v2`, without which it gives none. Both are chosen
when the handshake is made, by the version the client began in. Where the handshake then comes to the other, the server gives no
ticket, and a client keeps none.

## What a connection did, written down

`qlog.Trace` holds the events of one connection as draft-ietf-quic-qlog-quic-events-16 names them, in JSON text sequences
(draft-ietf-quic-qlog-main-schema-16 §11.2). The program makes it, in memory of its own, and gives it with the settings.

**Without one a place costs a comparison with null.** No text is made and nothing is allocated. With one nothing is
allocated either: the memory is the program's, `Trace.min_memory` at least.

**The text is made where the thing happens**, in the connection's call, as a packet's frames lie in its buffer only until
that is sealed or given back. Each record is made in a room of `Trace.max_record` bytes and put into a ring whole. A
packet with more frames than that holds has the others counted, in `frames_left_out`.

**Nobody waits.** One task takes out of the ring, with `follow` or `drain`, and the connection puts in, without a lock. The
writer may be slow, or fail: where the ring is full an event is left out and counted, and the next that finds room has a
`loglevel:warning` before it with their number in `events_left_out`. The draft has no field for that. A writer that failed ends `follow` at once, and so does a cancel, which a writer may
have taken for itself; the connection never learns of it. It still has the trace then, so whoever owns the memory follows
once more, with a writer that throws everything away.

**A trace is one connection's.** Another that is given it is refused (`InvalidOptions`). It ends when the connection is let
go of, which an endpoint does once the last packets are answered, and `follow` returns then. Where a server's list of
versions ends a client's first attempt, that lets go of the trace at once and the second goes on in it: to the program both
are one call of `connect`. The first attempt has no `connection_closed` then, but a `version_information` with the server's
list and the version chosen. Where no second is made, as after early data or where there is no memory for it, the trace ends
with a `connection_closed` for `version_mismatch`.

- `time` is in milliseconds since the connection began, by the clock its caller hands in. The header has the calendar's
  time of that moment.
- `group_id` is the id the client first sent to, which both ends know, so the two traces of a connection can be joined.
- A path is a tuple: the first has the empty name, those after it `1`, `2` and so on. Eight are known at once. A packet that
  is dropped has its sender in `details.remote` and names no tuple, as anybody can send one.
- The numbers of recovery are read in `qlog/measures.zig` and nowhere else, after each ACK and each deadline. Only those
  that changed are written.
- Where a connection goes over to another version, a second `version_information` says so. A server's own parameters are told
  before its client's have come, so the version it then names stands in a second `parameters_set`.
- BBR's states are told under the draft's names, `startup`, `drain`, `probe_bw_down` and so on, and CUBIC's are the
  schema's.
- Frames and transport parameters go through a `switch` without an `else`, so a new one does not compile until the trace has
  it.
- A reason comes from the peer: it is escaped, and has 128 bytes at most.

**What is not told.** Keys, tokens, reset tokens, and what CRYPTO, STREAM and DATAGRAM frames carry: of a token and of data
there is the length. Not written either are `stream_data_moved`, `datagram_data_moved` and the spin bit's changes, parameters
jumpgate does not know, `preferred_address`, whose definition has its token in it, and what comes once the connection is
closing.

**What a trace still tells** (§14 of the main schema). It has the peer's address and port, connection ids, the time and size
of every packet and frame, and the words of a close. That is enough to say who spoke to whom and for how long, to find the
same person in other records, and often to guess what was done. So a program logs the connections it has a reason to, makes
it plain that it does, limits who reads the traces and how long they are kept, and encrypts them where they lie and where
they go. Leaving addresses out afterwards does not make a trace anonymous. An event the program writes with `note` is as
careful as the program is.

## Coming back

A client that was here before goes on with its session (RFC 8446 §2.2, RFC 9001 §4.5). It is cloak's work: the client's
options have a `SessionCache`, the server's a ring of `TicketKeys`, and jumpgate carries the messages. The server's two
tickets go with the end of the handshake, at the level of 1-RTT packets, and are sent again like any other data. Such a
handshake takes as many round trips as another and makes fresh keys as another does. What it saves is the server's
certificate and signature, which are most of its bytes and of its work: a server whose players all come at once, as after a
restart, has that to do for each.

**What is kept, and by whom.** The server keeps nothing for a session: the ticket holds it, sealed with the ring's key. So a
session outlasts the server where the program keeps that key, 32 bytes, over a restart. The client's cache is saved and
loaded by the program. Each ticket is offered once, as two connections with the same one could be told to be one client's.
One the server cannot open, or that is too old, costs nothing: the handshake goes on in full.

**What the peer said before does not count.** The transport parameters of a resumed connection are those of its own
handshake (RFC 9000 §7.4), so a server may allow less than it did the last time.

## A server that comes back

After a restart all players come at once, and each has to be let in before the match goes on. What one costs the server
depends on what both kept:

| Kept | Signatures | Asked for proof of the address |
| --- | --- | --- |
| nothing | 1 | most, once the first are waiting: a round trip more |
| the ticket keys, and the players' sessions | 0 | the same |
| `Options.secret`, and the players' tokens | 1 | nobody |
| both | 0 | nobody |

Each row costs a handshake and its key exchange, as every connection has keys of its own. A signature is what a server
has least time for, and the round trip what a player notices. `return_test` has 500 players come back in each of these
four ways, 250 at the same moment, with 64 handshakes at a time, and holds the table to it.

## Early data

A client that comes back may send before the server has said a word (0-RTT, RFC 9001 §4.6). That saves a round trip, and
costs two things every other packet has: whoever saw the packets can send them again, and the handshake has not proven the
address they come from. So nothing is early unless the program wrote the word, for the connection and for each stream, and a
server takes none unless its program gave it a guard, and none from an address nothing else has proven.

**What the client remembers** lies with the session in its cache: the server's limits, and what else of its parameters
can hold for a later connection. The ids, the token, the other address and the two values about ACKs cannot (§7.4.1).
The server keeps nothing: the same bytes are sealed in the ticket, with up to 128 bytes of the program's own (`context`)
that say what its protocol was set to. Early data is refused where that is something else now, or where the server
allows less of anything the client may have used. A session is kept with this only by a client that wrote the word on the
connection that brought it.

**The verdict is TLS's.** The server takes all of a client's early data or none. It takes some only for the first hello,
with a session this very guard was there to see issued, once. In doubt, just started, or full, the guard refuses.
Refused early data costs the client nothing but what it would have waited anyway.

**An address is proven first**, by the token of an earlier connection or the answer to a Retry, or the server refuses,
without asking the guard. One session's holder could otherwise write any number of addresses on its first words, each with a
connection, its streams and what the program does with them for as long as a handshake may take. A client that changed its
network since, or has no token left, pays with a round trip; it is given a token and sessions as anybody is, so its next
first words are taken. `takes_unproven` is for a program that would rather save that round trip. The tickets are the same
either way: a server that left out the guard for such a client would issue it tickets that are never good for early data.

**Nothing is sent twice here.** Where the server refuses, every stream is gone, on the wire as in the program: the next
is numbered 0 again, as the server saw none (§4.6.2). A program is told `EarlyRejected` for each it had, and may send
the same anew, as the server did nothing with it. It is told that only once the server is proven, since anybody on the
way can write the first words that look like a refusal, and a server that did act on what it got would be sent it again.
A connection that ends before the verdict ends with another error: then the server may have acted. A Retry and a version
negotiation are no verdict. After a Retry the client's early packets go again, to the id it named, under new numbers and
with the same keys: that is a packet sent anew after a loss, inside one connection, and a stream is read once whatever
comes twice.

**Packets.** Early ones and 1-RTT ones have one space of numbers. A client seals with the early key until it has the
others, which end it. A server opens with it until three probe timeouts after the first 1-RTT packet, for those that
were overtaken. What was refused leaves the flight, without a sign of congestion, and an ACK that names one of it later
is a lie. When the hello itself seems lost, the early packets go again beside it.

**The server's side.** It hears `early`, with `ready`, and reads streams and answers before its client has finished the
handshake. With `takes_unproven` the client's address may be a lie, so what goes there is within three times what came, as before. Each stream
that began then says so (`isEarly`), and so does a stream the program opens itself, which needs the word as at the
client. Datagrams are not early at all: another client's may come in such packets, and the program gets them when the
handshake is done.

## Whose a datagram is

`Dispatch.route` takes a datagram and says one of nine things: it is a known connection's, a new client's, early data of a
client that has not come yet, another endpoint's of the same port, a new client's for another endpoint to meet, perhaps the
word that a connection of another endpoint's is gone, another protocol's, nobody's, or here is the answer to send back. The
caller keeps an
`Entry` in whatever it has for a connection and gets a pointer to it.

| File, in `src/dispatch/` | Owns |
| --- | --- |
| `name` | the form of the ids handed out here |
| `Keys` | the keys of reset tokens and address tokens, both made from one secret |
| `Allowance` | how many answers to strangers may still go |
| `Table` | id to connection, and reset token to connection |
| `token` | the sealed tokens of a Retry and of a later connection |
| `Spent` | which of the latter were brought already |
| `answers` | nothing: it writes the datagrams that belong to no connection |
| `Dispatch` | all of these for one endpoint, and the counts its limits compare |

**Ids** have 8 bytes: the number of the endpoint, then 7 random ones. The number is not hidden. It lets the kernel, or an
endpoint that got another's datagram, tell from the one byte where it goes; whoever sees the datagrams on their way
learns how many endpoints a port has, and nothing of whose connection it is. Every id a connection gets begins with it, so
those for a client's next address come to the same endpoint, through a balancer that reads the byte too.

**The table's hash is keyed** (SipHash), as a client chooses the first id it sends to. Entries are made when a client is
admitted, and nothing is allocated to look one up. The client's first id stays in the table as long as its connection, so
that a late copy of the first packet is not taken for a new client. A connection has four ids in it, eight at most while its
peer gives some up: an id, a pointer and a hash each, some 160 bytes for four, and room for the eight in its entry. For
100,000 connections that is 16 MB and 17 MB.

**A stateless reset** arrives with an id nobody has, so where the id is unknown the last 16 bytes are looked up before
anything is answered, or the number in the id says another endpoint. The tokens given out are a MAC of the id under a
key from the server's secret, and need no table: a server that is started again with the same secret can still say that
its connections are gone. A reset is a byte shorter than what it answers, and none goes for 21 bytes or fewer, so two
ends that forgot each other fall silent.

**Tokens** are sealed with XChaCha20-Poly1305, whose nonce is long enough to be drawn at random by every endpoint that
shares the secret. A Retry's is good for one address and port, for the id that Retry gave and for 15 seconds, and holds
the id the client first sent to. One for a later connection is good for the address from any port. Either is good in one
version alone: a Retry's in that of the packet it answers, the other in that its connection came to. A Retry's that does
not hold is refused with INVALID_TOKEN; any other is as if there were none, as RFC 9000 §8.1.3 has it.

An endpoint gives each client one once the handshake is done, and another once the client is proven to be elsewhere. It
believes each once (§8.1.4): `Spent` keeps four bits for one that let a client in, in two filters that are emptied by
turns, 256 KiB in all from the first token on. It believes a new one a few times in a thousand to be an old one, which
costs that client a Retry. The endpoints of a group have one `Spent`. A server that was started again has not seen what the
first one did, and believes a token once more. That gives nobody anything: it holds for the one address it was made for.

A client's program keeps them in `endpoint.Tokens`, apart from its sessions, as they are no secrets that say who somebody
is, and are looked up by the address that is dialled, not by who the server is.

**What strangers can cost is bounded** by `Limits`. In the order a client meets them: past `connections` it is refused
with a word. Past `unproven` handshakes, or once an eighth of `waiting`, 64 at most, is clients without a token, it is asked
to come again with one; the rest of the row is theirs who did. It is asked too where its address has a quarter of the
handshakes without a token, and while others with one wait and those without have a quarter: without it it would be passed
over. One that waits already is asked when it sends again. Past `waiting` clients nobody has taken yet it is dropped, and
past a quarter of them that came from its own address.

Clients are counted by a keyed hash of their address, those with a token and those without apart, so that whoever writes
another's address on its packets takes nothing of that one's share. An address has two shares by that, half of the
handshakes in all, before others go first. One of IPv6 counts by its first 64 bits, and by its first 48 with twice the share,
as many hosts give a /48 to whoever asks. There are 2048 counts for either kind, 32 KiB in all, and nothing is allocated.
Two addresses may meet in a count. Only handshakes that go on decide who is next, and those are few, so strangers do not
fill one: by chance an address in 2048 shares the lot of one that has its share, and is taken a little later. Last
its packet is opened, with the keys anybody can make of its id, and sealed again: what only looks like a first packet
costs two rounds of a cipher and nothing that stays. Every answer is smaller than what it answers. Those that are not a
Retry share so many a second. A Retry does not, because that is how a client gets in while somebody floods the port.

**Another protocol's datagrams** are told by the second bit of the first byte (RFC 9443), which every packet of versions 1
and 2 sets: STUN, DTLS and RTP are given back as `foreign`. TURN's channels set it too, and cannot share a port with this.

## An endpoint

Two tasks serve an endpoint, however many connections it has. One receives, finds the connections of all datagrams of a call
under one lock, and hands them over. The other takes the connections something happened to or whose time has come, writes
what they have to send into one batch and sends that.

| File, in `src/endpoint/` | Owns |
| --- | --- |
| `clock`, `inlet` | the two clocks; the one call that receives |
| `control` | nothing: the control data of a datagram as each system lays it out: its ECN mark, and the length of each where one call has several |
| `system` | nothing: the options of a socket that are asked of the system itself, as std has none for them, and the sockets that share a port |
| `Door`, `Intake` | a socket, and who has a share in it; the task that receives by it, with its memory |
| `Batch` | datagrams on their way out, of any number of connections, and which of them are one send |
| `Inbox` | what came for a connection whose handshake still runs |
| `Ahead` | early data that overtook its client's first packet |
| `Tokens` | what servers gave a client's program for its next connections. The program has it, not the endpoint |
| `Foreign` | datagrams of other protocols |
| `Timers`, `Schedule` | when each connection is to be looked at; which are to be looked at now |
| `Link` | one connection behind its lock, the tasks that wait on it, its shares, the sockets it goes by |
| `Hub` | the sockets, the table, the tasks, and how a connection begins and ends |
| `Endpoint`, `Incoming`, `Connection`, `Stream`, `Outbox` | nothing: they are the handles a program has |
| `Group` | the endpoints on one port, and what they have together |

**Locks** are taken in one order: the table, a connection, then an inbox or the schedule. None is held over a system call.
A connection's next deadline is set while its lock is held, so a later state's is never replaced by an earlier one's.

**A handshake runs on the task that asked for the connection.** Until it is done the receiving task only copies what comes
into the link's `Inbox`, and the sending task passes a connection by whose lock it cannot have at once: a signature takes
longer than a tick may. Whoever held it then says `Schedule.ready` after letting go. A client nobody has taken yet costs
its first packets and an entry.

**Early data gives the program its connection sooner.** At a client the rest of the handshake moves to a task of its own,
which `Connection.deinit` ends and waits for, so that nothing the options lend is used after it. An answer of the program's
may take long there, and the connection's lock is let go meanwhile. At a server nothing is left but the client's proof, which
costs a hash: the receiving task checks it as it opens the packet, the task that accepted is free, and the connection ends by
the handshake's timeout where the proof does not come. Such a client still counts among the handshakes of its address and
among those that have proven none. Streams' ids begin anew after a refusal, so a handle carries whether it is an early one:
each call asks that before it uses the id, and a refusal ends every wait that names a stream. Early data that overtakes the
client's first packet has no connection yet (RFC 9001 §5.7). An endpoint that serves keeps sixteen such datagrams, whoever
they are from, in memory it took when it was made; more of them push the oldest out, and the client sends that again.

**What a handshake agreed on** is kept beside the machine from the moment cloak says so, and answered until the program lets
go of the connection: a peer that breaks a rule afterwards takes nothing of it away. A failed attempt leaves no connection
to ask, so what a client needs for the next one is copied into its `Failure`. What the options lend is read by the handshake
and by nothing that runs after `Connection.deinit`: from there on only the closing frame goes.

**Which client is next** is decided when a task takes one, not when it comes: the first, in the order they came, whose
address has less than a quarter of the handshakes that go on now, four at least. So thirty players behind one address get in
as four at a time do, and none is marked for what others there did before. Those who have proven their address go before the
others, but for each fourth that is taken, which is the older of the two; and those others have no more than a quarter of the
handshakes meanwhile. Only where all that wait are of addresses that have their share is the first of them taken, so that no
task is idle. None waits longer than `patience`.

While others wait, one address so holds a quarter of the tasks at most, though all its clients fall silent. There is no turn
for those past their share: an address with a quarter has its turn already, each time one of its handshakes ends, and any
handshake more would be one that somebody can hold for seconds. A client without a token is judged by the handshakes of
those with one at its address too, so that no address has two shares.

A handshake counts for as long as a task is at it. The connection of one that came to nothing stays some seconds longer, to
say so to what still comes, and takes nothing of its address's share.

**The look for it is short.** A row may hold thousands of one address in front of the next client. It is gone through once in
10 ms at most, and not for each client that is taken, and the table's lock is let go after each 64 that were looked at: what
comes for the other connections waits for a few microseconds.

**A handshake makes room.** A program may run as many at once as it has tasks for. Where all are taken and a client has
waited for 50 ms, the one whose client has been silent longest is given up, if for three seconds: a token shows that an
address is right, not that anybody there will go on. The silence is counted from the server's answer, and once more from the
first packet with Handshake keys, as only that shows that the client read it: Initial packets anybody can go on sending with
another's address. `accept` ends with `HandshakeDisplaced` then. As many are asked as clients wait, less those whose tasks are not
back yet. What a signature elsewhere takes is before the answer, and not held against the client. Handshakes of an address
that has its share go first, after one second already where a client of another address waits: they may have come by every
task while nobody else was there. They are all that is given up for more clients of such an address, after three. One that
gets on is never given up, wherever it is from.

**A task waits on a condition of its own**, in a list at the connection, with the things it waits for. An event wakes
those it concerns: of a hundred streams' readers, one. There is one wait, `Link.wait`: it looks whether one of the
things holds, under the connection's lock, before it sleeps and each time it wakes. `read`, `writeSome`, `open` and the
others that wait are a call that does not and this wait, by turns. What this end does itself wakes too: a reader hears
of a `stop`, a writer of a `reset`. `say` wakes for what only the program knows, a state of its own that another task
changed: it adds to a count, and a wait that names the count seen before that state was looked at misses nothing.
`sayOne` wakes one of those that wait, the first that was not chosen for a word yet. A task that was chosen and leaves
for something else passes the word on, to one that has not looked since, so none is lost with a timeout or a canceled
task.

A wait for a state returns at once for as long as it holds, which is right for what a call takes away: bytes, a stream,
credit. How a stream ends is not taken away: once the peer has all of it, or gave it up, that holds for good, and a loop
that goes on for another reason would never sleep again. So of that there is no state to wait for, only news: `changed`
names what `Stream.fate` said, which needs no count, as neither half ever comes back to where it was. The `fate` is
compared where one of the events may have changed it, so a task that waits for its client to give up sleeps through what
the client sends. `Stream.changedSince` makes it, with the word whether the stream was opened early: where the server takes
none of that the ids begin anew, and what was asked of the old stream is not answered for the new one of its number.

**A driver of many streams waits for any of them.** The connection keeps a row of the streams with something to read, and
`nextReadable` takes the first out. A stream comes into the row once for all that came, and again only after it was read
empty and more came, or was reset. So one whose bytes are left where they are, to hold its peer back, does not wake the
driver again and again, and the driver keeps in mind that there is more. The look under the lock is as short for a thousand
streams as for one.

**A call that does not wait** takes the connection's lock and no memory, and wakes the sending task only where something
is to go: data, or credit the peer should hear of.

**Streams are held** from the moment they are opened until their handle is let go, so a code or an end can be asked for
after its event, and a stream nobody accepts counts against the peer that opened it. One task may let go of a stream
while another waits on it or is about to ask for something: a program that ends a request early cannot rule that out.
The other one is woken, and it and every call after are told `StreamEnded`; a call that would only give something back
does nothing.

**A connection's memory** has three kinds of holders: the table, the program's handle, and a task for a moment. The
schedule takes a share with each connection it gives the sending task: the program may refuse a client meanwhile.

**An endpoint that closes** closes the connections that run, and leaves each handshake to the task that runs it, which
looks whether the endpoint is open after every step and once more at the end. A connection says its last word once, so a
datagram that a canceled task had not sent yet is kept: `Endpoint.deinit` sends what its own task had in its hands, then
what each connection has left. A program may close a connection, let go of it and end its endpoint in one go, and the
peer hears of it.

**No tick waits for the socket.** `Outbox.flush` sends what the system takes at once. The rest goes to the sending task,
which sends it before all else and may wait for room. An outbox has three batches for that: one it fills, one that waits
and one in the sending task's hands. They change places, so nothing is copied or allocated for a datagram, and neither
thread waits for the other's call, as either would with two. What is dropped is what the last tick still has not sent once
the next one waits, the oldest first, and `Census.refused` counts it. A packet that is dropped here costs its connection a
part of the window, and one that is a few milliseconds late costs nothing.

While something of an outbox is behind, its next batch goes behind it and not past it. So packets of a connection leave in
their order, but where the sending task has to serve the same connection in between, for a stream or an ACK. QUIC takes them
in any order; three later ones that are acknowledged first have the earlier taken for lost, which costs a part of the
window and, for a stream, its bytes a second time.

Answers to strangers that do not go at once are dropped, so that the receiving task goes on.

**A datagram the system does not take is a lost one**, and its connection finds out as of any other. One thing is known
sooner. A client that begins, to an address of IPv6 on a machine without IPv6 say, is told of its first datagram that
there is no way, and would wait its whole time for nothing. So the sending task keeps, for as long as one round of its
sends takes, for which addresses the system said by which socket that nothing can go there: `NetworkUnreachable`,
`HostUnreachable`, `AddressFamilyUnsupported` or `AccessDenied`. A datagram of the round that went there says otherwise.
Then `connect` ends with `error.NetworkUnreachable`, and a client with several addresses goes on to the next.

- Only a connection of this end's ends so, by the refusal of the first it sends (`Link.sent`). For a server's, and any of
  which a datagram went, a way may be gone for a moment: the next probe, §9 and the idle time are for that.
- Every other refusal is a loss and no more: a full buffer, an interface that is down, a datagram that is too long.
- `ConnectionRefused` and `ConnectionResetByPeer` are what a system makes of an ICMP message that a port is unreachable,
  and tells at the socket's next call, whatever that sends. Anybody who can guess the ports can write one, so a handshake
  does not believe it, and ends by its timeout. The four above are the system's own word: a UDP socket that is not
  connected, as an endpoint's is not, hears of no ICMP by them. Where a program sets `IP_RECVERR` on one it gives to
  `Endpoint.adopt`, Linux does tell of it so, and what a stranger writes can end an attempt there.
- It is the refusal of one address: the others in the batch go, and their connections hear nothing of it.
- It takes an `Io` that names the refusal. std's does on POSIX systems, but not for an address that is not available or a
  firewall's EPERM, and not on Windows, where all of these are `Unexpected`: the timeout is left there. reactor names
  them on Windows.

**What std's `Io` has no option for** the endpoint asks of the system itself, if the program lets it (`Options.is_full_speed`):
not to cut datagrams, to tell their marks, to join and to cut runs of them. It is not the default, because a handle is a
number, and only the program knows whether its `Io` got it from the system: a simulated one hands out numbers that are
nobody's, or another file's. Each option is asked for alone, a refusal is a no and never an error, and `Endpoint.abilities`
says what came of it. A socket of IPv6 also reaches addresses of IPv4, and on Apple's systems and the BSDs it has no option
for those: they stay at 1200 bytes and without marks there.

**Many datagrams go through the kernel as one.** What a batch has in a row for one address, with one mark and of one
length, the last a shorter one at most, is one send with that length beside it (`UDP_SEGMENT`): up to 64 datagrams that
are routed, filtered and handed to the network card once. They lie one behind the other in the batch, so nothing is
copied for it. That is what a download is, and a tick's state for one player where it is more than a packet. States for
many players are as many sends, in one system call where the `Io` makes one. A send the system refuses goes again
datagram by datagram, and after three in a row no more are made, unless it is where they go that the system has no way
to: those are passed over whole. The other way (`UDP_GRO`) a read brings a sender's datagrams as one, which `inlet`
takes apart before anybody is asked whose they are.

All of that is control data, which std's `Io` carries but on Windows. What it does not have: options for a socket, a receive
of many datagrams by one call (std makes one call for each, reactor does not), and an error for a send with control data the
system refuses, for which it ends a Debug build. So `is_full_speed` has no runs cut in one.

**A game's tick** queues datagrams without waking anybody, writes many connections into one `Outbox` and sends them
itself. A connection with more to send than an outbox that is canceled could take goes on in the sending task. After its
first moments a connection allocates nothing for a datagram, and a test holds that.

**Several endpoints on a port** (`Group`) are one server with several tables. They are made together and their memory goes
together, so none ever has to ask whether another is there, only whether it meets clients still. Each has a number, which begins the ids of its connections (QUIC-LB calls
that a server id), and two tasks. One endpoint alone is a `Hub` with none beside it, and takes no lock and no memory for any
of this.

| System | What `Group.bind` makes with `is_full_speed` | Who gets a datagram |
| --- | --- | --- |
| Linux | a socket for each, by `SO_REUSEPORT` | the endpoint its id names: a filter of ten instructions reads that in the kernel. Without an id of ours, the hash of the addresses |
| FreeBSD | a socket for each, by `SO_REUSEPORT_LB` | the hash of the addresses |
| macOS, Windows, NetBSD, OpenBSD | one for all | the first endpoint, which gives each its own |

`Group.spread` says which it is: a system may refuse the filter, and then goes by the addresses, or the option, and then
there is one socket. That is no error, as each datagram comes where it belongs in any case.

Without `is_full_speed`, where the `Io`'s sockets may be no system's, there is one for all. A program that has sockets of
its own gives them to `adopt`, one for each endpoint or one for all.

Linux takes a socket that is given an interface (`SO_BINDTOIFINDEX`) out of those it shares its port with, the filter goes
with it, and one of the others gets everything. So with `Options.interface` each socket has the interface before it shares
the port, and one that shares it already is not given another.

- A datagram that reached another endpoint than its connection's is handed over: a run of them under one lock of the other's
  table. `Census.handed` counts them. It goes one step, as an id names one endpoint. Only a client's first packets may go
  on from there.
- Where one receives for all, a new client is dealt out by a keyed hash of the id it chose, so that its first packets all
  come to one endpoint. An id of eight bytes that begins with an endpoint's number is that one's, as it may be of a Retry.
  So a client can choose where it goes, as it can by its port where the system spreads: each endpoint's part of the limits
  is what it can fill. Several tasks could receive by one socket instead. They would hand one
  connection's packets over in another order than they came, and its peer would take the late ones for lost.
- One that is closed alone, or whose socket failed, meets no client any more, and `Common` says so. Clients that come to it
  still, by its socket or by an id that names it, it looks for in its table, and gives those it does not have to one that
  meets clients, by the same hash. That one takes them whomever their id names, and all that a client sends goes the same
  way until it has an id of that one's.
- A socket leaves those that share its port as it is closed, and until then the system brings it its part. So one that
  failed is closed once nobody sends by it any more. A connection that is over holds no socket, though the program holds the
  connection, so that is three probe timeouts later. Linux puts the last socket in the place of the one that is gone: the
  filter then names another's socket for the last endpoint's ids, and handing over mends it.
- The secret is one, so a Retry or an address token of any endpoint is good at each, and each can say that another's
  connection of before a restart is gone. After one with fewer endpoints than before, nobody answers for the numbers that are
  no more: those peers find out by their idle time.
- A token counts once for all, and `Limits.connections` is counted for all: `Common` has both, a counter and `Spent` behind a
  lock that is held for eight reads. Two that come in the same moment for the last place, or with one token, are sorted out
  where they are entered. `waiting`, `unproven` and `answers` are split evenly, rounded up, so that no first packet has to
  look at another's count. An address' share is a part of those, so whoever is dealt to several endpoints has a share at each.
- A peer's stateless reset names no endpoint: its id is random. Where the endpoint that got a short packet knows neither id
  nor token it asks each other for the token, one table's lock at a time. `Limits.answers` bounds that, so garbage has them
  asked no more often than it would be answered.
- The first socket is bound without the option to share the port. That finds a free one for port 0, and refuses one that
  somebody has: with the option alone a second copy of the program would start, and silently get half of the players. Linux
  takes the option once it is bound, so the port is held from then on. FreeBSD does not, so there it is let go once and
  bound again.

**The table is told of a connection** by whoever handed it a datagram: that its handshake is confirmed, which token its peer
would end it with, which ids are gone. The connection gets new ones in the same moment, under the table's lock.

**A client's connections go over to another socket** where the machine changes its network. std's `Io` tells of no such
change, so a connection notices, as above, or the program says so with `Connection.move`. A socket on the unspecified address
follows the system's routes by itself: where these change cleanly the server sees another address and nothing pauses for
longer than the change. What a fresh one is for is the rest: a socket the system tied to an interface that is gone, a router
that dropped its table, a Wi-Fi that is there and leads nowhere, which `move` with another interface leaves.

- The sending task opens it, as a connection asks when its deadline comes. All that ask within three seconds share it, so a
  hundred connections of a program that lost its network are two sockets and not a hundred and one. There are eight at most.
- It has a receiving task and a buffer of its own while it exists, 1 MiB with a full `receive_batch`.
- Sockets are counted. A connection has a share in each it uses, for three seconds also in the one it left, as what is under
  way there still counts; a batch has one in each it holds datagrams for. The sending task closes one that is nobody's, but
  for that which the next connection would begin by: the last on the system's routes a connection came through by.
- An endpoint's batch has datagrams for four sockets at most, and one run is of one. A fifth has it sent first. The batch of
  an `Outbox` has room for two of each endpoint of its group, so that a tick is one batch however many they are.
- Where one socket has no room, an outbox leaves what is for it to the sending task, in its order, and sends what goes by
  the others.
- Where a socket fails, a client that may open another goes on, and its connections notice as they do of a dead network.
  Without that, and with no other socket left, the endpoint is over.
- An endpoint on an address of its own stays there until the program says otherwise, and so does one whose socket the program
  made: it may have options nobody else knows.
- A serving endpoint that prefers an address (`Endpoint.prefer`) has a second socket for as long as it does, and each client
  it takes has a share in it, for as long as it lives: it may come there at any time. What another member of a group received
  at such a socket goes to the connection as come by its own one there. Where the socket fails that clients come to first
  the matches at the other go on, and `accept` says `SocketFailed`.
- `moves` counts the changes and has the last one, with both ends' addresses before and after. A wait for it names the count
  that was seen, as one for a word does, so none is missed between two looks.
