# navigli

The client side of the Minecraft: Bedrock Edition network protocol, in C++20: a session that connects
to a server and logs in, and readers and writers for what goes over the link.

> Navigli is part of [Project Milan](https://github.com/Project-Milan). It is unofficial and is not
> affiliated with, endorsed by, or connected to Microsoft or Mojang. It contains none of their code.

Navigli is a library, not a client. It gets a program into a server and hands it every packet; it
does not track a world, and what the packets mean is left to the program.

It is pinned to one protocol version, named in `navigli/packet_ids.hpp`: currently 2225
(Minecraft 1.26.60).

## What is in it

| Header | What it gives |
|---|---|
| `navigli/session.hpp` | A client session: transport, login, encryption, resource pack download, the spawn sequence |
| `navigli/transport.hpp` | The shape of a link that carries packet batches |
| `navigli/nethernet_transport.hpp` | The NetherNet link: WebRTC data channels, joined by address or over the LAN |
| `navigli/nethernet/` | NetherNet's parts: signalling, discovery, identity assertions, session descriptions, message segments, pinned server keys |
| `navigli/batch.hpp` | Packet batches: framing, compression and the packet cipher |
| `navigli/crypto.hpp` | P-384 keys, ES384 tokens, the key exchange and AES-256 packet encryption |
| `navigli/credentials.hpp` | Storing and presenting online-mode login credentials |
| `navigli/nbt.hpp` | NBT in its network and little-endian encodings |
| `navigli/packet_ids.hpp` | Packet ids and names for the pinned protocol version |
| `navigli/game_packets.hpp` | Readers and writers for player-facing packets: items, inventory, attributes, text and more |
| `navigli/actor_packets.hpp` | Readers for actor packets: spawns, movement, synced data, animations |
| `navigli/item_stack_request.hpp` | The server-authoritative inventory requests and responses |
| `navigli/tls_trust.hpp` | HTTPS certificate checks against the system trust store |

## What is not in it

- **A RakNet transport.** The protocol also runs over RakNet. A program that has one hands it to the
  session (`Session::Config::makeRakNetTransport`). Without it, a session that comes to need RakNet
  (asked for, or a server that does not answer NetherNet) ends the process with an error.
- **Signing in.** Navigli can store and present Xbox Live credentials but does not obtain them.
  Offline-mode servers need none.
- **A world.** Chunks, actors and inventories arrive as packets; keeping them is the program's job.

## Joining a server

A session is pumped from the program's own loop and reports through callbacks.

```cpp
#include "navigli/session.hpp"

navigli::Session session;
session.onPacket = [](navigli::Session::Packet& packet) {
    // every game packet, by id, with its payload
};

navigli::Session::Config config;
config.host = "192.0.2.10";
config.displayName = "Steve";
session.connect(config);

while (session.state() != navigli::Session::State::Disconnected) {
    session.update();
    // ... the program's own work, then wait a few milliseconds
}
```

## Reading a packet

Packet readers take a `porta::ReadOnlyBinaryStream` positioned after the packet header and fill a
plain struct. A truncated or malformed payload makes the reader return false; it never reads out of
bounds.

```cpp
#include "navigli/actor_packets.hpp"

porta::ReadOnlyBinaryStream in(payload.data(), payload.size());
navigli::AddActor actor;
if (!navigli::readAddActor(in, actor)) return;
```

## Building

Navigli needs OpenSSL 3 and zlib installed. Its other dependencies are fetched when it is
configured: [porta](https://github.com/Project-Milan/porta), nlohmann/json, cpp-httplib and
libdatachannel.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build
```

On macOS with Homebrew, add `-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3`.

To use it from another CMake project, add this repository as a subdirectory (or through
`FetchContent`) and link `navigli::navigli`. A dependency the including project already provides as
a CMake target is used as it is and not fetched again.

The build also makes `navigli-join`, a small example that joins a server and reports the states it
passes through and the packets it receives (`examples/join.cpp`). Fuzz targets for everything that
reads what a server sends are in `fuzz/`; see `fuzz/README.md`.

`tools/gen_packet_ids.py` regenerates `packet_ids.hpp` from a checkout of Mojang's public
[bedrock-protocol-docs](https://github.com/Mojang/bedrock-protocol-docs).

## Licence

Public domain, under the [Unlicense](LICENSE). No copyright is claimed. The libraries navigli
fetches keep their own licences.

This project makes heavy use of Claude and Claude Code, Anthropic's AI model and coding tool.
