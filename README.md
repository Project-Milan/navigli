# navigli

The wire layer of the Minecraft: Bedrock Edition network protocol, in C++20: what goes over the link
between a client and a server, and how to read and write it.

> Navigli is part of [Project Milan](https://github.com/Project-Milan). It is unofficial and is not
> affiliated with, endorsed by, or connected to Microsoft or Mojang. It contains none of their code.

Navigli is a toolkit, not a client. It does not hold a session, log in, or track a world. Those
parts sit on top of it and are not published yet.

It is pinned to one protocol version, named in `navigli/packet_ids.hpp`: currently 2225
(Minecraft 1.26.60).

## What is in it

| Header | What it gives |
|---|---|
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

- **A RakNet transport.** The protocol also runs over RakNet. Navigli describes what a transport
  must do (`navigli/transport.hpp`) and leaves that one to the program using it.
- **Signing in.** Navigli can store and present Xbox Live credentials but does not obtain them.
  Offline-mode servers need none.
- **A session.** The login handshake and everything after it belong to the layer above.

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

`tools/gen_packet_ids.py` regenerates `packet_ids.hpp` from a checkout of Mojang's public
[bedrock-protocol-docs](https://github.com/Mojang/bedrock-protocol-docs).

## Licence

Public domain, under the [Unlicense](LICENSE). No copyright is claimed. The libraries navigli
fetches keep their own licences.

This project makes heavy use of Claude and Claude Code, Anthropic's AI model and coding tool.
