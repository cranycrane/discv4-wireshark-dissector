# Ethereum Discovery v4 Wireshark Lua dissector

Lua plugin for dissecting Ethereum Node Discovery Protocol v4 (`discv4`) UDP packets.

## Features (v1)

- Packet envelope parsing: `hash`, `signature`, `packet-type`, `RLP payload`
- Packet types:
  - `0x01` Ping
  - `0x02` Pong
  - `0x03` FindNode
  - `0x04` Neighbors
  - `0x05` ENRRequest
  - `0x06` ENRResponse
- EIP-8 friendly parsing: extra RLP list elements are tolerated
- Malformed RLP/structures are flagged in packet details

## Install

Copy `discv4.lua` into your Wireshark personal plugins directory.

Linux example:

```bash
mkdir -p ~/.local/lib/wireshark/plugins
cp discv4.lua ~/.local/lib/wireshark/plugins/
```

Then restart Wireshark (or run `tshark` in a new process).

## Usage

- The dissector is registered on UDP port `30303`.
- A UDP heuristic is also registered to recognize discv4-like packets by shape.

Useful display filters:

- `discv4`
- `discv4.type == 0x01`
- `discv4.findnode.target`
- `discv4.neighbors.count`

## Notes / limits

- This v1 plugin does not perform cryptographic signature verification.
- `expiration` is decoded as raw UNIX timestamp (integer).
- ENR records in `ENRResponse` are shown as RLP structure/raw blob.
