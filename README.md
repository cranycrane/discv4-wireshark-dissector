# Ethereum Discovery v4 Wireshark Lua dissector

Lua plugin for dissecting Ethereum Node Discovery Protocol v4 (`discv4`) UDP packets.

## Screenshot

![Wireshark Discovery v4 dissector screenshot](docs/screenshot.png)

## Features

- Packet envelope parsing: `hash`, `signature`, `packet-type`, `RLP payload`
- Packet types:
  - `0x01` Ping
  - `0x02` Pong
  - `0x03` FindNode
  - `0x04` Neighbors
  - `0x05` ENRRequest
  - `0x06` ENRResponse
- Endpoint decoding:
  - IPv4/IPv6 rendering for endpoint addresses
  - UDP/TCP ports as numeric fields
  - fallback raw IP bytes for unexpected lengths
- ENR decoding in `ENRResponse`:
  - `ENR Signature`, `ENR Sequence`
  - full text form `discv4.enr.text` (`enr:...`)
  - key/value pairs under `ENR Key/Value Pairs`
  - known keys decoded (`id`, `secp256k1`, `ip`, `ip6`, `udp`, `udp6`, `tcp`, `tcp6`)
  - `eth` entry decoding including:
    - `discv4.enr.eth.fork_hash`
    - `discv4.enr.eth.fork_next`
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
- `discv4.endpoint.ipv4`
- `discv4.endpoint.ipv6`
- `discv4.enr.id`
- `discv4.enr.eth.fork_hash`

## Notes / limits

- This plugin does not perform cryptographic signature verification.
- `expiration` is decoded as raw UNIX timestamp (integer).
- Unknown ENR keys are still shown as generic key/value data.
