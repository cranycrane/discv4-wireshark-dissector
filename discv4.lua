-- Ethereum Node Discovery v4 dissector (UDP)
-- Spec: devp2p/discv4.md

local discv4 = Proto("discv4", "Ethereum Discovery v4")

local PACKET_TYPES = {
    [0x01] = "Ping",
    [0x02] = "Pong",
    [0x03] = "FindNode",
    [0x04] = "Neighbors",
    [0x05] = "ENRRequest",
    [0x06] = "ENRResponse",
}

local f_hash = ProtoField.bytes("discv4.hash", "Packet Hash")
local f_signature = ProtoField.bytes("discv4.signature", "Signature")
local f_type = ProtoField.uint8("discv4.type", "Packet Type", base.HEX, PACKET_TYPES)
local f_payload = ProtoField.bytes("discv4.payload", "RLP Payload")
local f_trailing = ProtoField.bytes("discv4.trailing", "Trailing Bytes")

local f_rlp_kind = ProtoField.string("discv4.rlp.kind", "RLP Kind")
local f_rlp_total_len = ProtoField.uint32("discv4.rlp.total_len", "RLP Total Length", base.DEC)
local f_rlp_payload_len = ProtoField.uint32("discv4.rlp.payload_len", "RLP Payload Length", base.DEC)

local f_version = ProtoField.uint32("discv4.ping.version", "Version", base.DEC)
local f_expiration = ProtoField.uint64("discv4.expiration", "Expiration (unix)", base.DEC)
local f_enr_seq = ProtoField.uint64("discv4.enr_seq", "ENR Sequence", base.DEC)
local f_ping_hash = ProtoField.bytes("discv4.pong.ping_hash", "Ping Hash")
local f_target = ProtoField.bytes("discv4.findnode.target", "Target Node ID")
local f_request_hash = ProtoField.bytes("discv4.enr.request_hash", "ENR Request Hash")
local f_enr_raw = ProtoField.bytes("discv4.enr.raw", "ENR (raw)")
local f_enr_text = ProtoField.string("discv4.enr.text", "ENR Text")
local f_enr_signature = ProtoField.bytes("discv4.enr.signature", "ENR Signature")
local f_enr_kv_key = ProtoField.string("discv4.enr.kv.key", "ENR Key")
local f_enr_kv_value = ProtoField.bytes("discv4.enr.kv.value", "ENR Value")
local f_enr_id = ProtoField.string("discv4.enr.id", "ENR Identity Scheme")
local f_enr_secp256k1 = ProtoField.bytes("discv4.enr.secp256k1", "ENR secp256k1 PubKey")
local f_enr_eth_fork_hash = ProtoField.bytes("discv4.enr.eth.fork_hash", "ENR eth forkHash")
local f_enr_eth_fork_next = ProtoField.uint64("discv4.enr.eth.fork_next", "ENR eth forkNext", base.DEC)
local f_neighbors_count = ProtoField.uint32("discv4.neighbors.count", "Neighbors Count", base.DEC)
local f_node_id = ProtoField.bytes("discv4.node.id", "Node ID")
local f_endpoint_ip_raw = ProtoField.bytes("discv4.endpoint.ip_raw", "IP (raw)")
local f_endpoint_ipv4 = ProtoField.ipv4("discv4.endpoint.ipv4", "IPv4")
local f_endpoint_ipv6 = ProtoField.ipv6("discv4.endpoint.ipv6", "IPv6")
local f_endpoint_udp = ProtoField.uint32("discv4.endpoint.udp", "UDP Port", base.DEC)
local f_endpoint_tcp = ProtoField.uint32("discv4.endpoint.tcp", "TCP Port", base.DEC)

discv4.fields = {
    f_hash, f_signature, f_type, f_payload, f_trailing,
    f_rlp_kind, f_rlp_total_len, f_rlp_payload_len,
    f_version, f_expiration, f_enr_seq, f_ping_hash, f_target,
    f_request_hash, f_enr_raw, f_enr_text, f_enr_signature, f_enr_kv_key, f_enr_kv_value,
    f_enr_id, f_enr_secp256k1, f_enr_eth_fork_hash, f_enr_eth_fork_next,
    f_neighbors_count, f_node_id,
    f_endpoint_ip_raw, f_endpoint_ipv4, f_endpoint_ipv6, f_endpoint_udp, f_endpoint_tcp,
}

local function add_malformed(tree, msg)
    if tree and tree.add_expert_info then
        tree:add_expert_info(PI_MALFORMED, PI_ERROR, msg)
    elseif tree then
        tree:append_text(" [MALFORMED: " .. msg .. "]")
    end
end

local function be_uint_from_range(r)
    local len = r:len()
    local n = UInt64.new(0, 0)
    for i = 0, len - 1 do
        n = n * 256 + UInt64.new(0, r(i, 1):uint())
    end
    return n
end

local function be_uint_from_item(tvb, item)
    if item.kind ~= "bytes" or item.payload_len == 0 then
        return UInt64.new(0, 0)
    end
    return be_uint_from_range(tvb(item.payload_offset, item.payload_len))
end

local function be_u32_from_item(tvb, item)
    if item.kind ~= "bytes" or item.payload_len == 0 then
        return 0
    end
    local n = 0
    for i = 0, item.payload_len - 1 do
        n = n * 256 + tvb(item.payload_offset + i, 1):uint()
    end
    return n
end

local function item_as_string(tvb, item)
    if item.kind ~= "bytes" then
        return nil
    end
    return tvb(item.payload_offset, item.payload_len):string()
end

local B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

local function b64url_encode_tvb(tvb, offset, len)
    if len <= 0 then
        return ""
    end
    local out = {}
    local i = 0
    while i < len do
        local b1 = tvb(offset + i, 1):uint()
        local b2 = 0
        local b3 = 0
        local have2 = (i + 1) < len
        local have3 = (i + 2) < len
        if have2 then
            b2 = tvb(offset + i + 1, 1):uint()
        end
        if have3 then
            b3 = tvb(offset + i + 2, 1):uint()
        end

        local c1 = math.floor(b1 / 4)
        local c2 = (b1 % 4) * 16 + math.floor(b2 / 16)
        local c3 = (b2 % 16) * 4 + math.floor(b3 / 64)
        local c4 = b3 % 64

        table.insert(out, B64URL_ALPHABET:sub(c1 + 1, c1 + 1))
        table.insert(out, B64URL_ALPHABET:sub(c2 + 1, c2 + 1))
        if have2 then
            table.insert(out, B64URL_ALPHABET:sub(c3 + 1, c3 + 1))
        end
        if have3 then
            table.insert(out, B64URL_ALPHABET:sub(c4 + 1, c4 + 1))
        end
        i = i + 3
    end
    return table.concat(out)
end

local function decode_rlp_item(tvb, offset, limit)
    if offset >= limit then
        return nil, "offset outside packet"
    end

    local b0 = tvb(offset, 1):uint()
    if b0 <= 0x7f then
        return {
            kind = "bytes",
            offset = offset,
            total_len = 1,
            payload_offset = offset,
            payload_len = 1,
        }
    end

    if b0 <= 0xb7 then
        local slen = b0 - 0x80
        if offset + 1 + slen > limit then
            return nil, "short string exceeds packet"
        end
        return {
            kind = "bytes",
            offset = offset,
            total_len = 1 + slen,
            payload_offset = offset + 1,
            payload_len = slen,
        }
    end

    if b0 <= 0xbf then
        local len_of_len = b0 - 0xb7
        if offset + 1 + len_of_len > limit then
            return nil, "long string length exceeds packet"
        end
        local payload_len = 0
        for i = 0, len_of_len - 1 do
            payload_len = payload_len * 256 + tvb(offset + 1 + i, 1):uint()
        end
        local total = 1 + len_of_len + payload_len
        if offset + total > limit then
            return nil, "long string payload exceeds packet"
        end
        return {
            kind = "bytes",
            offset = offset,
            total_len = total,
            payload_offset = offset + 1 + len_of_len,
            payload_len = payload_len,
        }
    end

    if b0 <= 0xf7 then
        local llen = b0 - 0xc0
        if offset + 1 + llen > limit then
            return nil, "short list exceeds packet"
        end
        return {
            kind = "list",
            offset = offset,
            total_len = 1 + llen,
            payload_offset = offset + 1,
            payload_len = llen,
        }
    end

    local len_of_len = b0 - 0xf7
    if offset + 1 + len_of_len > limit then
        return nil, "long list length exceeds packet"
    end
    local payload_len = 0
    for i = 0, len_of_len - 1 do
        payload_len = payload_len * 256 + tvb(offset + 1 + i, 1):uint()
    end
    local total = 1 + len_of_len + payload_len
    if offset + total > limit then
        return nil, "long list payload exceeds packet"
    end
    return {
        kind = "list",
        offset = offset,
        total_len = total,
        payload_offset = offset + 1 + len_of_len,
        payload_len = payload_len,
    }
end

local function decode_rlp_list_children(tvb, list_item, limit)
    local items = {}
    local cur = list_item.payload_offset
    local list_end = list_item.payload_offset + list_item.payload_len
    while cur < list_end do
        local child, err = decode_rlp_item(tvb, cur, limit)
        if not child then
            return nil, err
        end
        table.insert(items, child)
        cur = cur + child.total_len
    end
    if cur ~= list_end then
        return nil, "list boundaries mismatch"
    end
    return items
end

local function add_rlp_summary(tree, tvb, item, label)
    local r = tvb(item.offset, item.total_len)
    local t = tree:add(r, label)
    t:add(f_rlp_kind, item.kind)
    t:add(f_rlp_total_len, item.total_len)
    t:add(f_rlp_payload_len, item.payload_len)
    return t
end

local function add_endpoint(tree, tvb, item, label)
    local et = add_rlp_summary(tree, tvb, item, label)
    if item.kind ~= "list" then
        add_malformed(et, "endpoint must be an RLP list")
        return
    end
    local parts, err = decode_rlp_list_children(tvb, item, tvb:len())
    if not parts then
        add_malformed(et, "invalid endpoint list: " .. err)
        return
    end
    if #parts < 3 then
        add_malformed(et, "endpoint must have at least 3 elements")
        return
    end

    if parts[1].kind ~= "bytes" then
        add_malformed(et, "endpoint ip must be bytes")
    else
        local ip_range = tvb(parts[1].payload_offset, parts[1].payload_len)
        if parts[1].payload_len == 4 then
            et:add(f_endpoint_ipv4, ip_range)
        elseif parts[1].payload_len == 16 then
            et:add(f_endpoint_ipv6, ip_range)
        else
            et:add(f_endpoint_ip_raw, ip_range)
            add_malformed(et, "endpoint ip has unexpected length: " .. parts[1].payload_len)
        end
    end
    et:add(f_endpoint_udp, be_u32_from_item(tvb, parts[2]))
    et:add(f_endpoint_tcp, be_u32_from_item(tvb, parts[3]))
end

local function dissect_ping(tree, tvb, items)
    if #items < 4 then
        add_malformed(tree, "Ping requires at least 4 fields")
        return
    end
    tree:add(f_version, be_u32_from_item(tvb, items[1]))
    add_endpoint(tree, tvb, items[2], "From Endpoint")
    add_endpoint(tree, tvb, items[3], "To Endpoint")
    tree:add(f_expiration, be_uint_from_item(tvb, items[4]))
    if #items >= 5 then
        tree:add(f_enr_seq, be_uint_from_item(tvb, items[5]))
    end
end

local function dissect_pong(tree, tvb, items)
    if #items < 3 then
        add_malformed(tree, "Pong requires at least 3 fields")
        return
    end
    add_endpoint(tree, tvb, items[1], "To Endpoint")
    if items[2].kind == "bytes" then
        tree:add(f_ping_hash, tvb(items[2].payload_offset, items[2].payload_len))
    else
        add_malformed(tree, "pong.ping_hash must be bytes")
    end
    tree:add(f_expiration, be_uint_from_item(tvb, items[3]))
    if #items >= 4 then
        tree:add(f_enr_seq, be_uint_from_item(tvb, items[4]))
    end
end

local function dissect_findnode(tree, tvb, items)
    if #items < 2 then
        add_malformed(tree, "FindNode requires at least 2 fields")
        return
    end
    if items[1].kind == "bytes" then
        tree:add(f_target, tvb(items[1].payload_offset, items[1].payload_len))
    else
        add_malformed(tree, "findnode.target must be bytes")
    end
    tree:add(f_expiration, be_uint_from_item(tvb, items[2]))
end

local function dissect_neighbors(tree, tvb, items)
    if #items < 2 then
        add_malformed(tree, "Neighbors requires at least 2 fields")
        return
    end
    if items[1].kind ~= "list" then
        add_malformed(tree, "neighbors.nodes must be list")
        return
    end
    local nodes, err = decode_rlp_list_children(tvb, items[1], tvb:len())
    if not nodes then
        add_malformed(tree, "invalid neighbors list: " .. err)
        return
    end
    tree:add(f_neighbors_count, #nodes)

    local nodes_tree = add_rlp_summary(tree, tvb, items[1], "Neighbors Nodes")
    for i, n in ipairs(nodes) do
        local nt = add_rlp_summary(nodes_tree, tvb, n, "Neighbor[" .. (i - 1) .. "]")
        if n.kind ~= "list" then
            add_malformed(nt, "neighbor entry must be list")
        else
            local parts, perr = decode_rlp_list_children(tvb, n, tvb:len())
            if not parts then
                add_malformed(nt, "invalid neighbor entry: " .. perr)
            elseif #parts < 4 then
                add_malformed(nt, "neighbor entry needs [ip, udp, tcp, node-id]")
            else
                if parts[1].kind ~= "bytes" then
                    add_malformed(nt, "neighbor ip must be bytes")
                else
                    local ip_range = tvb(parts[1].payload_offset, parts[1].payload_len)
                    if parts[1].payload_len == 4 then
                        nt:add(f_endpoint_ipv4, ip_range)
                    elseif parts[1].payload_len == 16 then
                        nt:add(f_endpoint_ipv6, ip_range)
                    else
                        nt:add(f_endpoint_ip_raw, ip_range)
                        add_malformed(nt, "neighbor ip has unexpected length: " .. parts[1].payload_len)
                    end
                end
                nt:add(f_endpoint_udp, be_u32_from_item(tvb, parts[2]))
                nt:add(f_endpoint_tcp, be_u32_from_item(tvb, parts[3]))
                if parts[4].kind == "bytes" then
                    nt:add(f_node_id, tvb(parts[4].payload_offset, parts[4].payload_len))
                end
            end
        end
    end
    tree:add(f_expiration, be_uint_from_item(tvb, items[2]))
end

local function dissect_enrrequest(tree, tvb, items)
    if #items < 1 then
        add_malformed(tree, "ENRRequest requires expiration")
        return
    end
    tree:add(f_expiration, be_uint_from_item(tvb, items[1]))
end

local function add_enr_eth_details(entry, tvb, v_item)
    local eth_root = nil
    local eth_limit = tvb:len()

    if v_item.kind == "bytes" then
        eth_limit = v_item.payload_offset + v_item.payload_len
        local eth_err = nil
        eth_root, eth_err = decode_rlp_item(tvb, v_item.payload_offset, eth_limit)
        if not eth_root then
            add_malformed(entry, "eth entry invalid RLP: " .. eth_err)
            return
        end
        if eth_root.total_len ~= v_item.payload_len then
            add_malformed(entry, "eth entry has trailing bytes")
        end
    elseif v_item.kind == "list" then
        eth_root = v_item
        eth_limit = v_item.payload_offset + v_item.payload_len
    else
        add_malformed(entry, "eth entry has invalid value type")
        return
    end

    local eth_tree = add_rlp_summary(entry, tvb, eth_root, "eth entry")
    if eth_root.kind ~= "list" then
        add_malformed(eth_tree, "eth entry must be list")
        return
    end

    local eth_elems, elems_err = decode_rlp_list_children(tvb, eth_root, eth_limit)
    if not eth_elems then
        add_malformed(eth_tree, "eth entry list invalid: " .. elems_err)
        return
    end
    if #eth_elems < 1 then
        return
    end

    local fork_id = eth_elems[1]
    local fork_tree = add_rlp_summary(eth_tree, tvb, fork_id, "forkid")
    if fork_id.kind ~= "list" then
        add_malformed(fork_tree, "forkid must be list")
        return
    end

    local fork_parts, fork_err = decode_rlp_list_children(tvb, fork_id, eth_limit)
    if not fork_parts then
        add_malformed(fork_tree, "forkid invalid: " .. fork_err)
        return
    end
    if #fork_parts >= 1 and fork_parts[1].kind == "bytes" then
        fork_tree:add(f_enr_eth_fork_hash, tvb(fork_parts[1].payload_offset, fork_parts[1].payload_len))
    end
    if #fork_parts >= 2 then
        fork_tree:add(f_enr_eth_fork_next, be_uint_from_item(tvb, fork_parts[2]))
    end
end

local function dissect_enr_record(tree, tvb, enr_item)
    local enr_tree = add_rlp_summary(tree, tvb, enr_item, "ENR Record")
    enr_tree:add(f_enr_raw, tvb(enr_item.offset, enr_item.total_len))
    enr_tree:add(f_enr_text, "enr:" .. b64url_encode_tvb(tvb, enr_item.offset, enr_item.total_len))
    if enr_item.kind ~= "list" then
        add_malformed(enr_tree, "ENR must be an RLP list")
        return
    end

    local enr_parts, err = decode_rlp_list_children(tvb, enr_item, tvb:len())
    if not enr_parts then
        add_malformed(enr_tree, "invalid ENR list: " .. err)
        return
    end
    if #enr_parts < 2 then
        add_malformed(enr_tree, "ENR needs at least [signature, seq]")
        return
    end

    if enr_parts[1].kind == "bytes" then
        enr_tree:add(f_enr_signature, tvb(enr_parts[1].payload_offset, enr_parts[1].payload_len))
    else
        add_malformed(enr_tree, "ENR signature must be bytes")
    end
    enr_tree:add(f_enr_seq, be_uint_from_item(tvb, enr_parts[2]))

    if #enr_parts < 3 then
        return
    end
    if ((#enr_parts - 2) % 2) ~= 0 then
        add_malformed(enr_tree, "ENR key/value tail has odd element count")
    end

    local kv_tree = enr_tree:add("ENR Key/Value Pairs")
    local i = 3
    while i + 1 <= #enr_parts do
        local k_item = enr_parts[i]
        local v_item = enr_parts[i + 1]
        local key_name = item_as_string(tvb, k_item) or "<non-bytes-key>"
        local entry = kv_tree:add("KV[" .. key_name .. "]")

        if k_item.kind == "bytes" then
            entry:add(f_enr_kv_key, key_name)
        else
            add_malformed(entry, "ENR key must be bytes")
        end

        if v_item.kind == "bytes" then
            local v_range = tvb(v_item.payload_offset, v_item.payload_len)
            entry:add(f_enr_kv_value, v_range)
            if key_name == "id" then
                entry:add(f_enr_id, v_range:string())
            elseif key_name == "secp256k1" then
                entry:add(f_enr_secp256k1, v_range)
            elseif key_name == "ip" and v_item.payload_len == 4 then
                entry:add(f_endpoint_ipv4, v_range)
            elseif key_name == "ip6" and v_item.payload_len == 16 then
                entry:add(f_endpoint_ipv6, v_range)
            elseif key_name == "udp" or key_name == "udp6" then
                entry:add(f_endpoint_udp, be_u32_from_item(tvb, v_item))
            elseif key_name == "tcp" or key_name == "tcp6" then
                entry:add(f_endpoint_tcp, be_u32_from_item(tvb, v_item))
            end
        else
            add_rlp_summary(entry, tvb, v_item, "ENR Value (RLP)")
        end

        if key_name == "eth" then
            add_enr_eth_details(entry, tvb, v_item)
        end

        i = i + 2
    end
end

local function dissect_enrresponse(tree, tvb, items)
    if #items < 2 then
        add_malformed(tree, "ENRResponse requires [request-hash, enr]")
        return
    end
    if items[1].kind == "bytes" then
        tree:add(f_request_hash, tvb(items[1].payload_offset, items[1].payload_len))
    else
        add_malformed(tree, "enrresponse.request_hash must be bytes")
    end

    if items[2].kind == "list" then
        dissect_enr_record(tree, tvb, items[2])
    elseif items[2].kind == "bytes" then
        tree:add(f_enr_raw, tvb(items[2].payload_offset, items[2].payload_len))
        tree:add(f_enr_text, "enr:" .. b64url_encode_tvb(tvb, items[2].payload_offset, items[2].payload_len))
    else
        add_malformed(tree, "enr payload has invalid type")
    end
end

local function looks_like_discv4(tvb)
    local len = tvb:len()
    if len < 98 then
        return false
    end
    local ptype = tvb(97, 1):uint()
    if PACKET_TYPES[ptype] == nil then
        return false
    end
    local first_payload = tvb(98, 1):uint()
    return first_payload >= 0xc0
end

local function dissect_internal(tvb, pinfo, tree)
    local len = tvb:len()
    if len < 98 then
        return false
    end

    local ptype = tvb(97, 1):uint()
    local type_name = PACKET_TYPES[ptype] or "Unknown"
    pinfo.cols.protocol = "DISCv4"
    pinfo.cols.info = type_name

    local t = tree:add(discv4, tvb(), "Ethereum Node Discovery v4")
    t:add(f_hash, tvb(0, 32))
    t:add(f_signature, tvb(32, 65))
    t:add(f_type, tvb(97, 1))
    t:add(f_payload, tvb(98, len - 98))

    local root, err = decode_rlp_item(tvb, 98, len)
    if not root then
        add_malformed(t, "invalid RLP payload: " .. err)
        return true
    end
    local root_tree = add_rlp_summary(t, tvb, root, "Packet Data")
    if root.kind ~= "list" then
        add_malformed(root_tree, "packet-data must be an RLP list")
        return true
    end

    local children, cerr = decode_rlp_list_children(tvb, root, len)
    if not children then
        add_malformed(root_tree, "invalid packet-data list: " .. cerr)
        return true
    end

    local body_tree = root_tree:add("Packet Body")
    if ptype == 0x01 then
        dissect_ping(body_tree, tvb, children)
    elseif ptype == 0x02 then
        dissect_pong(body_tree, tvb, children)
    elseif ptype == 0x03 then
        dissect_findnode(body_tree, tvb, children)
    elseif ptype == 0x04 then
        dissect_neighbors(body_tree, tvb, children)
    elseif ptype == 0x05 then
        dissect_enrrequest(body_tree, tvb, children)
    elseif ptype == 0x06 then
        dissect_enrresponse(body_tree, tvb, children)
    else
        add_malformed(body_tree, "unsupported packet type")
    end

    local trailing_offset = root.offset + root.total_len
    if trailing_offset < len then
        t:add(f_trailing, tvb(trailing_offset, len - trailing_offset))
    end

    return true
end

function discv4.dissector(tvb, pinfo, tree)
    dissect_internal(tvb, pinfo, tree)
end

local function heuristic_udp(tvb, pinfo, tree)
    if not looks_like_discv4(tvb) then
        return false
    end
    return dissect_internal(tvb, pinfo, tree)
end

local udp_table = DissectorTable.get("udp.port")
udp_table:add(30303, discv4)
discv4:register_heuristic("udp", heuristic_udp)
