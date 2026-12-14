module GeoIP

using Logging
using Mmap
using Sockets

export MMDBReader, GeoIPResult, GeoIPResolver, EMPTY_GEOIP,
       open_mmdb, lookup_mmdb, lookup_geoip, reload_geoip!

const MMDB_METADATA_MARKER = UInt8[0xab, 0xcd, 0xef, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm']

struct GeoIPResult
    country::String
    asn::UInt32
    as_org::String
end
const EMPTY_GEOIP = GeoIPResult("", UInt32(0), "")

struct MMDBReader
    path::String
    buf::Vector{UInt8}
    node_count::UInt32
    record_size::Int
    node_byte_size::Int
    tree_size::Int
    data_section_start::Int   # 0-based byte offset of data section start
    ip_version::Int
    ipv4_start_node::UInt32
    mtime::Float64
end

function _find_metadata_marker(buf::AbstractVector{UInt8})::Int
    mlen = length(MMDB_METADATA_MARKER)
    n = length(buf)
    n < mlen && return 0
    # MaxMind spec: metadata is at most 128 KB from the end of the file
    start_pos = max(1, n - 131072)
    i = n - mlen + 1
    @inbounds while i >= start_pos
        matched = true
        for k in 1:mlen
            if buf[i + k - 1] != MMDB_METADATA_MARKER[k]
                matched = false
                break
            end
        end
        matched && return i + mlen
        i -= 1
    end
    return 0
end

function _read_uint_be(buf::AbstractVector{UInt8}, pos::Int, sz::Int)::UInt64
    v = UInt64(0)
    @inbounds for k in 0:(sz - 1)
        v = (v << 8) | UInt64(buf[pos + k])
    end
    return v
end

function _decode_mmdb_value(buf::AbstractVector{UInt8}, data_base::Int, pos::Int, depth::Int=0)::Tuple{Any,Int}
    (pos < 1 || pos > length(buf) || depth > 32) && return (nothing, pos)
    @inbounds ctrl = buf[pos]
    pos += 1
    dtype = Int(ctrl >> 5)

    # Type 1: Pointer
    if dtype == 1
        psize = Int((ctrl >> 3) & 0x03)
        pval = UInt64(ctrl & 0x07)
        ptr = UInt64(0)
        if psize == 0
            pos <= length(buf) || return (nothing, pos)
            @inbounds ptr = (pval << 8) | UInt64(buf[pos])
            pos += 1
        elseif psize == 1
            pos + 1 <= length(buf) || return (nothing, pos)
            @inbounds ptr = ((pval << 16) | (UInt64(buf[pos]) << 8) | UInt64(buf[pos + 1])) + 2048
            pos += 2
        elseif psize == 2
            pos + 2 <= length(buf) || return (nothing, pos)
            @inbounds ptr = ((pval << 24) | (UInt64(buf[pos]) << 16) | (UInt64(buf[pos + 1]) << 8) | UInt64(buf[pos + 2])) + 526336
            pos += 3
        else
            pos + 3 <= length(buf) || return (nothing, pos)
            @inbounds ptr = (UInt64(buf[pos]) << 24) | (UInt64(buf[pos + 1]) << 16) | (UInt64(buf[pos + 2]) << 8) | UInt64(buf[pos + 3])
            pos += 4
        end
        target_pos = data_base + Int(ptr) + 1
        val, _ = _decode_mmdb_value(buf, data_base, target_pos, depth + 1)
        return (val, pos)
    end

    # Type 0: Extended type
    if dtype == 0
        pos <= length(buf) || return (nothing, pos)
        @inbounds dtype = Int(buf[pos]) + 7
        pos += 1
    end

    sz = Int(ctrl & 0x1f)
    if sz == 29
        pos <= length(buf) || return (nothing, pos)
        @inbounds sz = 29 + Int(buf[pos])
        pos += 1
    elseif sz == 30
        pos + 1 <= length(buf) || return (nothing, pos)
        @inbounds sz = 285 + ((Int(buf[pos]) << 8) | Int(buf[pos + 1]))
        pos += 2
    elseif sz == 31
        pos + 2 <= length(buf) || return (nothing, pos)
        @inbounds sz = 65821 + ((Int(buf[pos]) << 16) | (Int(buf[pos + 1]) << 8) | Int(buf[pos + 2]))
        pos += 3
    end

    if dtype == 2 # UTF-8 string
        end_p = pos + sz - 1
        end_p <= length(buf) || return ("", length(buf) + 1)
        return (String(@view buf[pos:end_p]), end_p + 1)
    elseif dtype == 3 # Double (8 bytes)
        end_p = pos + 7
        end_p <= length(buf) || return (0.0, length(buf) + 1)
        bits = _read_uint_be(buf, pos, 8)
        return (reinterpret(Float64, bits), end_p + 1)
    elseif dtype == 4 # Bytes
        end_p = pos + sz - 1
        end_p <= length(buf) || return (UInt8[], length(buf) + 1)
        return (Vector{UInt8}(@view buf[pos:end_p]), end_p + 1)
    elseif dtype == 5 || dtype == 6 || dtype == 9 # uint16, uint32, uint64
        end_p = pos + sz - 1
        end_p <= length(buf) || return (UInt64(0), length(buf) + 1)
        return (_read_uint_be(buf, pos, sz), end_p + 1)
    elseif dtype == 7 # Map
        d = Dict{String,Any}()
        sizehint!(d, sz)
        for _ in 1:sz
            k, pos = _decode_mmdb_value(buf, data_base, pos, depth + 1)
            v, pos = _decode_mmdb_value(buf, data_base, pos, depth + 1)
            if k isa AbstractString
                d[String(k)] = v
            end
        end
        return (d, pos)
    elseif dtype == 8 # int32
        end_p = pos + sz - 1
        end_p <= length(buf) || return (Int32(0), length(buf) + 1)
        raw = _read_uint_be(buf, pos, sz)
        return (reinterpret(Int32, UInt32(raw & 0xffffffff)), end_p + 1)
    elseif dtype == 10 # uint128
        end_p = pos + sz - 1
        end_p <= length(buf) || return (UInt128(0), length(buf) + 1)
        v = UInt128(0)
        @inbounds for k in 0:(sz - 1)
            v = (v << 8) | UInt128(buf[pos + k])
        end
        return (v, end_p + 1)
    elseif dtype == 11 # Array
        arr = Vector{Any}(undef, sz)
        for i in 1:sz
            arr[i], pos = _decode_mmdb_value(buf, data_base, pos, depth + 1)
        end
        return (arr, pos)
    elseif dtype == 14 # Boolean
        return (sz != 0, pos)
    elseif dtype == 15 # Float (4 bytes)
        end_p = pos + 3
        end_p <= length(buf) || return (0.0f0, length(buf) + 1)
        bits = UInt32(_read_uint_be(buf, pos, 4))
        return (reinterpret(Float32, bits), end_p + 1)
    else
        return (nothing, pos + sz)
    end
end

@inline function _read_node(buf::Vector{UInt8}, node_num::UInt32, bit::Int, record_size::Int, node_byte_size::Int)::UInt32
    base = Int(node_num) * node_byte_size + 1
    @inbounds if record_size == 24
        if bit == 0
            return (UInt32(buf[base]) << 16) | (UInt32(buf[base + 1]) << 8) | UInt32(buf[base + 2])
        else
            return (UInt32(buf[base + 3]) << 16) | (UInt32(buf[base + 4]) << 8) | UInt32(buf[base + 5])
        end
    elseif record_size == 28
        mid = buf[base + 3]
        if bit == 0
            return (UInt32(mid & 0xf0) << 20) | (UInt32(buf[base]) << 16) | (UInt32(buf[base + 1]) << 8) | UInt32(buf[base + 2])
        else
            return (UInt32(mid & 0x0f) << 24) | (UInt32(buf[base + 4]) << 16) | (UInt32(buf[base + 5]) << 8) | UInt32(buf[base + 6])
        end
    else # 32-bit
        if bit == 0
            return (UInt32(buf[base]) << 24) | (UInt32(buf[base + 1]) << 16) | (UInt32(buf[base + 2]) << 8) | UInt32(buf[base + 3])
        else
            return (UInt32(buf[base + 4]) << 24) | (UInt32(buf[base + 5]) << 16) | (UInt32(buf[base + 6]) << 8) | UInt32(buf[base + 7])
        end
    end
end

"""
Open a MaxMind DB (`.mmdb`) file using zero-copy `Mmap.mmap`.
Supports GeoLite2-Country, GeoLite2-City, GeoLite2-ASN, and DB-IP Lite `.mmdb`.
"""
function open_mmdb(path::AbstractString)::MMDBReader
    isfile(path) || throw(ArgumentError("MMDB file not found: $path"))
    mt = mtime(path)
    buf = open(path, "r") do io
        Mmap.mmap(io, Vector{UInt8})
    end
    meta_pos = _find_metadata_marker(buf)
    meta_pos > 0 || throw(ArgumentError("Invalid MMDB file (metadata marker not found): $path"))

    meta_val, _ = _decode_mmdb_value(buf, meta_pos - 1, meta_pos)
    meta_val isa AbstractDict || throw(ArgumentError("Invalid MMDB metadata map in: $path"))

    node_count = UInt32(get(meta_val, "node_count", 0))
    record_size = Int(get(meta_val, "record_size", 0))
    ip_version = Int(get(meta_val, "ip_version", 6))
    (record_size in (24, 28, 32)) || throw(ArgumentError("Unsupported MMDB record_size=$record_size in $path"))
    node_count > 0 || throw(ArgumentError("Invalid MMDB node_count=0 in $path"))

    node_byte_size = div(record_size * 2, 8)
    tree_size = Int(node_count) * node_byte_size
    data_section_start = tree_size + 16
    data_section_start < length(buf) || throw(ArgumentError("Corrupted MMDB (data section out of bounds): $path"))

    # Pre-walk 96 zero bits for IPv4 subtree root inside IPv6 MMDBs
    ipv4_start = UInt32(0)
    if ip_version == 6
        node = UInt32(0)
        for _ in 1:96
            node >= node_count && break
            node = _read_node(buf, node, 0, record_size, node_byte_size)
        end
        ipv4_start = node
    end

    return MMDBReader(String(path), buf, node_count, record_size, node_byte_size, tree_size, data_section_start, ip_version, ipv4_start, mt)
end

function lookup_mmdb(reader::MMDBReader, ip::IPAddr)::Union{Dict{String,Any},Nothing}
    node = UInt32(0)
    if ip isa IPv4
        node = reader.ip_version == 6 ? reader.ipv4_start_node : UInt32(0)
        host = ip.host
        for shift in 31:-1:0
            node >= reader.node_count && break
            bit = Int((host >> shift) & UInt32(1))
            node = _read_node(reader.buf, node, bit, reader.record_size, reader.node_byte_size)
        end
    else
        reader.ip_version == 6 || return nothing
        host = ip.host
        for shift in 127:-1:0
            node >= reader.node_count && break
            bit = Int((host >> shift) & UInt128(1))
            node = _read_node(reader.buf, node, bit, reader.record_size, reader.node_byte_size)
        end
    end

    node <= reader.node_count && return nothing
    data_offset = Int(node - reader.node_count) - 16
    data_offset < 0 && return nothing
    pos = reader.data_section_start + data_offset + 1
    val, _ = _decode_mmdb_value(reader.buf, reader.data_section_start, pos)
    return val isa Dict{String,Any} ? val : nothing
end

function lookup_mmdb(reader::MMDBReader, ip_str::AbstractString)::Union{Dict{String,Any},Nothing}
    parsed = try
        parse(IPAddr, strip(ip_str))
    catch
        return nothing
    end
    return lookup_mmdb(reader, parsed)
end

mutable struct GeoIPResolver
    enabled::Bool
    country_path::String
    asn_path::String
    country_reader::Ref{Union{MMDBReader,Nothing}}
    asn_reader::Ref{Union{MMDBReader,Nothing}}
    lock::ReentrantLock
end

function GeoIPResolver(; enabled::Bool=false, country_db_path::AbstractString="", asn_db_path::AbstractString="")
    r = GeoIPResolver(
        enabled,
        strip(String(country_db_path)),
        strip(String(asn_db_path)),
        Ref{Union{MMDBReader,Nothing}}(nothing),
        Ref{Union{MMDBReader,Nothing}}(nothing),
        ReentrantLock(),
    )
    enabled && reload_geoip!(r; force=true)
    return r
end

function reload_geoip!(r::GeoIPResolver; force::Bool=false)::Bool
    r.enabled || return false
    reloaded = false
    lock(r.lock) do
        if !isempty(r.country_path) && isfile(r.country_path)
            cur = r.country_reader[]
            mt = mtime(r.country_path)
            if force || cur === nothing || cur.mtime != mt
                try
                    r.country_reader[] = open_mmdb(r.country_path)
                    reloaded = true
                    @info "Loaded GeoIP country MMDB" path=r.country_path
                catch e
                    @warn "Failed to load GeoIP country MMDB" path=r.country_path exception=e
                end
            end
        end
        if !isempty(r.asn_path) && isfile(r.asn_path)
            cur = r.asn_reader[]
            mt = mtime(r.asn_path)
            if force || cur === nothing || cur.mtime != mt
                try
                    r.asn_reader[] = open_mmdb(r.asn_path)
                    reloaded = true
                    @info "Loaded GeoIP ASN MMDB" path=r.asn_path
                catch e
                    @warn "Failed to load GeoIP ASN MMDB" path=r.asn_path exception=e
                end
            end
        end
    end
    return reloaded
end

function lookup_geoip(r::GeoIPResolver, ip_str::AbstractString)::GeoIPResult
    r.enabled || return EMPTY_GEOIP
    c_reader = r.country_reader[]
    a_reader = r.asn_reader[]
    (c_reader === nothing && a_reader === nothing) && return EMPTY_GEOIP

    parsed = try
        parse(IPAddr, strip(ip_str))
    catch
        return EMPTY_GEOIP
    end

    country = ""
    asn = UInt32(0)
    as_org = ""

    if c_reader !== nothing
        rec = lookup_mmdb(c_reader, parsed)
        if rec !== nothing
            c_obj = get(rec, "country", get(rec, "registered_country", nothing))
            if c_obj isa AbstractDict
                iso = get(c_obj, "iso_code", "")
                iso isa AbstractString && (country = uppercase(String(iso)))
            elseif haskey(rec, "iso_code") && rec["iso_code"] isa AbstractString
                country = uppercase(String(rec["iso_code"]))
            end
        end
    end

    if a_reader !== nothing
        rec = lookup_mmdb(a_reader, parsed)
        if rec !== nothing
            asn_raw = get(rec, "autonomous_system_number", 0)
            asn_raw isa Integer && asn_raw > 0 && (asn = UInt32(asn_raw))
            org_raw = get(rec, "autonomous_system_organization", "")
            org_raw isa AbstractString && (as_org = String(org_raw))
        end
    end

    return GeoIPResult(country, asn, as_org)
end

end # module GeoIP
