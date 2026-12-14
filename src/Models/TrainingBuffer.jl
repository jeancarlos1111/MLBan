module TrainingBuffer

using Random
using Sockets
using ..Types: FeatureVector

export BoundedTrainingBuffer, subnet_key, offer!, purge_ip!, buffer_snapshot, buffer_stats, clear_buffer!

"""
Map an IP address string to its canonical subnet bucket for anti-poisoning quotas:
- IPv4 (and IPv4-mapped IPv6 `::ffff:a.b.c.d`): `/24`
- IPv6: `/48` (typical residential/organization allocation)
"""
function subnet_key(ip::AbstractString)::String
    s = strip(String(ip))
    addr = try
        parse(IPAddr, s)
    catch
        return "raw:" * s
    end
    if addr isa IPv4
        return "v4:" * string(addr.host >> 8; base=16)
    else
        h = (addr::IPv6).host
        # Handle IPv4-mapped IPv6 addresses (::ffff:0:0/96) as IPv4 /24
        if (h >> 32) == UInt128(0xffff)
            v4_bits = UInt32(h & UInt128(0xffffffff))
            return "v4:" * string(v4_bits >> 8; base=16)
        end
        # /48 prefix = top 48 bits of 128-bit address
        return "v6:" * string(h >> 80; base=16)
    end
end

"""
Reservoir-sampled training buffer with per-IP and per-subnet quotas and O(k) IP purge.
Prevents any single IP or subnet from dominating the unsupervised training distribution.
"""
mutable struct BoundedTrainingBuffer
    capacity::Int
    per_ip_cap::Int
    per_subnet_cap::Int
    samples::Vector{FeatureVector}
    owners::Vector{String}
    subnets::Vector{String}
    ip_slots::Dict{String,Vector{Int}}
    ip_seen::Dict{String,Int}
    subnet_count::Dict{String,Int}
    seen::Int
    rng::Xoshiro
end

function BoundedTrainingBuffer(
    capacity::Int,
    per_ip_cap::Int,
    per_subnet_cap::Int;
    seed::UInt64=UInt64(0x4d4c42616e506f69),
)
    cap = max(capacity, 1)
    ip_cap = max(per_ip_cap, 1)
    sub_cap = max(per_subnet_cap, ip_cap)
    return BoundedTrainingBuffer(
        cap,
        ip_cap,
        sub_cap,
        FeatureVector[],
        String[],
        String[],
        Dict{String,Vector{Int}}(),
        Dict{String,Int}(),
        Dict{String,Int}(),
        0,
        Xoshiro(seed),
    )
end

Base.length(tb::BoundedTrainingBuffer) = length(tb.samples)
Base.isempty(tb::BoundedTrainingBuffer) = isempty(tb.samples)

function clear_buffer!(tb::BoundedTrainingBuffer)
    empty!(tb.samples)
    empty!(tb.owners)
    empty!(tb.subnets)
    empty!(tb.ip_slots)
    empty!(tb.ip_seen)
    empty!(tb.subnet_count)
    tb.seen = 0
    return tb
end

@inline function _replace_own!(tb::BoundedTrainingBuffer, ip::String, fv::FeatureVector)::Bool
    slots = get(tb.ip_slots, ip, nothing)
    (slots === nothing || isempty(slots)) && return false
    seen_ip = get(tb.ip_seen, ip, length(slots)) + 1
    tb.ip_seen[ip] = seen_ip
    r = rand(tb.rng, 1:seen_ip)
    if r <= length(slots)
        @inbounds tb.samples[slots[r]] = fv
        return true
    end
    return false
end

function _detach_slot!(tb::BoundedTrainingBuffer, idx::Int)
    old_ip = tb.owners[idx]
    old_sub = tb.subnets[idx]
    slots = get(tb.ip_slots, old_ip, nothing)
    if slots !== nothing
        pos = findfirst(==(idx), slots)
        if pos !== nothing
            slots[pos] = slots[end]
            pop!(slots)
        end
        if isempty(slots)
            delete!(tb.ip_slots, old_ip)
            delete!(tb.ip_seen, old_ip)
        end
    end
    sc = get(tb.subnet_count, old_sub, 0) - 1
    if sc <= 0
        delete!(tb.subnet_count, old_sub)
    else
        tb.subnet_count[old_sub] = sc
    end
end

"""
Offer a candidate normal feature vector from `ip`.
- If `ip` is at `per_ip_cap`, performs reservoir replacement only within `ip`'s own slots.
- If `subnet` is at `per_subnet_cap`, allows in-place replacement if `ip` already has slots, else rejects.
- Otherwise appends until `capacity`, then performs standard reservoir sampling.
"""
function offer!(tb::BoundedTrainingBuffer, ip::AbstractString, fv::FeatureVector)::Bool
    ip_str = String(ip)
    sub = subnet_key(ip_str)
    tb.seen += 1

    slots = get(tb.ip_slots, ip_str, nothing)
    ip_cnt = slots === nothing ? 0 : length(slots)
    sub_cnt = get(tb.subnet_count, sub, 0)

    if ip_cnt >= tb.per_ip_cap
        return _replace_own!(tb, ip_str, fv)
    end
    if sub_cnt >= tb.per_subnet_cap
        return ip_cnt > 0 ? _replace_own!(tb, ip_str, fv) : false
    end

    if length(tb.samples) < tb.capacity
        push!(tb.samples, fv)
        push!(tb.owners, ip_str)
        push!(tb.subnets, sub)
        idx = length(tb.samples)
        if slots === nothing
            tb.ip_slots[ip_str] = Int[idx]
            tb.ip_seen[ip_str] = 1
        else
            push!(slots, idx)
            tb.ip_seen[ip_str] = get(tb.ip_seen, ip_str, ip_cnt) + 1
        end
        tb.subnet_count[sub] = sub_cnt + 1
        return true
    end

    j = rand(tb.rng, 1:tb.seen)
    j <= tb.capacity || return false

    _detach_slot!(tb, j)
    tb.samples[j] = fv
    tb.owners[j] = ip_str
    tb.subnets[j] = sub
    slots_after = get(tb.ip_slots, ip_str, nothing)
    if slots_after === nothing
        tb.ip_slots[ip_str] = Int[j]
        tb.ip_seen[ip_str] = 1
    else
        push!(slots_after, j)
        tb.ip_seen[ip_str] = get(tb.ip_seen, ip_str, length(slots_after) - 1) + 1
    end
    tb.subnet_count[sub] = get(tb.subnet_count, sub, 0) + 1
    return true
end

"""
Remove all buffered samples belonging to `ip` in O(k) using swap-remove.
Returns the number of samples purged.
"""
function purge_ip!(tb::BoundedTrainingBuffer, ip::AbstractString)::Int
    ip_str = String(ip)
    slots = get(tb.ip_slots, ip_str, nothing)
    (slots === nothing || isempty(slots)) && return 0

    # Copy and sort descending so swap-remove never shifts unvisited target indices
    targets = sort(slots; rev=true)
    removed = length(targets)
    sub = tb.subnets[targets[1]]

    for idx in targets
        last_idx = length(tb.samples)
        if idx != last_idx
            moved_ip = tb.owners[last_idx]
            tb.samples[idx] = tb.samples[last_idx]
            tb.owners[idx] = moved_ip
            tb.subnets[idx] = tb.subnets[last_idx]
            m_slots = get(tb.ip_slots, moved_ip, nothing)
            if m_slots !== nothing
                pos = findfirst(==(last_idx), m_slots)
                if pos !== nothing
                    m_slots[pos] = idx
                end
            end
        end
        pop!(tb.samples)
        pop!(tb.owners)
        pop!(tb.subnets)
    end

    delete!(tb.ip_slots, ip_str)
    delete!(tb.ip_seen, ip_str)
    sc = get(tb.subnet_count, sub, 0) - removed
    if sc <= 0
        delete!(tb.subnet_count, sub)
    else
        tb.subnet_count[sub] = sc
    end
    return removed
end

function buffer_snapshot(tb::BoundedTrainingBuffer)::Vector{FeatureVector}
    return copy(tb.samples)
end

function buffer_stats(tb::BoundedTrainingBuffer)::NamedTuple{(:size,:distinct_ips,:distinct_subnets,:max_ip_share),Tuple{Int,Int,Int,Float64}}
    n = length(tb.samples)
    n == 0 && return (size=0, distinct_ips=0, distinct_subnets=0, max_ip_share=0.0)
    max_cnt = 0
    for slots in values(tb.ip_slots)
        if length(slots) > max_cnt
            max_cnt = length(slots)
        end
    end
    return (
        size=n,
        distinct_ips=length(tb.ip_slots),
        distinct_subnets=length(tb.subnet_count),
        max_ip_share=round(max_cnt / n; digits=4),
    )
end

end # module TrainingBuffer
