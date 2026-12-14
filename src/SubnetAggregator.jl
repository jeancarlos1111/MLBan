module SubnetAggregator

using Sockets
using ..Types: SubnetSignals, ZERO_SUBNET

export SubnetTracker, observe_subnet!, subnet_signals, evict_subnets!, tracked_subnet_count, subnet_cidr_for

const BUCKET_SEC = 30.0
const NUM_BUCKETS = 32  # 32 * 30s = 960s (>= 900s long_window_sec)

"""
Canonical subnet key (/24 for IPv4 & IPv4-mapped IPv6, /48 for IPv6).
"""
function _subnet_key_and_cidr(ip::AbstractString)::Tuple{String,Union{String,Nothing}}
    s = strip(String(ip))
    addr = try
        parse(IPAddr, s)
    catch
        return ("raw:" * s, nothing)
    end
    if addr isa IPv4
        net = IPv4(addr.host & UInt32(0xffffff00))
        return ("v4:" * string(addr.host >> 8; base=16), string(net) * "/24")
    else
        h = (addr::IPv6).host
        if (h >> 32) == UInt128(0xffff)
            v4_bits = UInt32(h & UInt128(0xffffffff))
            net = IPv4(v4_bits & UInt32(0xffffff00))
            return ("v4:" * string(v4_bits >> 8; base=16), string(net) * "/24")
        end
        net6 = IPv6(h & (~UInt128(0) << 80))
        return ("v6:" * string(h >> 80; base=16), string(net6) * "/48")
    end
end

function subnet_cidr_for(ip::AbstractString)::Union{String,Nothing}
    return _subnet_key_and_cidr(ip)[2]
end

mutable struct SubnetBucket
    epoch::Int64
    bad_events::Int
    ips::Set{UInt64}
    bad_ips::Set{UInt64}
    targets::Set{UInt64}
end

SubnetBucket() = SubnetBucket(Int64(-1), 0, Set{UInt64}(), Set{UInt64}(), Set{UInt64}())

mutable struct SubnetState
    buckets::Vector{SubnetBucket}
    last_seen::Float64
end

SubnetState(ts::Float64) = SubnetState([SubnetBucket() for _ in 1:NUM_BUCKETS], ts)

mutable struct SubnetTracker
    window_sec::Float64
    max_subnets::Int
    states::Dict{String,SubnetState}
end

function SubnetTracker(window_sec::Float64=900.0; max_subnets::Int=65536)
    return SubnetTracker(max(window_sec, BUCKET_SEC), max(max_subnets, 64), Dict{String,SubnetState}())
end

tracked_subnet_count(tr::SubnetTracker) = length(tr.states)

function observe_subnet!(
    tr::SubnetTracker,
    ip::AbstractString,
    ts::Float64,
    is_bad::Bool,
    target_hash::UInt64,
)
    key, _ = _subnet_key_and_cidr(ip)
    st = get(tr.states, key, nothing)
    if st === nothing
        if length(tr.states) >= tr.max_subnets
            # Bounded memory: evict stale first, then drop oldest entry if still full
            evict_subnets!(tr, ts)
            if length(tr.states) >= tr.max_subnets
                oldest_k = ""
                oldest_t = Inf
                for (k, v) in tr.states
                    if v.last_seen < oldest_t
                        oldest_t = v.last_seen
                        oldest_k = k
                    end
                end
                !isempty(oldest_k) && delete!(tr.states, oldest_k)
            end
        end
        st = SubnetState(ts)
        tr.states[key] = st
    end
    ts > st.last_seen && (st.last_seen = ts)

    ep = floor(Int64, ts / BUCKET_SEC)
    slot = mod1(Int(ep), NUM_BUCKETS)
    b = st.buckets[slot]
    if b.epoch != ep
        b.epoch = ep
        b.bad_events = 0
        empty!(b.ips)
        empty!(b.bad_ips)
        empty!(b.targets)
    end

    ip_h = hash(ip)
    length(b.ips) < 512 && push!(b.ips, ip_h)
    if is_bad
        b.bad_events += 1
        length(b.bad_ips) < 512 && push!(b.bad_ips, ip_h)
        target_hash != 0 && length(b.targets) < 512 && push!(b.targets, target_hash)
    end
    return nothing
end

function subnet_signals(tr::SubnetTracker, ip::AbstractString, now_ts::Float64)::SubnetSignals
    key, _ = _subnet_key_and_cidr(ip)
    st = get(tr.states, key, nothing)
    st === nothing && return ZERO_SUBNET

    min_ep = floor(Int64, (now_ts - tr.window_sec) / BUCKET_SEC)
    max_ep = floor(Int64, now_ts / BUCKET_SEC)

    tot_bad = 0
    all_ips = Set{UInt64}()
    all_bad_ips = Set{UInt64}()
    all_targets = Set{UInt64}()

    for b in st.buckets
        (b.epoch < min_ep || b.epoch > max_ep) && continue
        tot_bad += b.bad_events
        union!(all_ips, b.ips)
        union!(all_bad_ips, b.bad_ips)
        union!(all_targets, b.targets)
    end

    return SubnetSignals(
        Float32(length(all_ips)),
        Float32(tot_bad),
        Float32(length(all_targets)),
        Float32(length(all_bad_ips)),
    )
end

function evict_subnets!(tr::SubnetTracker, now_ts::Float64)::Int
    cutoff = now_ts - tr.window_sec
    removed = 0
    for (k, st) in collect(tr.states)
        if st.last_seen < cutoff
            delete!(tr.states, k)
            removed += 1
        end
    end
    return removed
end

end # module SubnetAggregator
