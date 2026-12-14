module ThreatIntel

using Downloads
using Logging
using Sockets
using ..Types: IPIntelContext, EMPTY_INTEL
using ..GeoIP: GeoIPResolver, lookup_geoip

export IntelFeedSource, IntelPolicyConfig, ThreatIntelStore,
       default_intel_policy, parse_feed_lines, load_intel_feeds!,
       lookup_threat_feeds, evaluate_intel, feed_entry_counts

struct IntelFeedSource
    name::String
    url::String
    path::String
end

struct IntelPolicyConfig
    enabled::Bool
    mode::Symbol                     # :enrich, :hybrid, :block
    cache_dir::String
    refresh_interval_minutes::Int
    timeout_sec::Float64
    feed_score_boost::Float32
    ban_on_bad_event::Bool
    country_score_boost::Float32
    high_risk_countries::Set{String}
    blocked_countries::Set{String}
    feeds::Vector{IntelFeedSource}
end

function default_intel_policy(; enabled::Bool=false)::IntelPolicyConfig
    return IntelPolicyConfig(
        enabled,
        :hybrid,
        "data/intel_cache",
        360,
        15.0,
        0.25f0,
        true,
        0.08f0,
        Set{String}(),
        Set{String}(),
        IntelFeedSource[],
    )
end

struct IntervalV4
    lo::UInt32
    hi::UInt32
    mask::UInt64
end

struct IntervalV6
    lo::UInt128
    hi::UInt128
    mask::UInt64
end

struct IntelSnapshot
    feed_names::Vector{String}
    v4::Vector{IntervalV4}
    v6::Vector{IntervalV6}
    counts::Dict{String,Int}
    loaded_at::Float64
end

const EMPTY_SNAPSHOT = IntelSnapshot(String[], IntervalV4[], IntervalV6[], Dict{String,Int}(), 0.0)

mutable struct ThreatIntelStore
    cfg::IntelPolicyConfig
    snapshot::Ref{IntelSnapshot}
    downloader::Function
    lock::ReentrantLock
end

function _default_downloader(url::AbstractString, dest::AbstractString; timeout_sec::Float64=15.0)::Bool
    try
        mkpath(dirname(abspath(dest)))
        tmp = dest * ".tmp"
        Downloads.download(String(url), tmp; timeout=timeout_sec)
        mv(tmp, dest; force=true)
        return true
    catch e
        @warn "Failed downloading Threat Intel feed" url=url exception=e
        return false
    end
end

function ThreatIntelStore(cfg::IntelPolicyConfig; downloader::Function=_default_downloader)
    st = ThreatIntelStore(cfg, Ref{IntelSnapshot}(EMPTY_SNAPSHOT), downloader, ReentrantLock())
    cfg.enabled && !isempty(cfg.feeds) && load_intel_feeds!(st; allow_network=false)
    return st
end

function _parse_cidr_interval(raw_tok::AbstractString)
    s = strip(raw_tok)
    isempty(s) && return nothing
    parts = split(s, '/')
    length(parts) > 2 && return nothing
    ip = try
        parse(IPAddr, strip(parts[1]))
    catch
        return nothing
    end
    if ip isa IPv4
        prefix = length(parts) == 2 ? tryparse(Int, strip(parts[2])) : 32
        (prefix === nothing || prefix < 0 || prefix > 32) && return nothing
        mask = prefix == 0 ? UInt32(0) : (~UInt32(0)) << (32 - prefix)
        lo = ip.host & mask
        hi = lo | (~mask)
        return (false, lo, hi)
    else
        prefix = length(parts) == 2 ? tryparse(Int, strip(parts[2])) : 128
        (prefix === nothing || prefix < 0 || prefix > 128) && return nothing
        mask = prefix == 0 ? UInt128(0) : (~UInt128(0)) << (128 - prefix)
        lo = ip.host & mask
        hi = lo | (~mask)
        return (true, lo, hi)
    end
end

"""
Parse plain-text Threat Intel feed lines (Spamhaus DROP/EDROP, FireHOL netset/ipset,
Feodo Tracker, EmergingThreats, or raw IP/CIDR lists).
Ignores blank lines and `#` / `;` comments.
"""
function parse_feed_lines(lines)
    v4 = Tuple{UInt32,UInt32}[]
    v6 = Tuple{UInt128,UInt128}[]
    for raw in lines
        line = strip(raw)
        isempty(line) && continue
        (line[1] == '#' || line[1] == ';') && continue
        # Strip inline `; SBL...` or `# comment`
        c_pos = findfirst(c -> c == '#' || c == ';', line)
        clean = c_pos === nothing ? line : strip(SubString(line, 1, prevind(line, c_pos)))
        isempty(clean) && continue
        # First whitespace- or comma-delimited token is the IP or CIDR
        sep = findfirst(c -> isspace(c) || c == ',', clean)
        tok = sep === nothing ? clean : SubString(clean, 1, prevind(clean, sep))
        parsed = _parse_cidr_interval(tok)
        parsed === nothing && continue
        is_v6, lo, hi = parsed
        if is_v6
            push!(v6, (lo::UInt128, hi::UInt128))
        else
            push!(v4, (lo::UInt32, hi::UInt32))
        end
    end
    return (v4, v6)
end

function _merge_intervals(raw::Vector{Tuple{T,T,Int}}, n_feeds::Int, ::Type{I}) where {T<:Unsigned,I}
    isempty(raw) && return I[]
    events = Vector{Tuple{T,Int8,Int}}()
    sizehint!(events, length(raw) * 2)
    for (lo, hi, fidx) in raw
        push!(events, (lo, Int8(1), fidx))
        if hi < typemax(T)
            push!(events, (hi + one(T), Int8(-1), fidx))
        end
    end
    sort!(events; by=x -> x[1])

    counts = zeros(Int, max(n_feeds, 1))
    out = I[]
    cur_mask = UInt64(0)
    prev_coord = zero(T)
    has_prev = false

    i = 1
    nev = length(events)
    while i <= nev
        coord = events[i][1]
        if has_prev && cur_mask != 0 && coord > prev_coord
            seg_lo = prev_coord
            seg_hi = coord - one(T)
            if !isempty(out) && out[end].mask == cur_mask && out[end].hi < typemax(T) && out[end].hi + one(T) == seg_lo
                out[end] = I(out[end].lo, seg_hi, cur_mask)
            else
                push!(out, I(seg_lo, seg_hi, cur_mask))
            end
        end
        while i <= nev && events[i][1] == coord
            _, delta, fidx = events[i]
            counts[fidx] += Int(delta)
            bit = UInt64(1) << (fidx - 1)
            if counts[fidx] > 0
                cur_mask |= bit
            else
                cur_mask &= ~bit
            end
            i += 1
        end
        prev_coord = coord
        has_prev = true
    end

    if has_prev && cur_mask != 0
        seg_lo = prev_coord
        seg_hi = typemax(T)
        if !isempty(out) && out[end].mask == cur_mask && out[end].hi < typemax(T) && out[end].hi + one(T) == seg_lo
            out[end] = I(out[end].lo, seg_hi, cur_mask)
        else
            push!(out, I(seg_lo, seg_hi, cur_mask))
        end
    end
    return out
end

function _feed_cache_path(cache_dir::AbstractString, name::AbstractString)::String
    safe = replace(lowercase(strip(name)), r"[^a-z0-9._-]" => "_")
    return joinpath(cache_dir, "$(safe).txt")
end

"""
Load/refresh all configured Threat Intel feeds (local paths and/or remote URLs with disk cache)
and atomically swap the lock-free lookup snapshot.
"""
function load_intel_feeds!(store::ThreatIntelStore; allow_network::Bool=true)::Dict{String,Int}
    feed_names = String[]
    raw_v4 = Tuple{UInt32,UInt32,Int}[]
    raw_v6 = Tuple{UInt128,UInt128,Int}[]
    counts = Dict{String,Int}()

    for (idx, src) in enumerate(store.cfg.feeds)
        idx > 64 && break
        push!(feed_names, src.name)

        file_to_read = ""
        if !isempty(src.path) && isfile(src.path)
            file_to_read = src.path
        elseif !isempty(src.url)
            cpath = _feed_cache_path(store.cfg.cache_dir, src.name)
            if allow_network
                store.downloader(src.url, cpath; timeout_sec=store.cfg.timeout_sec)
            end
            isfile(cpath) && (file_to_read = cpath)
        end

        if isempty(file_to_read)
            counts[src.name] = 0
            continue
        end

        try
            v4_list, v6_list = open(file_to_read, "r") do fh
                parse_feed_lines(eachline(fh))
            end
            for (lo, hi) in v4_list
                push!(raw_v4, (lo, hi, idx))
            end
            for (lo, hi) in v6_list
                push!(raw_v6, (lo, hi, idx))
            end
            counts[src.name] = length(v4_list) + length(v6_list)
        catch e
            @warn "Failed reading Threat Intel feed file" feed=src.name path=file_to_read exception=e
            counts[src.name] = 0
        end
    end

    merged_v4 = _merge_intervals(raw_v4, length(feed_names), IntervalV4)
    merged_v6 = _merge_intervals(raw_v6, length(feed_names), IntervalV6)
    snap = IntelSnapshot(feed_names, merged_v4, merged_v6, counts, time())
    lock(store.lock) do
        store.snapshot[] = snap
    end
    return counts
end

function feed_entry_counts(store::ThreatIntelStore)::Dict{String,Int}
    return copy(store.snapshot[].counts)
end

@inline function _lookup_intervals(arr::Vector{I}, val::T)::UInt64 where {T<:Unsigned,I}
    isempty(arr) && return UInt64(0)
    lo = 1
    hi = length(arr)
    ans = 0
    @inbounds while lo <= hi
        mid = (lo + hi) >>> 1
        if arr[mid].lo <= val
            ans = mid
            lo = mid + 1
        else
            hi = mid - 1
        end
    end
    ans == 0 && return UInt64(0)
    @inbounds return val <= arr[ans].hi ? arr[ans].mask : UInt64(0)
end

function _mask_to_names(mask::UInt64, names::Vector{String})::Vector{String}
    mask == 0 && return String[]
    out = String[]
    for i in eachindex(names)
        if (mask & (UInt64(1) << (i - 1))) != 0
            push!(out, names[i])
        end
    end
    return out
end

function lookup_threat_feeds(store::ThreatIntelStore, ip_str::AbstractString)::Vector{String}
    snap = store.snapshot[]
    (isempty(snap.v4) && isempty(snap.v6)) && return String[]
    parsed = try
        parse(IPAddr, strip(ip_str))
    catch
        return String[]
    end
    mask = parsed isa IPv4 ? _lookup_intervals(snap.v4, parsed.host) : _lookup_intervals(snap.v6, parsed.host)
    return _mask_to_names(mask, snap.feed_names)
end

"""
Evaluate combined GeoIP + Threat Intel enrichment and policy for `ip_str`.
- `mode === :enrich`: passive enrichment only (`score_boost = 0`, `force_ban = false`).
- `mode === :hybrid`: Threat Intel match adds `feed_score_boost` (or `force_ban` when `is_bad_event && ban_on_bad_event`);
  `high_risk_countries` adds `country_score_boost`; `blocked_countries` triggers `force_ban` on bad event.
- `mode === :block`: immediate `force_ban` on any Threat Intel feed or `blocked_countries` match.
"""
function evaluate_intel(
    geo::GeoIPResolver,
    ti::ThreatIntelStore,
    ip_str::AbstractString;
    is_bad_event::Bool=false,
)::IPIntelContext
    g = lookup_geoip(geo, ip_str)
    feeds = ti.cfg.enabled ? lookup_threat_feeds(ti, ip_str) : String[]

    if isempty(g.country) && g.asn == 0 && isempty(feeds)
        return EMPTY_INTEL
    end

    mode = ti.cfg.enabled ? ti.cfg.mode : :enrich
    boost = 0.0f0
    force_ban = false
    pmember = :none
    preason = ""

    if mode !== :enrich
        if !isempty(feeds)
            fstr = join(feeds, ",")
            if mode === :block || (is_bad_event && ti.cfg.ban_on_bad_event)
                force_ban = true
                pmember = :intel
                preason = "threat_intel($(fstr))"
            else
                boost += ti.cfg.feed_score_boost
                pmember = :intel
                preason = "threat_intel_boost($(fstr))"
            end
        end

        if !force_ban && !isempty(g.country)
            if g.country in ti.cfg.blocked_countries
                if mode === :block || is_bad_event
                    force_ban = true
                    pmember = :geoip
                    preason = "blocked_country($(g.country))"
                else
                    boost += ti.cfg.country_score_boost
                    pmember = :geoip
                    preason = "blocked_country_boost($(g.country))"
                end
            elseif g.country in ti.cfg.high_risk_countries
                boost += ti.cfg.country_score_boost
                if isempty(preason)
                    pmember = :geoip
                    preason = "high_risk_country($(g.country))"
                end
            end
        end
    end

    return IPIntelContext(g.country, g.asn, g.as_org, feeds, boost, force_ban, pmember, preason)
end

end # module ThreatIntel
