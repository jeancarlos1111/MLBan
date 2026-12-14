using Test
using Sockets
using MLBan.Types
using MLBan.GeoIP
using MLBan.ThreatIntel
using MLBan.Config
using MLBan.Daemon

# Helper: build a minimal spec-compliant MaxMind DB (.mmdb) v2 binary file for testing
function _mmdb_encode_str(s::String)::Vector{UInt8}
    b = Vector{UInt8}(codeunits(s))
    n = length(b)
    if n < 29
        return vcat(UInt8[(2 << 5) | n], b)
    else
        @assert n < 285
        return vcat(UInt8[(2 << 5) | 29, UInt8(n - 29)], b)
    end
end

function _mmdb_encode_uint32(v::UInt32)::Vector{UInt8}
    v == 0 && return UInt8[(6 << 5) | 0]
    bytes = UInt8[]
    tmp = v
    while tmp > 0
        pushfirst!(bytes, UInt8(tmp & 0xff))
        tmp >>= 8
    end
    return vcat(UInt8[(6 << 5) | length(bytes)], bytes)
end

function _mmdb_encode_map(pairs::Vector{Pair{String,Vector{UInt8}}})::Vector{UInt8}
    n = length(pairs)
    @assert n < 29
    out = UInt8[(7 << 5) | n]
    for (k, vbytes) in pairs
        append!(out, _mmdb_encode_str(k))
        append!(out, vbytes)
    end
    return out
end

"""
Build a valid IPv4-only 24-bit MMDB file mapping:
- Bit 0 == 0 (`0.0.0.0/1`, e.g. `1.2.3.4`) -> `rec_left`
- Bit 0 == 1 (`128.0.0.0/1`, e.g. `203.0.113.5`) -> `rec_right`
"""
function _write_synthetic_mmdb(path::AbstractString, rec_left::Vector{UInt8}, rec_right::Vector{UInt8})
    # 1 node (node_count = 1), record_size = 24 (6 bytes per node)
    # Data section starts at tree_size + 16 = 6 + 16 = 22
    # Left record at data offset 0 -> node value = node_count + 16 + 0 = 17
    # Right record at data offset length(rec_left) -> node value = 17 + length(rec_left)
    node_count = UInt32(1)
    left_val = node_count + UInt32(16)
    right_val = left_val + UInt32(length(rec_left))

    tree = UInt8[
        UInt8((left_val >> 16) & 0xff), UInt8((left_val >> 8) & 0xff), UInt8(left_val & 0xff),
        UInt8((right_val >> 16) & 0xff), UInt8((right_val >> 8) & 0xff), UInt8(right_val & 0xff),
    ]
    sep = zeros(UInt8, 16)
    data_sec = vcat(rec_left, rec_right)
    marker = UInt8[0xab, 0xcd, 0xef, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm']
    meta = _mmdb_encode_map([
        "node_count" => _mmdb_encode_uint32(node_count),
        "record_size" => _mmdb_encode_uint32(UInt32(24)),
        "ip_version" => _mmdb_encode_uint32(UInt32(4)),
    ])
    write(path, vcat(tree, sep, data_sec, marker, meta))
end

@testset "GeoIP (.mmdb Pure-Julia) & Threat Intel Feeds" begin
    tmpdir = mktempdir()
    try
        # 1. Pure-Julia MMDB reader (Country + ASN)
        country_mmdb = joinpath(tmpdir, "country.mmdb")
        asn_mmdb = joinpath(tmpdir, "asn.mmdb")

        rec_us = _mmdb_encode_map(["country" => _mmdb_encode_map(["iso_code" => _mmdb_encode_str("US")])])
        rec_kp = _mmdb_encode_map(["country" => _mmdb_encode_map(["iso_code" => _mmdb_encode_str("KP")])])
        _write_synthetic_mmdb(country_mmdb, rec_us, rec_kp)

        rec_asn1 = _mmdb_encode_map([
            "autonomous_system_number" => _mmdb_encode_uint32(UInt32(13335)),
            "autonomous_system_organization" => _mmdb_encode_str("Cloudflare"),
        ])
        rec_asn2 = _mmdb_encode_map([
            "autonomous_system_number" => _mmdb_encode_uint32(UInt32(64512)),
            "autonomous_system_organization" => _mmdb_encode_str("EvilNet"),
        ])
        _write_synthetic_mmdb(asn_mmdb, rec_asn1, rec_asn2)

        geo = GeoIPResolver(; enabled=true, country_db_path=country_mmdb, asn_db_path=asn_mmdb)
        r1 = lookup_geoip(geo, "1.1.1.1")
        @test r1.country == "US"
        @test r1.asn == UInt32(13335)
        @test r1.as_org == "Cloudflare"

        r2 = lookup_geoip(geo, "203.0.113.55")
        @test r2.country == "KP"
        @test r2.asn == UInt32(64512)
        @test r2.as_org == "EvilNet"

        # 2. Threat Intel feed parsing, overlapping multi-feed CIDRs (IPv4 + IPv6)
        feed_a = joinpath(tmpdir, "spamhaus.txt")
        feed_b = joinpath(tmpdir, "firehol.txt")
        write(feed_a, """
        # Spamhaus DROP sample
        203.0.113.0/24 ; SBL123456
        2001:db8:bad::/48 # bad v6 subnet
        """)
        write(feed_b, """
        ; FireHOL overlapping subset + exact IP
        203.0.113.50/31
        198.51.100.77
        """)

        icfg = IntelPolicyConfig(
            true, :hybrid, joinpath(tmpdir, "cache"), 60, 5.0,
            0.25f0, true, 0.08f0,
            Set(["RU"]), Set(["KP"]),
            [IntelFeedSource("spamhaus", "", feed_a), IntelFeedSource("firehol", "", feed_b)],
        )
        ti = ThreatIntelStore(icfg)
        @test feed_entry_counts(ti)["spamhaus"] == 2
        @test feed_entry_counts(ti)["firehol"] == 2

        @test sort(lookup_threat_feeds(ti, "203.0.113.50")) == ["firehol", "spamhaus"]
        @test lookup_threat_feeds(ti, "203.0.113.51") == ["spamhaus", "firehol"] || sort(lookup_threat_feeds(ti, "203.0.113.51")) == ["firehol", "spamhaus"]
        @test lookup_threat_feeds(ti, "203.0.113.10") == ["spamhaus"]
        @test lookup_threat_feeds(ti, "198.51.100.77") == ["firehol"]
        @test lookup_threat_feeds(ti, "2001:db8:bad::1") == ["spamhaus"]
        @test isempty(lookup_threat_feeds(ti, "1.1.1.1"))

        # 3. Hybrid vs Enrich vs Block policy evaluation
        ctx_benign = evaluate_intel(geo, ti, "203.0.113.50"; is_bad_event=false)
        @test ctx_benign.country == "KP"
        @test !ctx_benign.force_ban
        @test ctx_benign.score_boost >= 0.25f0

        ctx_bad = evaluate_intel(geo, ti, "203.0.113.50"; is_bad_event=true)
        @test ctx_bad.force_ban
        @test ctx_bad.policy_member === :intel

        # Enrich mode never boosts or force-bans
        ti_enrich = ThreatIntelStore(IntelPolicyConfig(
            true, :enrich, joinpath(tmpdir, "cache"), 60, 5.0,
            0.25f0, true, 0.08f0, Set(["US"]), Set(["KP"]),
            [IntelFeedSource("spamhaus", "", feed_a)],
        ))
        ctx_en = evaluate_intel(geo, ti_enrich, "203.0.113.50"; is_bad_event=true)
        @test ctx_en.country == "KP" && ctx_en.feeds == ["spamhaus"]
        @test !ctx_en.force_ban && ctx_en.score_boost == 0.0f0

        # 4. Whitelist always overrides Threat Intel / GeoIP in Daemon
        sc_http = default_service_config(:http; enabled=true)
        wl_act = ActuatorConfig(
            :dry_run, "mlban-http", 30, 0.98f0, 300.0, 3600.0,
            [CIDRRange("127.0.0.1/8"), CIDRRange("203.0.113.50/32")],
            3600.0,
        )
        sc = ServiceConfig(:http, true, String[], String[], String[], :combined, 50, true, sc_http.windows, sc_http.ml, wl_act)
        cfg = MLBanConfig(
            Dict(:http => sc),
            DaemonConfig(joinpath(tmpdir, "ti.sock"), ":memory:", joinpath(tmpdir, "models"), 30.0),
            default_metrics_config(; enabled=false),
            GeoIPConfig(true, country_mmdb, asn_mmdb),
            icfg,
            default_alerts_config(; enabled=false),
        )
        d = MLBanDaemon(cfg)
        try
            # Whitelisted IP matching Threat Intel must NOT be banned
            dec_wl = process_log_line!(d, :http, """203.0.113.50 - - [12/Dec/2026:21:45:59 +0000] "GET /missing HTTP/1.1" 404 0 "-" "-" 0.01""")
            @test dec_wl !== nothing && dec_wl.action === :whitelisted

            # Non-whitelisted IP matching Threat Intel gets banned on first bad event with GeoIP metadata!
            dec_ban = process_log_line!(d, :http, """203.0.113.55 - - [12/Dec/2026:21:45:59 +0000] "GET /missing HTTP/1.1" 404 0 "-" "-" 0.01""")
            @test dec_ban !== nothing && dec_ban.action === :dry_ban
            @test dec_ban.member === :intel
            @test dec_ban.country == "KP"
            @test dec_ban.asn == UInt32(64512)
            @test dec_ban.intel_feeds == "spamhaus"
        finally
            Storage.close_store!(d.storage)
        end
    finally
        rm(tmpdir; recursive=true, force=true)
    end
end
