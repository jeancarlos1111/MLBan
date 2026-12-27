using Test
using MLBan
using MLBan.Types
using MLBan.Config
using MLBan.Plugins
const SHA = MLBan.Plugins.SHA

@testset "Community Plugins (Declarative TOML + SHA-256 Allowlisted Julia)" begin
    mktempdir() do dir
        # 1. Declarative Parser Plugin
        p_parse = joinpath(dir, "custom-waf")
        mkpath(p_parse)
        write(joinpath(p_parse, "plugin.toml"), """
            name = "custom-waf"
            version = "1.0.0"
            kind = "parser"
            services = ["http"]
            enabled = true

            [[rules]]
            match_contains = "WAF_BLOCK"
            ip_prefix = "src="
            status = 403
            path = "/waf-blocked"
        """)

        # 2. Declarative Enricher Plugin (CIDR file + HTTP enricher)
        p_en = joinpath(dir, "bad-asn")
        mkpath(p_en)
        write(joinpath(p_en, "cidrs.txt"), "# Known bad scanner\n203.0.113.220/32\n")
        write(joinpath(p_en, "plugin.toml"), """
            name = "bad-asn"
            version = "1.2.0"
            kind = "enricher"
            services = ["http", "ssh"]
            enabled = true

            [enricher]
            cidr_file = "cidrs.txt"
            score_boost = 0.25
            force_ban = true
            tag = "bad-asn-hit"
        """)

        # 3. Declarative Actuator Plugin (Webhook)
        p_act = joinpath(dir, "siem-hook")
        mkpath(p_act)
        write(joinpath(p_act, "plugin.toml"), """
            name = "siem-hook"
            version = "1.0.0"
            kind = "actuator"
            services = ["ssh"]
            enabled = true

            [actuator]
            ban_webhook_url = "https://siem.local/ban"
        """)

        # 4. Native Julia Plugin (for security allowlist verification)
        p_jl = joinpath(dir, "jl-demo")
        mkpath(p_jl)
        jl_code = """
            function enrich_ip(service, ip, is_bad)
                ip == "198.51.100.77" ? Dict("score_boost" => 0.30, "tag" => "jl-verified") : nothing
            end
        """
        jl_file = joinpath(p_jl, "plugin.jl")
        write(jl_file, jl_code)
        jl_sha = bytes2hex(SHA.sha256(read(jl_file)))
        write(joinpath(p_jl, "plugin.toml"), """
            name = "jl-demo"
            version = "0.1.0"
            kind = "julia"
            entry = "plugin.jl"
            services = ["http"]
            enabled = true
        """)

        posted = String[]
        mock_post = (url, hdrs, body, to) -> (push!(posted, body); (200, "ok"))

        # Default: allow_julia_plugins = false -> jl-demo MUST be blocked!
        cfg_safe = PluginsConfig(true, dir, false, Dict{String,String}(), 2.0)
        pm = PluginManager(cfg_safe; http_post=mock_post)
        load_plugins!(pm)
        plist = list_plugins(pm)
        @test length(plist) == 4
        jl_info = only(filter(p -> p["name"] == "jl-demo", plist))
        @test jl_info["status"] == "blocked_untrusted" && jl_info["error"] == "julia_plugins_disabled"

        # Parser plugin extracts LogEntry cleanly without regex
        ev = run_parser_plugins(pm, :http, "2026-12-27 WAF_BLOCK rule=942100 src=203.0.113.100 action=drop")
        @test ev isa LogEntry && ev.ip == "203.0.113.100" && ev.status == Int16(403)
        @test run_parser_plugins(pm, :http, "normal unrelated text") === nothing

        # Enricher plugin matches CIDR and returns boost + force_ban + tag
        er = run_enricher_plugins(pm, :http, "203.0.113.220", true)
        @test er.score_boost >= 0.25f0 && er.force_ban && "bad-asn-hit" in er.tags
        @test run_enricher_plugins(pm, :http, "198.51.100.1", false).score_boost == 0.0f0

        # Actuator plugin fires webhook synchronously in test
        dec = Decision(:ssh, "203.0.113.221", time(), 0.99f0, NaN32, 0.99f0, 0.90f0, :ban, "test", ntuple(_ -> 0.0f0, NUM_FEATURES))
        run_actuator_plugins(pm, :ban, dec; sync=true)
        @test length(posted) == 1 && occursin("203.0.113.221", posted[1])

        # Disable plugin -> parser stops firing
        ok_dis, _ = set_plugin_enabled!(pm, "custom-waf", false)
        @test ok_dis
        @test run_parser_plugins(pm, :http, "2026-12-27 WAF_BLOCK src=203.0.113.101") === nothing

        # Allow Julia plugins with WRONG SHA-256 -> still blocked!
        cfg_bad_sha = PluginsConfig(true, dir, true, Dict("jl-demo" => repeat("a", 64)), 2.0)
        pm_bad = PluginManager(cfg_bad_sha)
        load_plugins!(pm_bad)
        jl_bad = only(filter(p -> p["name"] == "jl-demo", list_plugins(pm_bad)))
        @test jl_bad["status"] == "blocked_untrusted" && jl_bad["error"] == "sha256_mismatch"

        # Allow Julia plugins with EXACT SHA-256 -> loaded & executed!
        cfg_ok_sha = PluginsConfig(true, dir, true, Dict("jl-demo" => jl_sha), 2.0)
        pm_ok = PluginManager(cfg_ok_sha)
        load_plugins!(pm_ok)
        jl_ok = only(filter(p -> p["name"] == "jl-demo", list_plugins(pm_ok)))
        @test jl_ok["status"] == "loaded"
        er_jl = run_enricher_plugins(pm_ok, :http, "198.51.100.77", true)
        @test isapprox(er_jl.score_boost, 0.30f0; atol=1e-4) && "jl-verified" in er_jl.tags
    end
end
