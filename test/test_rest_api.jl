using Test
using Downloads
using JSON3
using MLBan
using MLBan.Config
using MLBan.Storage
using MLBan.Audit
using MLBan.Daemon
using MLBan.RestAPI

function _rest_http(method::String, url::String; headers::Vector{Pair{String,String}}=Pair{String,String}[], body::String="")
    out = IOBuffer()
    inp = isempty(body) ? nothing : IOBuffer(body)
    resp = Downloads.request(url; method=method, headers=headers, input=inp, output=out, timeout=5.0, throw=false)
    return (resp isa Downloads.Response ? resp.status : 0, String(take!(out)))
end

@testset "Full REST API v1, OpenAPI 3.1, Analytics & Rate Limiter" begin
    base_ssh = default_service_config(:ssh; enabled=true)
    sc = ServiceConfig(:ssh, true, String[], String[], String[], :syslog_ssh, 100, true, base_ssh.windows, base_ssh.ml, base_ssh.actuator)
    adm_key = APIKeyConfig("adm", "api-admin"; token="rest-admin-tok", role=:admin, tenant_id="*")
    ent = EnterpriseConfig(true, true, "", 365, true, 100, [adm_key])
    ui = WebUIConfig(true, "127.0.0.1", 0, "", true, "")
    cfg = MLBanConfig(
        Dict(:ssh => sc),
        DaemonConfig("/tmp/mlban_rest_test.sock", ":memory:", "/tmp/mlban_rest_models", 30.0),
        default_metrics_config(; enabled=false),
        default_geoip_config(),
        default_intel_policy(),
        default_alerts_config(),
        default_cluster_config(),
        ui,
        Dict{String,TenantConfig}(),
        ent,
        default_plugins_config(; enabled=false),
    )
    d = MLBanDaemon(cfg)
    start_webui_server!(d.webui)
    base = "http://127.0.0.1:$(d.webui.bound_port)"
    hdr = ["Authorization" => "Bearer rest-admin-tok", "Content-Type" => "application/json"]

    try
        # OpenAPI 3.1 spec (public)
        st_oa, oa_s = _rest_http("GET", "$(base)/api/v1/openapi.json")
        @test st_oa == 200
        oa = JSON3.read(oa_s, Dict{String,Any})
        @test oa["openapi"] == "3.1.0"
        @test haskey(oa["paths"], "/api/v1/bans") && haskey(oa["paths"], "/api/v1/audit/verify")

        # Dashboard HTML v1.0.0 contains all 4 SVG charts
        st_h, html = _rest_http("GET", "$(base)/")
        @test st_h == 200 && occursin("MLBan v1.0.0", html)
        for id in ("ts-chart", "member-donut", "geo-chart", "score-hist")
            @test occursin(id, html)
        end

        # Bans CRUD + Pagination
        for i in 1:3
            st_b, _ = _rest_http("POST", "$(base)/api/v1/bans"; headers=hdr, body="""{"ip":"203.0.113.$(10+i)","service":"ssh"}""")
            @test st_b == 201
        end
        st_bl, bl_s = _rest_http("GET", "$(base)/api/v1/bans?service=ssh"; headers=hdr)
        @test st_bl == 200 && length(JSON3.read(bl_s, Dict{String,Any})["bans"]) == 3

        st_pg, pg_s = _rest_http("GET", "$(base)/api/v1/decisions?limit=2&offset=0"; headers=hdr)
        pg = JSON3.read(pg_s, Dict{String,Any})
        @test st_pg == 200 && pg["total"] == 3 && length(pg["decisions"]) == 2

        st_del, _ = _rest_http("DELETE", "$(base)/api/v1/bans/203.0.113.11?service=ssh"; headers=hdr)
        @test st_del == 200

        # Analytics endpoint (for 4 SVG charts)
        st_an, an_s = _rest_http("GET", "$(base)/api/v1/analytics?window=86400"; headers=hdr)
        an = JSON3.read(an_s, Dict{String,Any})
        @test st_an == 200 && an["ok"] == true
        @test haskey(an, "summary") && haskey(an, "score_histogram") && haskey(an, "timeseries")
        @test length(an["score_histogram"]) == 6

        # Whitelist CRUD
        st_w1, w1_s = _rest_http("POST", "$(base)/api/v1/whitelists"; headers=hdr, body="""{"tenant":"default","cidr":"198.51.100.0/24","comment":"corp"}""")
        @test st_w1 == 201
        wid = JSON3.read(w1_s, Dict{String,Any})["id"]
        @test _rest_http("DELETE", "$(base)/api/v1/whitelists/$(wid)"; headers=hdr)[1] == 200

        # Tenants CRUD (cannot delete default)
        @test _rest_http("POST", "$(base)/api/v1/tenants"; headers=hdr, body="""{"id":"tenant1","display_name":"Tenant One"}""")[1] == 201
        @test _rest_http("DELETE", "$(base)/api/v1/tenants/default"; headers=hdr)[1] == 400
        @test _rest_http("DELETE", "$(base)/api/v1/tenants/tenant1"; headers=hdr)[1] == 200

        # Audit verify reflects all prior mutations cleanly
        st_av, av_s = _rest_http("GET", "$(base)/api/v1/audit/verify"; headers=hdr)
        av = JSON3.read(av_s, Dict{String,Any})
        @test st_av == 200 && av["ok"] == true && av["checked"] >= 6

        # Rate limiter -> 429 Too Many Requests when limit is exceeded
        rl_ent = EnterpriseConfig(true, false, "", 365, true, 2, [adm_key])
        rl_al = AuditLogger(d.storage, rl_ent)
        rl_router = RestRouter(rl_ent, ui, rl_al; overview_fn = _ -> Dict{String,Any}("ok" => true))
        hdict = Dict("authorization" => "Bearer rest-admin-tok")
        @test startswith(handle_rest_request!(rl_router, "GET", "/api/v1/overview", Dict{String,String}(), hdict, "", "127.0.0.1")[1], "200")
        @test startswith(handle_rest_request!(rl_router, "GET", "/api/v1/overview", Dict{String,String}(), hdict, "", "127.0.0.1")[1], "200")
        @test startswith(handle_rest_request!(rl_router, "GET", "/api/v1/overview", Dict{String,String}(), hdict, "", "127.0.0.1")[1], "429")
    finally
        stop_webui_server!(d.webui)
        Storage.close_store!(d.storage)
    end
end
