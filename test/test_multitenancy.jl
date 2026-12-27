using Test
using JSON3
using MLBan
using MLBan.Types
using MLBan.Config
using MLBan.Storage
using MLBan.Actuator
using MLBan.RestAPI
using MLBan.Daemon

@testset "Multi-Tenancy Isolation (Pipelines, SQLite, Whitelists & API Scope)" begin
    base_ssh = default_service_config(:ssh; enabled=true)
    def_sc = ServiceConfig(:ssh, true, String[], String[], String[], :syslog_ssh, 100, true, base_ssh.windows, base_ssh.ml, base_ssh.actuator)

    act_a = ActuatorConfig(:dry_run, "mlban-acme-ssh", 20, 0.98f0, 300.0, 3600.0, [CIDRRange("127.0.0.1/8")], 3600.0)
    sc_a = ServiceConfig(:ssh, true, String[], String[], String[], :syslog_ssh, 100, true, base_ssh.windows, base_ssh.ml, act_a)
    t_a = TenantConfig("acme", "Acme Corp", true, 20, [CIDRRange("127.0.0.1/8")], Dict(:ssh => sc_a))

    act_b = ActuatorConfig(:dry_run, "mlban-beta-ssh", 20, 0.98f0, 300.0, 3600.0, [CIDRRange("127.0.0.1/8")], 3600.0)
    sc_b = ServiceConfig(:ssh, true, String[], String[], String[], :syslog_ssh, 100, true, base_ssh.windows, base_ssh.ml, act_b)
    t_b = TenantConfig("beta", "Beta Ltd", true, 20, [CIDRRange("127.0.0.1/8")], Dict(:ssh => sc_b))

    api_keys = APIKeyConfig[
        APIKeyConfig("k-acme", "acme-op"; token="tok-acme-secret", role=:operator, tenant_id="acme"),
        APIKeyConfig("k-admin", "super-admin"; token="tok-admin-secret", role=:admin, tenant_id="*"),
    ]
    ent_cfg = EnterpriseConfig(true, true, "", 365, true, 200, api_keys)
    ui_cfg = WebUIConfig(true, "127.0.0.1", 0, "", true, "")

    cfg = MLBanConfig(
        Dict(:ssh => def_sc),
        DaemonConfig("/tmp/mlban_mt_test.sock", ":memory:", "/tmp/mlban_mt_models", 30.0),
        default_metrics_config(; enabled=false),
        default_geoip_config(),
        default_intel_policy(),
        default_alerts_config(),
        default_cluster_config(),
        ui_cfg,
        Dict("acme" => t_a, "beta" => t_b),
        ent_cfg,
        default_plugins_config(),
    )
    d = MLBanDaemon(cfg)

    try
        @test haskey(d.tenant_pipelines, ("default", :ssh))
        @test haskey(d.tenant_pipelines, ("acme", :ssh))
        @test haskey(d.tenant_pipelines, ("beta", :ssh))

        # Ban IP in tenant acme only
        r_ban = handle_control_command!(d, Dict{String,Any}("cmd" => "ban", "service" => "ssh", "ip" => "203.0.113.10", "tenant" => "acme"))
        @test r_ban["ok"] == true && r_ban["tenant_id"] == "acme"
        @test is_currently_banned(d.tenant_pipelines[("acme", :ssh)].actuator, "203.0.113.10")
        @test !is_currently_banned(d.tenant_pipelines[("beta", :ssh)].actuator, "203.0.113.10")
        @test !is_currently_banned(d.tenant_pipelines[("default", :ssh)].actuator, "203.0.113.10")

        # SQLite queries isolate by tenant_id
        @test length(fetch_recent_decisions(d.storage; tenant_id="acme")) == 1
        @test length(fetch_recent_decisions(d.storage; tenant_id="beta")) == 0
        @test feedback_counts(d.storage; tenant_id="acme").tp == 1
        @test feedback_counts(d.storage; tenant_id="beta").tp == 0

        # Scoped API key for acme can read/ban acme, gets 403 on beta
        hdr_acme = Dict("authorization" => "Bearer tok-acme-secret")
        st_ok, _, b_ok, _ = handle_rest_request!(d.rest, "GET", "/api/v1/decisions", Dict("tenant" => "acme"), hdr_acme, "", "127.0.0.1")
        @test startswith(st_ok, "200")
        @test length(JSON3.read(b_ok, Dict{String,Any})["decisions"]) == 1

        st_forb, _, _, _ = handle_rest_request!(d.rest, "GET", "/api/v1/decisions", Dict("tenant" => "beta"), hdr_acme, "", "127.0.0.1")
        @test startswith(st_forb, "403")

        st_ban_forb, _, _, _ = handle_rest_request!(d.rest, "POST", "/api/v1/bans", Dict{String,String}(), hdr_acme, """{"ip":"203.0.113.11","service":"ssh","tenant":"beta"}""", "127.0.0.1")
        @test startswith(st_ban_forb, "403")

        # Dynamic whitelist added to acme does NOT whitelist on beta
        st_wl, _, wl_b, _ = handle_rest_request!(d.rest, "POST", "/api/v1/whitelists", Dict{String,String}(), hdr_acme, """{"tenant":"acme","cidr":"198.51.100.42/32","comment":"acme-office"}""", "127.0.0.1")
        @test startswith(st_wl, "201")
        @test is_whitelisted(d.tenant_pipelines[("acme", :ssh)].actuator, "198.51.100.42")
        @test !is_whitelisted(d.tenant_pipelines[("beta", :ssh)].actuator, "198.51.100.42")

        # Unban in acme does not affect beta
        r_ub = handle_control_command!(d, Dict{String,Any}("cmd" => "unban", "service" => "ssh", "ip" => "203.0.113.10", "tenant" => "acme"))
        @test r_ub["ok"] == true
        @test !is_currently_banned(d.tenant_pipelines[("acme", :ssh)].actuator, "203.0.113.10")
        @test ip_actuator_state(d.tenant_pipelines[("acme", :ssh)].actuator, "203.0.113.10")["immune"] == true
        @test ip_actuator_state(d.tenant_pipelines[("beta", :ssh)].actuator, "203.0.113.10")["immune"] == false

        # Admin can list all 3 tenants
        hdr_adm = Dict("authorization" => "Bearer tok-admin-secret")
        st_t, _, tb, _ = handle_rest_request!(d.rest, "GET", "/api/v1/tenants", Dict{String,String}(), hdr_adm, "", "127.0.0.1")
        @test startswith(st_t, "200")
        tids = Set(t["id"] for t in JSON3.read(tb, Dict{String,Any})["tenants"])
        @test "default" in tids && "acme" in tids && "beta" in tids
    finally
        Storage.close_store!(d.storage)
    end
end
