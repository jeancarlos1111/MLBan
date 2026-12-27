using Test
using JSON3
using MLBan
using MLBan.Config
using MLBan.Storage
using MLBan.Audit
using MLBan.RestAPI
const DBInterface = MLBan.Storage.DBInterface

@testset "Enterprise Mode: Tamper-Evident Audit Chain & RBAC" begin
    @testset "SHA-256 & HMAC Hash Chain + Tamper Detection" begin
        for hmac_sec in ("", "enterprise-hmac-key-2026")
            st = open_store(":memory:")
            ent = EnterpriseConfig(true, true, hmac_sec, 365, true, 120, APIKeyConfig[])
            al = AuditLogger(st, ent)

            id1 = record_audit!(al, "alice", :admin, "tenant_create", "tenants", "acme", "ok"; tenant_id="acme", now_ts=1_765_000_001.123456)
            id2 = record_audit!(al, "bob", :operator, "ban", "bans", "203.0.113.5", "ok"; tenant_id="acme", source_ip="10.0.0.2", details=Dict("service" => "ssh"), now_ts=1_765_000_002.654321)
            id3 = record_audit!(al, "carol", :operator, "unban", "bans", "203.0.113.5", "ok"; tenant_id="acme", now_ts=1_765_000_003.0)
            @test id1 == 1 && id2 == 2 && id3 == 3

            v_ok = verify_audit_chain(al)
            @test v_ok["ok"] == true && v_ok["checked"] == 3
            @test v_ok["hmac_enabled"] == !isempty(hmac_sec)

            # Export formats (JSONL, CSV, CEF)
            ct_j, exp_j = export_audit_entries(al; format=:jsonl)
            @test occursin("ndjson", ct_j) && length(split(strip(exp_j), '\n')) == 3
            ct_c, exp_c = export_audit_entries(al; format=:csv)
            @test occursin("text/csv", ct_c) && startswith(exp_c, "id,timestamp,tenant_id")
            ct_f, exp_f = export_audit_entries(al; format=:cef)
            @test occursin("text/plain", ct_f) && occursin("CEF:0|MLBan|MLBan|1.0.0|", exp_f)

            # Direct SQLite tampering MUST break hash chain at exact row id=2
            DBInterface.execute(st.db, "UPDATE audit_log SET target = '1.2.3.4' WHERE id = 2")
            v_bad = verify_audit_chain(al)
            @test v_bad["ok"] == false && v_bad["first_broken_id"] == 2
            @test v_bad["reason"] == "entry_hash_mismatch"

            close_store!(st)
        end
    end

    @testset "Full RBAC Authorization Matrix (viewer/operator/auditor/admin)" begin
        keys = APIKeyConfig[
            APIKeyConfig("v", "viewer-user"; token="tok-view", role=:viewer, tenant_id="*"),
            APIKeyConfig("o", "operator-user"; token="tok-op", role=:operator, tenant_id="*"),
            APIKeyConfig("au", "auditor-user"; token="tok-aud", role=:auditor, tenant_id="*"),
            APIKeyConfig("ad", "admin-user"; token="tok-adm", role=:admin, tenant_id="*"),
        ]
        ent = EnterpriseConfig(true, true, "", 365, true, 500, keys)
        ui = default_webui_config(; enabled=true)
        st = open_store(":memory:")
        al = AuditLogger(st, ent)
        router = RestRouter(
            ent, ui, al;
            overview_fn = _ -> Dict{String,Any}("ok" => true),
            ban_fn = (_, _) -> Dict{String,Any}("ok" => true),
            tenants_list_fn = _ -> Dict{String,Any}[],
            tenant_create_fn = _ -> Dict{String,Any}("ok" => true),
            plugins_reload_fn = () -> Dict{String,Any}("ok" => true),
        )

        code(st_line) = parse(Int, first(split(st_line)))

        # Anonymous (no key) -> 401 everywhere except openapi.json
        @test code(handle_rest_request!(router, "GET", "/api/v1/openapi.json", Dict{String,String}(), Dict{String,String}(), "", "127.0.0.1")[1]) == 200
        @test code(handle_rest_request!(router, "GET", "/api/v1/overview", Dict{String,String}(), Dict{String,String}(), "", "127.0.0.1")[1]) == 401

        h_view = Dict("authorization" => "Bearer tok-view")
        h_op   = Dict("authorization" => "Bearer tok-op")
        h_aud  = Dict("authorization" => "Bearer tok-aud")
        h_adm  = Dict("authorization" => "Bearer tok-adm")

        # viewer: read OK, ban 403, audit 403, tenant create 403
        @test code(handle_rest_request!(router, "GET", "/api/v1/overview", Dict{String,String}(), h_view, "", "127.0.0.1")[1]) == 200
        @test code(handle_rest_request!(router, "POST", "/api/v1/bans", Dict{String,String}(), h_view, """{"ip":"203.0.113.1","service":"ssh"}""", "127.0.0.1")[1]) == 403
        @test code(handle_rest_request!(router, "GET", "/api/v1/audit", Dict{String,String}(), h_view, "", "127.0.0.1")[1]) == 403
        @test code(handle_rest_request!(router, "POST", "/api/v1/tenants", Dict{String,String}(), h_view, """{"id":"x"}""", "127.0.0.1")[1]) == 403

        # operator: read OK, ban 201, audit 403, tenant create 403
        @test code(handle_rest_request!(router, "GET", "/api/v1/overview", Dict{String,String}(), h_op, "", "127.0.0.1")[1]) == 200
        @test code(handle_rest_request!(router, "POST", "/api/v1/bans", Dict{String,String}(), h_op, """{"ip":"203.0.113.1","service":"ssh"}""", "127.0.0.1")[1]) == 201
        @test code(handle_rest_request!(router, "GET", "/api/v1/audit", Dict{String,String}(), h_op, "", "127.0.0.1")[1]) == 403
        @test code(handle_rest_request!(router, "POST", "/api/v1/tenants", Dict{String,String}(), h_op, """{"id":"x"}""", "127.0.0.1")[1]) == 403

        # auditor: read OK, audit/verify/export 200, ban 403, plugins reload 403
        @test code(handle_rest_request!(router, "GET", "/api/v1/audit", Dict{String,String}(), h_aud, "", "127.0.0.1")[1]) == 200
        @test code(handle_rest_request!(router, "GET", "/api/v1/audit/verify", Dict{String,String}(), h_aud, "", "127.0.0.1")[1]) == 200
        @test code(handle_rest_request!(router, "GET", "/api/v1/audit/export", Dict("format" => "cef"), h_aud, "", "127.0.0.1")[1]) == 200
        @test code(handle_rest_request!(router, "POST", "/api/v1/bans", Dict{String,String}(), h_aud, """{"ip":"203.0.113.1","service":"ssh"}""", "127.0.0.1")[1]) == 403
        @test code(handle_rest_request!(router, "POST", "/api/v1/plugins/reload", Dict{String,String}(), h_aud, "", "127.0.0.1")[1]) == 403

        # admin: everything 200/201
        @test code(handle_rest_request!(router, "POST", "/api/v1/tenants", Dict{String,String}(), h_adm, """{"id":"corp"}""", "127.0.0.1")[1]) == 201
        @test code(handle_rest_request!(router, "POST", "/api/v1/plugins/reload", Dict{String,String}(), h_adm, "", "127.0.0.1")[1]) == 200
        @test code(handle_rest_request!(router, "GET", "/api/v1/audit/verify", Dict{String,String}(), h_adm, "", "127.0.0.1")[1]) == 200

        close_store!(st)
    end
end
