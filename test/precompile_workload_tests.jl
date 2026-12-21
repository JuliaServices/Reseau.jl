using Test
using Reseau

@testset "Precompile workloads" begin
    @test !Reseau._pc_trim_build()
    withenv("RESEAU_PRECOMPILE_ONLY" => nothing) do
        @test Reseau._pc_workloads(false) === nothing
        @test isempty(Reseau._pc_workloads(true))
        poller = Reseau.IOPoll.POLLER[]
        @test Reseau._pc_run_precompile_workloads!(Reseau._pc_workloads(true)) === nothing
        @test Reseau.IOPoll.POLLER[] === poller
    end
    withenv("RESEAU_PRECOMPILE_ONLY" => " tcp, udp ") do
        @test Reseau._pc_workloads(true) == Reseau._pc_workloads(false) == ["tcp", "udp"]
    end
    withenv("RESEAU_PRECOMPILE_ONLY" => "none") do
        @test isempty(Reseau._pc_workloads(false))
    end
    # Precompilation only warns when a workload fails, so run them strictly here.
    @test Reseau._pc_run_selected_workloads!() === nothing
end
