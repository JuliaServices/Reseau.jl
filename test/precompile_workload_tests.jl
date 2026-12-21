using Test
using Reseau

@testset "Precompile workloads" begin
    @test Reseau._pc_trim_build() === false
    withenv("RESEAU_PRECOMPILE_ONLY" => nothing) do
        @test Reseau._pc_workload_enabled("tcp"; trim_build = false) === true
        @test Reseau._pc_workload_enabled("tcp"; trim_build = true) === false
    end
    withenv("RESEAU_PRECOMPILE_ONLY" => "tcp") do
        @test Reseau._pc_workload_enabled("tcp"; trim_build = true) === true
        @test Reseau._pc_workload_enabled("udp"; trim_build = true) === false
    end
    withenv("RESEAU_PRECOMPILE_ONLY" => "none") do
        @test Reseau._pc_workload_enabled("tcp"; trim_build = false) === false
    end
    # Precompilation only warns when a workload fails, so run them strictly here.
    @test Reseau._pc_run_selected_workloads!() === nothing
end
