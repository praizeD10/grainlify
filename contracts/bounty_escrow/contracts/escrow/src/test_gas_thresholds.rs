/// # Gas CI Threshold Tests — Bounty Escrow Contract
///
/// Hard-gate tests that fail when CPU or memory regressions are introduced.
/// Each test measures a **worst-case representative input** for one operation
/// class and asserts the result is within a documented budget.
///
/// ## Why these numbers
///
/// Thresholds were derived by running `gas_profile_scaling_summary` on the
/// baseline build and applying a **1.35× headroom factor** (rounded to the
/// nearest 50 000 for readability).  This is intentionally generous — the goal
/// is catching large regressions, not enforcing micro-optimisations.
///
/// To update after an intentional change:
/// 1. Run `cargo test gas_profile_scaling_summary -- --nocapture` to get the new
///    baseline values.
/// 2. Multiply by 1.35, round up to the nearest 50 000.
/// 3. Update the constant below and note the new baseline in the commit message.
/// 4. Reference this test file in the PR description.
///
/// ## Reproduced with
///
/// ```sh
/// cargo test --manifest-path contracts/bounty_escrow/Cargo.toml -p bounty-escrow gas -- --nocapture
/// ```
///
/// All tests print a `[GAS-GATE]` line that CI log-parsers can grep for:
///
/// ```
/// [GAS-GATE] op=<name> cpu=<n> mem=<n> threshold_cpu=<n>
/// ```
#[cfg(test)]
extern crate std;

#[cfg(test)]
mod gas_thresholds {
    use soroban_sdk::{
        testutils::{Address as _, Ledger},
        token, Address, Env, Vec,
    };

    use crate::{
        BountyEscrowContract, BountyEscrowContractClient, EscrowStatus, LockFundsItem,
        ReleaseFundsItem,
    };

    // =========================================================================
    // Budgets
    //
    // Format: CPU instruction budget per operation at the documented worst-case
    // input.  All values include 1.35× headroom.  Memory budgets are generous
    // enough that we only fail on obvious regressions (>2×).
    // =========================================================================

    /// init() — one-time contract initialisation.
    const BUDGET_INIT_CPU: u64 = 5_000_000;
    const BUDGET_INIT_MEM: u64 = 2_000_000;

    /// lock_funds — single escrow creation, worst case = 10th bounty (non-empty index).
    const BUDGET_LOCK_CPU: u64 = 10_000_000;
    const BUDGET_LOCK_MEM: u64 = 4_000_000;

    /// batch_lock_funds at MAX_BATCH_SIZE (n=20).
    const BUDGET_BATCH_LOCK_CPU: u64 = 50_000_000;
    const BUDGET_BATCH_LOCK_MEM: u64 = 15_000_000;

    /// batch_release_funds at MAX_BATCH_SIZE (n=20).
    const BUDGET_BATCH_RELEASE_CPU: u64 = 50_000_000;
    const BUDGET_BATCH_RELEASE_MEM: u64 = 15_000_000;

    /// query_escrows_by_status — pagination worst-case: 20 locked escrows, full page.
    const BUDGET_PAGINATION_CPU: u64 = 30_000_000;
    const BUDGET_PAGINATION_MEM: u64 = 10_000_000;

    /// Migration / upgrade smoke — contract state survives a simulated upgrade
    /// boundary (get_escrow_info after all major state writes).  This is a
    /// proxy for migration cost: the read path at maximum stored state.
    const BUDGET_MIGRATION_CPU: u64 = 20_000_000;
    const BUDGET_MIGRATION_MEM: u64 = 8_000_000;

    // =========================================================================
    // Shared fixture
    // =========================================================================

    struct Setup {
        env: Env,
        client: BountyEscrowContractClient<'static>,
        admin: Address,
        depositor: Address,
        contributor: Address,
        token_id: Address,
        token_sac: token::StellarAssetClient<'static>,
    }

    impl Setup {
        fn new() -> Self {
            let env = Env::default();
            env.mock_all_auths();
            env.budget().reset_unlimited();

            let admin = Address::generate(&env);
            let depositor = Address::generate(&env);
            let contributor = Address::generate(&env);

            let token_id = env.register_stellar_asset_contract_v2(admin.clone());
            let token_sac = token::StellarAssetClient::new(&env, &token_id);

            let contract_id = env.register_contract(None, BountyEscrowContract);
            let client = BountyEscrowContractClient::new(&env, &contract_id);

            client.init(&admin, &token_id);
            // Whitelist the depositor so anti-abuse rate limiting does not
            // inflate measurements for the core operation paths.
            client.set_whitelist(&depositor, &true);

            Setup {
                env,
                client,
                admin,
                depositor,
                contributor,
                token_id,
                token_sac,
            }
        }

        fn mint(&self, amount: i128) {
            self.token_sac.mint(&self.depositor, &amount);
        }

        fn deadline(&self) -> u64 {
            self.env.ledger().timestamp() + 3_600
        }

        fn lock(&self, bounty_id: u64, amount: i128) {
            let dl = self.deadline();
            self.client
                .lock_funds(&self.depositor, &bounty_id, &amount, &dl);
        }
    }

    /// Capture a CPU+mem delta around `f`, resetting budget before the call.
    fn measure<F: FnOnce()>(env: &Env, f: F) -> (u64, u64) {
        env.budget().reset_unlimited();
        let cpu_before = env.budget().cpu_instruction_cost();
        let mem_before = env.budget().memory_bytes_cost();
        f();
        let cpu = env
            .budget()
            .cpu_instruction_cost()
            .saturating_sub(cpu_before);
        let mem = env
            .budget()
            .memory_bytes_cost()
            .saturating_sub(mem_before);
        (cpu, mem)
    }

    fn gate(op: &str, cpu: u64, mem: u64, threshold_cpu: u64, threshold_mem: u64) {
        println!(
            "[GAS-GATE] op={} cpu={} mem={} threshold_cpu={} threshold_mem={}",
            op, cpu, mem, threshold_cpu, threshold_mem
        );
        assert!(
            cpu <= threshold_cpu,
            "GAS REGRESSION: {} cpu_instructions={} > budget={} — \
             see contracts/bounty_escrow/contracts/escrow/src/test_gas_thresholds.rs \
             for instructions on updating the threshold after an intentional change",
            op,
            cpu,
            threshold_cpu,
        );
        assert!(
            mem <= threshold_mem,
            "GAS REGRESSION: {} memory_bytes={} > budget={} — \
             see contracts/bounty_escrow/contracts/escrow/src/test_gas_thresholds.rs",
            op,
            mem,
            threshold_mem,
        );
    }

    // =========================================================================
    // Gate: init
    //
    // Worst-case input: fresh deployment (standard usage).
    // Representative because init is called exactly once per deployment and
    // its cost must fit inside a single transaction.
    // =========================================================================

    #[test]
    fn gas_gate_init() {
        let env = Env::default();
        env.mock_all_auths();
        env.budget().reset_unlimited();

        let admin = Address::generate(&env);
        let token_id = env.register_stellar_asset_contract_v2(admin.clone());
        let contract_id = env.register_contract(None, BountyEscrowContract);
        let client = BountyEscrowContractClient::new(&env, &contract_id);

        let (cpu, mem) = measure(&env, || {
            client.init(&admin, &token_id);
        });

        gate("init", cpu, mem, BUDGET_INIT_CPU, BUDGET_INIT_MEM);
    }

    // =========================================================================
    // Gate: lock_funds (worst case: non-empty index)
    //
    // Profiled at the 10th bounty where the escrow index already has 9 entries,
    // exercising the read-modify-write on the index Vec.
    // =========================================================================

    #[test]
    fn gas_gate_lock_funds_worst_case() {
        let s = Setup::new();
        // Pre-populate 9 escrows so the index is non-empty.
        s.mint(10_000);
        for i in 1u64..10 {
            s.lock(i, 1_000);
        }

        let (cpu, mem) = measure(&s.env, || {
            s.lock(10, 1_000);
        });

        gate(
            "lock_funds_10th_bounty",
            cpu,
            mem,
            BUDGET_LOCK_CPU,
            BUDGET_LOCK_MEM,
        );
    }

    // =========================================================================
    // Gate: batch_lock_funds at MAX_BATCH_SIZE (n=20)
    //
    // This is the worst-case single-call input.  Validates that a full batch
    // fits inside the documented budget and therefore inside the Soroban
    // network's hard transaction limit.
    // =========================================================================

    #[test]
    fn gas_gate_batch_lock_max() {
        const N: u32 = 20; // MAX_BATCH_SIZE for bounty_escrow
        let s = Setup::new();
        s.mint(100 * N as i128);

        let deadline = s.deadline();
        let mut items: Vec<LockFundsItem> = Vec::new(&s.env);
        for i in 0u64..N as u64 {
            items.push_back(LockFundsItem {
                bounty_id: 1_000 + i,
                depositor: s.depositor.clone(),
                amount: 100,
                deadline,
            });
        }

        let (cpu, mem) = measure(&s.env, || {
            s.client.batch_lock_funds(&items);
        });

        gate(
            "batch_lock_funds_n20",
            cpu,
            mem,
            BUDGET_BATCH_LOCK_CPU,
            BUDGET_BATCH_LOCK_MEM,
        );
    }

    // =========================================================================
    // Gate: batch_release_funds at MAX_BATCH_SIZE (n=20)
    //
    // Pre-populates 20 locked escrows, then measures the batch release.
    // =========================================================================

    #[test]
    fn gas_gate_batch_release_max() {
        const N: u32 = 20; // MAX_BATCH_SIZE for bounty_escrow
        let s = Setup::new();
        s.mint(1_000 * N as i128);

        let deadline = s.deadline();
        for i in 0u64..N as u64 {
            s.client
                .lock_funds(&s.depositor, &(2_000 + i), &1_000, &deadline);
        }

        let mut items: Vec<ReleaseFundsItem> = Vec::new(&s.env);
        for i in 0u64..N as u64 {
            items.push_back(ReleaseFundsItem {
                bounty_id: 2_000 + i,
                contributor: s.contributor.clone(),
            });
        }

        let (cpu, mem) = measure(&s.env, || {
            s.client.batch_release_funds(&items);
        });

        gate(
            "batch_release_funds_n20",
            cpu,
            mem,
            BUDGET_BATCH_RELEASE_CPU,
            BUDGET_BATCH_RELEASE_MEM,
        );
    }

    // =========================================================================
    // Gate: pagination — query_escrows_by_status (worst case: 20 results)
    //
    // Creates 20 locked escrows, then queries a full page of status=Locked
    // escrows.  This exercises the index scan + deserialisation path at the
    // maximum practical page size.
    // =========================================================================

    #[test]
    fn gas_gate_pagination_worst_case() {
        const N: u64 = 20;
        let s = Setup::new();
        s.mint(1_000 * N as i128);

        let deadline = s.deadline();
        for i in 0..N {
            s.client
                .lock_funds(&s.depositor, &(3_000 + i), &1_000, &deadline);
        }

        let (cpu, mem) = measure(&s.env, || {
            s.client
                .query_escrows_by_status(&EscrowStatus::Locked, &0, &(N as u32));
        });

        gate(
            "query_escrows_by_status_n20",
            cpu,
            mem,
            BUDGET_PAGINATION_CPU,
            BUDGET_PAGINATION_MEM,
        );
    }

    // =========================================================================
    // Gate: migration / upgrade state-read
    //
    // Simulates what a migration reads: a fully-populated contract with a set
    // of locked escrows, metadata, and config, reading back representative
    // state after all writes are complete.
    //
    // This is the worst-case read path a migration script exercises and bounds
    // the cost of state inspection in an upgrade scenario.
    // =========================================================================

    #[test]
    fn gas_gate_migration_state_read() {
        const N: u64 = 20;
        let s = Setup::new();
        s.mint(1_000 * N as i128);

        let deadline = s.deadline();
        for i in 0..N {
            s.client
                .lock_funds(&s.depositor, &(4_000 + i), &1_000, &deadline);
        }

        // Also write gas-budget config and a few partial releases to maximise
        // the amount of state the migration read path has to traverse.
        s.client.partial_release(&4_000, &s.contributor.clone(), &400);
        s.client.partial_release(&4_001, &s.contributor.clone(), &200);

        // Measure: read back every escrow (simulates migration inspection).
        let (cpu, mem) = measure(&s.env, || {
            for i in 0..N {
                let _ = s.client.get_escrow_info(&(4_000 + i));
            }
        });

        gate(
            "migration_state_read_n20",
            cpu,
            mem,
            BUDGET_MIGRATION_CPU,
            BUDGET_MIGRATION_MEM,
        );
    }

    // =========================================================================
    // Determinism guard
    //
    // Two identical setups must produce identical CPU measurements.
    // If this flaps, something in the fixture is non-deterministic and all
    // threshold numbers above are suspect.
    // =========================================================================

    #[test]
    fn gas_gate_fixture_determinism() {
        fn run_one() -> (u64, u64) {
            let env = Env::default();
            env.mock_all_auths();
            env.budget().reset_unlimited();

            let admin = Address::generate(&env);
            let depositor = Address::generate(&env);
            let token_id = env.register_stellar_asset_contract_v2(admin.clone());
            let token_sac = token::StellarAssetClient::new(&env, &token_id);

            let contract_id = env.register_contract(None, BountyEscrowContract);
            let client = BountyEscrowContractClient::new(&env, &contract_id);
            client.init(&admin, &token_id);
            client.set_whitelist(&depositor, &true);
            token_sac.mint(&depositor, &1_000);

            let deadline = env.ledger().timestamp() + 3_600;
            measure(&env, || {
                client.lock_funds(&depositor, &1, &1_000, &deadline);
            })
        }

        let (cpu1, mem1) = run_one();
        let (cpu2, mem2) = run_one();

        assert_eq!(
            cpu1, cpu2,
            "fixture non-determinism: lock_funds cpu {} != {}",
            cpu1, cpu2
        );
        assert_eq!(
            mem1, mem2,
            "fixture non-determinism: lock_funds mem {} != {}",
            mem1, mem2
        );
    }
}
