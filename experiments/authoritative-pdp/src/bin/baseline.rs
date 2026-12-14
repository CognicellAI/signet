//! Current built-in policy, compiled once and evaluated with Signet's VM limits.
use regorus::{
    Engine, Rc, Value, languages::rego::compiler::Compiler, rvm::RegoVM,
    utils::limits::ExecutionTimerConfig,
};
use signet_pdp_prototype::{benchmark, purchase};
use std::{num::NonZeroU32, time::Duration};

fn main() {
    const ENTRY: &str = "data.signet.policy.decision";
    let mut engine = Engine::new();
    engine.set_strict_builtin_errors(true);
    engine.set_gather_prints(true);
    engine
        .add_policy(
            "wallet.rego".into(),
            r#"package signet.policy
default decision := {"verdict": "allow"}
decision := {"verdict": "step_up"} if input.grant.step_up
decision := {"verdict": "step_up"} if input.action.dynamic_step_up
"#
            .into(),
        )
        .unwrap();
    let compiled = engine.compile_with_entrypoint(&Rc::from(ENTRY)).unwrap();
    let program = Compiler::compile_from_policy(&compiled, &[ENTRY]).unwrap();
    let evaluate = |input: &serde_json::Value| {
        let mut input = input.clone();
        input["grant"] = serde_json::json!({"step_up":false});
        input["action"] = serde_json::json!({"dynamic_step_up":input["context"]["cost"]["amount"].as_i64().unwrap()>25000});
        let mut vm = RegoVM::new();
        vm.load_program(program.clone());
        vm.set_max_instructions(50_000);
        vm.set_max_native_rule_call_depth(16);
        vm.set_execution_timer_config(Some(ExecutionTimerConfig {
            limit: Duration::from_millis(50),
            check_interval: NonZeroU32::new(64).unwrap(),
        }));
        vm.set_input(Value::from_json_str(&input.to_string()).unwrap());
        let out = vm.execute_entry_point_by_name(ENTRY).unwrap();
        serde_json::from_str::<serde_json::Value>(&out.to_json_str().unwrap()).unwrap()
    };
    assert_eq!(evaluate(&purchase(15000))["verdict"], "allow");
    assert_eq!(evaluate(&purchase(30000))["verdict"], "step_up");
    benchmark(evaluate);
}
