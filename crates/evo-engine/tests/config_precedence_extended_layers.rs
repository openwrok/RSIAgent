//! Generator, target and oracle agree on every extended layer set (plan2:LC-06b).
use evo_core::contract::RunProjection;
use evo_core::evaluation::config_precedence_generator::*;
use evo_core::evaluation::config_precedence_oracle::{grade_exact, oracle_answer};
use evo_engine::hosts::{run_owned_config_projection, run_owned_config_reference};

fn projection(order: &str) -> RunProjection {
    RunProjection {
        bundle_digest: evo_core::hash(order.as_bytes()),
        instructions: vec![format!("config_precedence.v1: {order}")],
        tools: vec![],
    }
}

// One test: the owned workspace allows a single active instance per process.
#[test]
fn target_matches_oracle_and_observes_layer_order() {
    let highest = projection("highest_layer_first");
    let lowest = projection("lowest_layer_first");
    let mut checked = 0;
    for layer_count in Layers::all().filter(|set| matches!(set, Layers::Extended(_))) {
        for template in TEMPLATES {
            for key_type in KEY_TYPES {
                for placement in PLACEMENTS {
                    for seed in SEEDS {
                        let selector = ClosedCaseSelector::Task {
                            template,
                            layer_count,
                            key_type,
                            placement,
                            seed,
                        };
                        let case = generate_case(selector).unwrap();
                        let expected = oracle_answer(&case).unwrap();
                        let grade = |projection| {
                            let actual = run_owned_config_projection(selector, projection).unwrap();
                            assert_eq!(
                                actual.snapshot_material["layers"],
                                serde_json::json!(layer_count.names())
                            );
                            grade_exact(&expected, &serde_json::to_value(actual.answer).unwrap())
                        };
                        assert_eq!(grade(&highest), 1, "{}", case.task_id());
                        // The orders differ only when two layers supply a value: an
                        // inherited null leaves a two-layer set with one, as in L2.
                        let order_visible = placement == Placement::E
                            && (key_type != KeyType::H || layer_count.names().len() > 2);
                        assert_eq!(
                            grade(&lowest),
                            u8::from(!order_visible),
                            "{}",
                            case.task_id()
                        );
                        checked += 1;
                    }
                }
            }
        }
        // The current catalog's reference path does not admit a new set.
        assert!(
            run_owned_config_reference(ClosedCaseSelector::Task {
                template: Template::F,
                layer_count,
                key_type: KeyType::B,
                placement: Placement::E,
                seed: Seed::Zero,
            })
            .is_err()
        );
    }
    assert_eq!(checked, 24 * 90);
}
