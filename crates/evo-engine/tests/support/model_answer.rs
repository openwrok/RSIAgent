//! What a model answers candidate generation with (plan2:D-120), written from the
//! engine's own suggestion type so that a fixture states each edit once.
#![allow(dead_code)]

use evo_core::contract::SkillSnapshot;
use evo_core::optimization::{EditSuggestion, ModelRequest};
use evo_core::skill_edit::{SkillTextField, TextEditOperation};
use serde_json::{Value, json};

/// The answer to `request` that asks for `items`. Ids are the model's own; the
/// engine prefixes the batch id to them.
pub fn model_answer(request: &ModelRequest, items: &[EditSuggestion]) -> String {
    let parent: SkillSnapshot = serde_json::from_str(
        &request
            .input
            .iter()
            .find(|part| part.label == "parent-skill")
            .expect("parent skill in the request")
            .content,
    )
    .expect("parent skill");
    let items: Vec<Value> = items
        .iter()
        .map(|item| {
            let source = match item.edit.field {
                SkillTextField::Content => &parent.content,
                SkillTextField::Applicability => &parent.applicability,
                SkillTextField::Counterexample => &parent.counterexample,
            };
            let (start, end) = (item.edit.start, item.edit.end);
            let find = &source[start..end];
            let operation = match &item.edit.operation {
                TextEditOperation::Insert { text } if start == 0 => {
                    json!({"op": "insert", "at": "start", "text": text})
                }
                TextEditOperation::Insert { text } => {
                    assert_eq!(start, source.len(), "fixtures insert at an edge");
                    json!({"op": "insert", "at": "end", "text": text})
                }
                TextEditOperation::Replace { text } => {
                    json!({"op": "replace", "find": find, "text": text})
                }
                TextEditOperation::Delete => json!({"op": "delete", "find": find}),
            };
            json!({
                "id": item.id,
                "hypothesis": item.hypothesis,
                "batch_ids": item.batch_ids,
                "support": item.support,
                "counterexamples": item.counterexamples,
                "dependencies": item.dependencies,
                "edit": {"field": item.edit.field, "operation": operation},
            })
        })
        .collect();
    serde_json::to_string(&items).expect("model answer")
}
