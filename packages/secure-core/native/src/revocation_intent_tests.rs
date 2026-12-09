use super::*;

#[test]
fn shared_typescript_wire_vectors_match_native_inspection() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../tests/fixtures/revocation-intents-v1.json"
    )).unwrap();
    assert_eq!(fixture["syntheticOnly"], true);
    assert!(fixture["cases"].as_array().unwrap().len() >= 47);
    for case in fixture["cases"].as_array().unwrap() {
        let input: SignedIntent = serde_json::from_value(case["input"].clone()).unwrap();
        let reference: SignedList = serde_json::from_value(case["reference"].clone()).unwrap();
        let context = &case["context"];
        let result = verify(&input, &reference, context["user"].as_str().unwrap(),
            context["aik"].as_str().unwrap(), context["generation"].as_u64().unwrap() as u32);
        assert_eq!(result.is_ok(), case["valid"].as_bool().unwrap(), "{}", case["name"]);
        if let Ok(result) = result {
            assert_eq!(serde_json::to_value(result).unwrap(), case["expected"], "{}",case["name"]);
        }
    }
}
