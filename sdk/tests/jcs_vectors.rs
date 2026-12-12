//! RFC 8785 (JCS) Appendix B conformance vectors & property tests.

use layr0_sdk::jcs::{canonicalize_json_str, to_jcs_string, write_es_f64};
use proptest::prelude::*;

/// RFC 8785 §3.2.2.3 & Appendix B.1 number serialization vectors.
#[test]
fn rfc8785_appendix_b_numbers() {
    let cases: &[(&str, &str)] = &[
        ("0.0", "0"),
        ("-0.0", "0"),
        ("0e0", "0"),
        ("1", "1"),
        ("-1", "-1"),
        ("4.50", "4.5"),
        ("2e-3", "0.002"),
        ("0.000001", "0.000001"),
        ("0.0000001", "1e-7"),
        ("0.000000000000000000000000001", "1e-27"),
        ("1e20", "100000000000000000000"),
        ("1e21", "1e+21"),
        ("1E30", "1e+30"),
        ("333333333.33333329", "333333333.3333333"),
        ("100000000000000000000.0", "100000000000000000000"),
        ("9007199254740991", "9007199254740991"),
        ("-9007199254740991", "-9007199254740991"),
    ];

    for (input, expected) in cases {
        let out = String::from_utf8(canonicalize_json_str(input).unwrap()).unwrap();
        assert_eq!(out, *expected, "JCS number mismatch for input {input}");
    }

    // Specific IEEE-754 double vectors from RFC 8785 Appendix B.1 (IEEE bit patterns).
    let ieee_cases: &[(u64, &str)] = &[
        (0x0000_0000_0000_0000, "0"),
        (0x8000_0000_0000_0000, "0"), // -0.0
        (0x0000_0000_0000_0001, "5e-324"),
        (0x7fef_ffff_ffff_ffff, "1.7976931348623157e+308"),
        (0x4340_0000_0000_0000, "9007199254740992"),
        (0x444b_1ae4_d6e2_ef50, "1e+21"),
        (0x3eb0_c6f7_a0b5_ed8d, "0.000001"),
        (0x3e7a_d7f2_9abc_af48, "1e-7"),
        (0x3fd5_5555_5555_5555, "0.3333333333333333"),
    ];
    for (bits, expected) in ieee_cases {
        let mut s = String::new();
        write_es_f64(f64::from_bits(*bits), &mut s).unwrap();
        assert_eq!(s, *expected, "JCS IEEE-754 mismatch for 0x{bits:016x}");
    }
}

/// RFC 8785 §3.2.3 Unicode UTF-16 code-unit sorting vector (Appendix B.3).
#[test]
fn rfc8785_appendix_b_sorting_and_strings() {
    let input = r#"{
        "\u20ac": "Euro Sign",
        "\r": "Carriage Return",
        "1": "One",
        "\u0080": "Control",
        "\ufb33": "Hebrew Letter Dalet With Dagesh",
        "\ud83d\ude00": "Emoji: Grinning Face",
        "\u00f6": "Latin Small Letter O With Diaeresis"
    }"#;

    let actual = String::from_utf8(canonicalize_json_str(input).unwrap()).unwrap();
    let expected = concat!(
        "{",
        "\"\\r\":\"Carriage Return\",",
        "\"1\":\"One\",",
        "\"\u{0080}\":\"Control\",",
        "\"\u{00f6}\":\"Latin Small Letter O With Diaeresis\",",
        "\"\u{20ac}\":\"Euro Sign\",",
        "\"\u{1f600}\":\"Emoji: Grinning Face\",",
        "\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"",
        "}"
    );
    assert_eq!(actual, expected);
}

/// RFC 8785 §3.2.4 nested structure vector.
#[test]
fn rfc8785_section_3_2_4_full_example() {
    let input = r#"{
        "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
        "string": "\u20ac$\u000F\nA'B\"\\",
        "literals": [null, true, false]
    }"#;
    let actual = String::from_utf8(canonicalize_json_str(input).unwrap()).unwrap();
    let expected = "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],\"string\":\"€$\\u000f\\nA'B\\\"\\\\\"}";
    assert_eq!(actual, expected);
}

#[test]
fn jcs_rejects_duplicate_keys_and_excessive_nesting_depth() {
    // Top-level duplicate key
    assert!(canonicalize_json_str(r#"{"a":1,"a":2}"#).is_err());
    // Nested duplicate key
    assert!(canonicalize_json_str(r#"{"outer":{"k":"first","k":"second"}}"#).is_err());
    // Duplicate key via unicode escape equivalence (`"a"` and `"\u0061"`)
    assert!(canonicalize_json_str(r#"{"a":1,"\u0061":2}"#).is_err());
    // Excessive nesting depth (> MAX_JCS_DEPTH = 128)
    let deep = format!("{}{}", "[".repeat(140), "]".repeat(140));
    assert!(canonicalize_json_str(&deep).is_err());
    let deep_val = (0..140).fold(serde_json::Value::Null, |acc, _| {
        serde_json::Value::Array(vec![acc])
    });
    assert!(to_jcs_string(&deep_val).is_err());
}

proptest! {
    #[test]
    fn prop_jcs_idempotent_and_key_order_invariant(
        pairs in prop::collection::vec((any::<String>(), any::<i64>()), 0..16),
    ) {
        let mut map1 = serde_json::Map::new();
        for (k, v) in &pairs {
            map1.insert(k.clone(), serde_json::Value::from(*v));
        }
        let mut map2 = serde_json::Map::new();
        for (k, _v) in pairs.iter().rev() {
            // Only keep keys whose final value matches map1 when duplicate keys exist
            if let Some(final_v) = map1.get(k) {
                map2.insert(k.clone(), final_v.clone());
            }
        }
        let j1 = to_jcs_string(&serde_json::Value::Object(map1)).unwrap();
        let j2 = to_jcs_string(&serde_json::Value::Object(map2)).unwrap();
        prop_assert_eq!(&j1, &j2);

        // Idempotence: canonicalizing canonical output yields identical bytes.
        let j1_again = String::from_utf8(canonicalize_json_str(&j1).unwrap()).unwrap();
        prop_assert_eq!(j1, j1_again);
    }
}
