use tpdecomp_rs::s6::disassemble_rs;

#[path = "../support/instruction_rows.rs"]
mod instruction_rows;

pub fn check(minimum: usize, exact: bool) -> bool {
    let Some(path) = std::env::var_os("TPDECOMP_TEST_NATIVE_ORACLE") else {
        return false;
    };
    type Case = (Vec<u8>, i64, Vec<i64>, Vec<String>);
    let cases: Vec<Case> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    if exact {
        assert_eq!(cases.len(), minimum);
    } else {
        assert!(cases.len() >= minimum);
    }
    for (index, (bytes, base, relocs, rows)) in cases.into_iter().enumerate() {
        let actual = disassemble_rs(&bytes, base, &relocs.into_iter().collect());
        assert_eq!(actual.len(), rows.len(), "buffer {index} at {base:04x}");
        for (actual, expected) in actual.iter().zip(rows) {
            assert_eq!(
                actual, &instruction_rows::instruction(&expected),
                "buffer {index}, instruction at {:04x}", actual.addr,
            );
        }
    }
    true
}
