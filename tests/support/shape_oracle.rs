use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
pub struct Call {
    pub probe: String,
    pub args: Vec<Value>,
    pub expected: Option<String>,
    pub panic: Option<String>,
}

pub fn cases() -> Option<BTreeMap<String, Vec<Call>>> {
    let path = std::env::var_os("TPDECOMP_TEST_NATIVE_ORACLE")?;
    let data = std::fs::read(path).expect("read native oracle");
    Some(serde_json::from_slice(&data).expect("parse native oracle"))
}

pub fn arg<T: DeserializeOwned>(args: &[Value], index: usize) -> T {
    serde_json::from_value(args[index].clone())
        .unwrap_or_else(|err| panic!("invalid oracle argument {index}: {err}"))
}
