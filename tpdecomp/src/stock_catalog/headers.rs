//! Procedure headers of the Crt, Dos and Graph library units.
//!
//! The interfaces are the documented ones, so a call can be written without
//! the installed units. Routines with record parameters are left out.

use std::collections::HashMap;
use std::sync::LazyLock;

use crate::model::ParamSlotMirror;

const HEADERS: &str = include_str!("headers.txt");

/// The parameters and the result type of a routine.
pub type Interface = (Vec<ParamSlotMirror>, Option<&'static str>);

static INTERFACES: LazyLock<HashMap<&str, HashMap<&str, Interface>>> = LazyLock::new(|| {
    let mut units = HashMap::<_, HashMap<_, _>>::new();
    let mut unit = "";
    for line in HEADERS.lines() {
        if let Some(name) = line.strip_prefix("unit ") {
            unit = name;
            continue;
        }
        let (_, header) = line.split_once(' ').expect("routine header");
        let (name, rest) = header.split_at(header.find(['(', ':']).unwrap_or(header.len()));
        let (list, rest) = rest.strip_prefix('(').and_then(|rest| rest.split_once(')')).unwrap_or(("", rest));
        units.entry(unit).or_default().insert(name, (slots(list), rest.strip_prefix(": ")));
    }
    units
});

fn slots(list: &str) -> Vec<ParamSlotMirror> {
    let mut slots: Vec<_> = list.split("; ").filter(|group| !group.is_empty()).flat_map(|group| {
        let (is_var, group) = group.strip_prefix("var ").map_or((false, group), |group| (true, group));
        // An untyped parameter has an empty type name.
        let (names, typename) = group.split_once(": ").unwrap_or((group, ""));
        let size = if is_var || matches!(typename, "string" | "Pointer" | "LongInt") { 4 } else { 2 };
        names.split(", ").map(move |_| ParamSlotMirror {
            offset: 0, size, is_var, typename: typename.into(), capacity: None, is_link: false, is_result: false,
        })
    }).collect();
    // The last parameter follows the return address.
    let mut offset = 6;
    for slot in slots.iter_mut().rev() {
        slot.offset = offset;
        offset += slot.size;
    }
    slots
}

pub fn interface(unit: &str, name: &str) -> Option<&'static Interface> {
    INTERFACES.get(unit)?.get(name)
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;

    #[test]
    fn headers_give_parameters_and_results() {
        assert_eq!(INTERFACES.values().map(HashMap::len).sum::<usize>(), HEADERS.lines().filter(|line| !line.starts_with("unit ")).count());
        let (slots, result) = interface("Graph", "PutImage").unwrap();
        let shape: Vec<_> = slots.iter().map(|slot| (slot.offset, slot.size, slot.is_var, slot.typename.as_str())).collect();
        assert_eq!(shape, [(14, 2, false, "Integer"), (12, 2, false, "Integer"), (8, 4, true, ""), (6, 2, false, "Word")]);
        assert_eq!(*result, None);
        assert_eq!(interface("Crt", "ReadKey").unwrap(), &(Vec::new(), Some("Char")));
        assert!(interface("Crt", "Bar").is_none());
    }
}
