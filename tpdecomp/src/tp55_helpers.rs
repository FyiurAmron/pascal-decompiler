//! Library routine names for the TP 5.x statement matchers.
//!
//! The names come from the shared runtime and stock unit catalogues. Only
//! those that the matchers understand are passed on: a call to any other
//! routine keeps its generic form and the address map stays short.

use std::collections::BTreeMap;

const SYSTEM: &[&str] = &[
    "file_assign", "file_assign_untyped", "file_block_read", "file_block_write", "file_close",
    "file_close_untyped", "file_eof", "file_open_reset", "file_open_reset_untyped", "file_open_rewrite",
    "file_open_rewrite_untyped", "file_read_typed", "file_seek", "file_size", "file_truncate",
    "file_write_typed", "halt", "heap_freemem_var", "heap_getmem_var", "io_check", "ioresult",
    "random_limit", "randomize", "real_add", "real_compare", "real_div", "real_mul", "real_sub",
    "real_trunc", "set_member", "str_append", "str_copy", "str_delete", "str_insert", "str_of_char",
    "str_of_long", "text_write_str", "text_writeln",
];

const GRAPH: &[&str] = &[
    "Bar", "ClearDevice", "CloseGraph", "GetMaxX", "GetMaxY", "InitGraph", "Line", "OutTextXY",
    "PutImage", "Rectangle", "SetColor", "SetFillStyle", "SetViewPort",
];

/// Names in a linked System segment by offset.
pub fn system_names(system: &[u8]) -> BTreeMap<i64, &'static str> {
    crate::helpers::runtime_shape_offsets(system).into_iter()
        .filter_map(|(at, shape)| Some((at, *SYSTEM.iter().find(|&&name| name == shape.name)?)))
        .collect()
}

/// Names in a linked Crt or Graph segment by offset, and whether it is Graph.
pub fn unit_names(segment: &[u8]) -> Option<(bool, BTreeMap<i64, &'static str>)> {
    let mut unit = crate::stock_catalog::linked_unit(segment)?;
    match unit.name {
        "Crt" => Some((false, unit.entries)),
        "Graph" => {
            unit.entries.retain(|_, name| GRAPH.contains(name));
            Some((true, unit.entries))
        }
        _ => None,
    }
}
