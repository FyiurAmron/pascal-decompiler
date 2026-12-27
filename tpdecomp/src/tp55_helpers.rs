//! File I/O entry names in a linked TP 5.5 System code segment.

use std::collections::BTreeMap;

/// Keep the shared file fingerprints and supplement the TP 5.5 spellings.
/// A duplicated signature leaves the entry ambiguous, so omit that name.
pub fn helper_names(system: &[u8]) -> BTreeMap<i64, &'static str> {
    let mut entries = BTreeMap::new();
    let mut record = |at, name| {
        entries.entry(name).and_modify(|slot| *slot = None).or_insert(Some(at));
    };
    const SHARED: &[&str] = &[
        "file_open_reset_untyped", "file_open_rewrite_untyped", "file_close_untyped",
        "file_read_typed", "file_write_typed", "file_block_read", "file_block_write",
        "file_seek", "file_truncate", "file_size", "file_eof",
    ];
    for (at, shape) in crate::helpers::runtime_shape_offsets(system) {
        if let Some(&name) = SHARED.iter().find(|&&name| name == shape.name) {
            record(at, name);
        }
    }

    for pos in 0..system.len() {
        let code = &system[pos..];
        let at = pos as i64;
        // IOResult clears the same InOutRes word that IOCheck compares
        // and then loads on the error path. Its address varies per link.
        if let [0x33, 0xc0, 0x87, 0x06, lo, hi, 0xcb, 0x83, 0x3e, a, b, 0, 0x75, 1, 0xcb,
                0xa1, c, d, 0xe9, _, _, ..] = code
        {
            if (lo, hi) == (a, b) && (lo, hi) == (c, d) {
                record(at, "ioresult");
                record(at + 7, "io_check");
            }
        }
        if let Some(name) = file_entry(code) {
            // TP 7's Assign starts two bytes earlier with XOR DX,DX.
            if matches!(name, "file_assign" | "file_assign_untyped")
                && system[..pos].ends_with(b"\x33\xd2")
            {
                continue;
            }
            record(at, name);
            if name == "file_open_rewrite" && system[..pos].ends_with(b"\xba\xb1\xd7\xeb\x08") {
                record(at - 5, "file_open_reset");
            }
        }
    }
    entries.into_iter().filter_map(|(name, at)| Some((at?, name))).collect()
}

fn file_entry(code: &[u8]) -> Option<&'static str> {
    // Both Assign variants store the closed-file magic D7B0. The text
    // record gets a 128-byte buffer; the binary record is cleared by STOSW.
    if let Some(rest) = code.strip_prefix(b"\x8b\xdc\x1e\x36\xc4\x7f\x08\x36\xc5\x77\x04\xfc\x33\xc0\xab\xb8\xb0\xd7\xab") {
        return match rest {
            [0xb8, 0x80, 0, 0xab, 0x33, 0xc0, 0xab, 0xab, 0xab, ..] => Some("file_assign"),
            [0x33, 0xc0, 0xb9, 0x16, 0, 0xf3, 0xab, ..] => Some("file_assign_untyped"),
            _ => None,
        };
    }
    // Text Reset and Rewrite jump past the other mode selectors to
    // the same stack-based file pointer load. Close tests both modes.
    match code {
        [0xba, 0xb2, 0xd7, 0xeb, 3, 0xba, 0xb3, 0xd7, 0x8b, 0xdc, 0x36, 0xc4, 0x7f, 4,
            0x26, 0x8b, 0x45, 2, ..] => Some("file_open_rewrite"),
        [0xb0, 1, 0x8b, 0xdc, 0x36, 0xc4, 0x7f, 4, 0x26, 0x81, 0x7d, 2, 0xb1, 0xd7,
            0x74, 0x18, 0x26, 0x81, 0x7d, 2, 0xb2, 0xd7, ..] => Some("file_close"),
        // The Write string arm calls into a separately linked output
        // block before loading its string pointer and field width.
        [0x55, 0x8b, 0xec, 0x1e, 0xc4, 0x7e, 0x0c, 6, 0x57, 0xe8, _, _, 0x75, 0x25,
            0xc5, 0x76, 8, 0x8b, 0x4e, 6, 0xfc, 0xac, ..] => Some("text_write_str"),
        [0x8b, 0xdc, 0x36, 0xc4, 0x7f, 4, 6, 0x57, 0xe8, 0x68, 0xff, 0x75, 0x0a,
            0xb0, 0x0d, 0xe8, 0x85, 0xff, 0xb0, 0x0a, 0xe8, 0x80, 0xff, ..] => Some("text_writeln"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_helpers_require_one_shared_cell() {
        let mut code = vec![
            0x90, 0x33, 0xc0, 0x87, 6, 0x34, 0x12, 0xcb, 0x83, 0x3e, 0x34, 0x12,
            0, 0x75, 1, 0xcb, 0xa1, 0x34, 0x12, 0xe9, 1, 0,
        ];
        assert_eq!(helper_names(&code), BTreeMap::from([(1, "ioresult"), (8, "io_check")]));
        assert!(helper_names(&code[..21]).is_empty());
        assert!(helper_names(&code.repeat(2)).is_empty());
        code[17] ^= 1;
        assert!(helper_names(&code).is_empty());
    }

    #[test]
    fn text_modes_share_a_validated_entry() {
        let mut code = vec![
            0xba, 0xb1, 0xd7, 0xeb, 8, 0xba, 0xb2, 0xd7, 0xeb, 3, 0xba, 0xb3,
            0xd7, 0x8b, 0xdc, 0x36, 0xc4, 0x7f, 4, 0x26, 0x8b, 0x45, 2,
        ];
        assert_eq!(helper_names(&code), BTreeMap::from([
            (0, "file_open_reset"), (5, "file_open_rewrite"),
        ]));
        code[13] ^= 1;
        assert!(helper_names(&code).is_empty());
    }

    #[test]
    fn assign_requires_the_record_initializer() {
        let mut code = vec![
            0x8b, 0xdc, 0x1e, 0x36, 0xc4, 0x7f, 8, 0x36, 0xc5, 0x77, 4, 0xfc,
            0x33, 0xc0, 0xab, 0xb8, 0xb0, 0xd7, 0xab,
        ];
        assert!(helper_names(&code).is_empty());
        code.extend([0x33, 0xc0, 0xb9, 0x16, 0, 0xf3, 0xab]);
        assert_eq!(helper_names(&code), BTreeMap::from([(0, "file_assign_untyped")]));
        code.splice(..0, [0x33, 0xd2]);
        assert!(helper_names(&code).is_empty());
    }
}
