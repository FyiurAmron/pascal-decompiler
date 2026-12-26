#![cfg(not(feature = "python"))]

use std::path::Path;
use tpdecomp_rs::emu::{compile_make, compiler_units_at, verified_compiler_at, CompilerBuild};
use tpdecomp_rs::mz::parse_mz_bytes;
use tpdecomp_rs::nested::word_copy::{recognize, Source};
use tpdecomp_rs::s6::disassemble_rs;

const SOURCE: &str = r#"program CopyTest;
{$G+,S-,R-,Q-}
type
  Cell = packed record
    Value, B, C, Previous, E, Next: Word;
    Spare: array[1..8] of Byte
  end;
  Row = packed record
    Header: array[1..69] of Byte;
    Cells: array[0..16] of Cell;
    Tail: LongInt
  end;
var
  Pad: array[1..28] of Byte;
  First: Word;
  Gap: array[1..16] of Byte;
  Last: Word;
procedure Owner;
var Rows: array[1..22] of Row;
  procedure Parent;
    procedure Child;
    var I, J: Byte;
    begin
      Rows[ShortInt(I)].Cells[ShortInt(J)].Value := Last;
      Rows[ShortInt(I)].Cells[ShortInt(J)].Value := First;
      Rows[ShortInt(I)].Cells[ShortInt(J)].Next :=
        Rows[ShortInt(I)].Cells[ShortInt(J)-1].Previous
    end;
  begin Child end;
begin Parent end;
begin Owner end.
"#;

#[test]
#[ignore = "requires TPC 7.0"]
fn nested_word_copies_stage_cx_across_two_indices() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.0").unwrap();
    let units = compiler_units_at(&compiler);
    let sources = [("COPY".into(), SOURCE.into())].into();
    let files = compile_make(&CompilerBuild {
        compiler: &compiler, units: units.as_deref(), work_root: &root.join("build/tmp"),
        sources: &sources, timeout: Some(30), objects: None, mtimes: &Default::default(),
    }, "COPY").unwrap();
    let image = parse_mz_bytes(&files["COPY.EXE"]).unwrap();
    let code = &image.image[image.cs as usize * 16..];
    let expected = copies();
    assert!(code.windows(expected.len()).any(|bytes| bytes == expected));
}

fn copies() -> Vec<u8> {
    let index = b"\x8a\x46\xfe\x98";
    let address = b"\x6b\xc0\x14\x8b\xd0\x8a\x46\xff\x98\x69\xc0\x9d\x01\x8b\x7e\x04\x36\x8b\x7d\x04\x03\xf8\x03\xfa";
    let store = b"\x36\x89\x8d\x2a\xdb";
    [
        &b"\x8b\x0e\x7e\x00"[..], index, address, store,
        b"\x8b\x0e\x6c\x00", index, address, store,
        index, b"\x48", address, b"\x36\x8b\x8d\x30\xdb",
        index, address, b"\x36\x89\x8d\x34\xdb",
    ].concat()
}

#[test]
fn copy_boundaries_and_signed_indices() {
    let mut code = disassemble_rs(&copies(), 0, &Default::default());
    assert!(recognize(&code, false).is_none());
    for (at, offset) in [(0, 0x7e), (13, 0x6c)] {
        let (source, target, count) = recognize(&code[at..], true).unwrap();
        assert_eq!((source, count), (Source::Global(offset), 13));
        assert_eq!((target.row.local_depth, target.row.stride), (1, 413));
        assert_eq!((target.column.local_depth, target.column.stride), (2, 20));
        assert_eq!((target.links, target.displacement), (2, -0x24d6));
    }
    let (Source::Element(src), dst, count) = recognize(&code[26..], true).unwrap() else { panic!() };
    assert_eq!(count, 25);
    assert!(src.previous_column && !dst.previous_column);
    assert_eq!((src.displacement, dst.displacement), (-0x24d0, -0x24cc));
    assert!(recognize(&code[26..50], true).is_none());
    code[0].raw[1] = 0x8d; // DS:[DI+disp]
    assert!(recognize(&code, true).is_none());
    code[38].raw[0] = 0x26; // ES source
    assert!(recognize(&code[26..], true).is_none());
}
